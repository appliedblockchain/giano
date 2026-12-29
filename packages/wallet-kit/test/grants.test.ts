import { afterEach, describe, expect, it } from "vitest";
import { createConnectionGrants } from "../src/grants";
import { USER_ID_KEY } from "../src/storage";

const KEY = "giano:connection-grant:https://app.test";

function memoryStorage(initial: Record<string, string> = {}) {
	const data = new Map(Object.entries(initial));
	return {
		data,
		getItem: (key: string) => data.get(key) ?? null,
		setItem: (key: string, value: string) => {
			data.set(key, value);
		},
		removeItem: (key: string) => {
			data.delete(key);
		},
	};
}

const refuse = () => {
	throw new Error("QuotaExceededError");
};

describe("connection grants (WK-34)", () => {
	it("grants nothing until an origin is granted, and only that origin", () => {
		const grants = createConnectionGrants(memoryStorage());
		expect(grants.has("https://app.test")).toBe(false);
		grants.grant("https://app.test");
		expect(grants.has("https://app.test")).toBe(true);
		expect(grants.has("https://other.test")).toBe(false);
	});

	it("survives the popup closing: a new store on the same storage sees the grant", () => {
		const storage = memoryStorage();
		createConnectionGrants(storage).grant("https://app.test");
		expect(createConnectionGrants(storage).has("https://app.test")).toBe(true);
	});

	it("revokes one origin and keeps the others", () => {
		const storage = memoryStorage();
		const grants = createConnectionGrants(storage);
		grants.grant("https://app.test");
		grants.grant("https://other.test");
		grants.revoke("https://app.test");
		const reopened = createConnectionGrants(storage);
		expect(reopened.has("https://app.test")).toBe(false);
		expect(reopened.has("https://other.test")).toBe(true);
	});

	it("touches only the origin's own key: no read before a write, so popups cannot overwrite each other", () => {
		const storage = memoryStorage();
		const calls: string[] = [];
		const spy = {
			getItem: (key: string) => {
				calls.push(`get ${key}`);
				return storage.getItem(key);
			},
			setItem: (key: string, value: string) => {
				calls.push(`set ${key}`);
				storage.setItem(key, value);
			},
			removeItem: (key: string) => {
				calls.push(`remove ${key}`);
				storage.removeItem(key);
			},
		};
		createConnectionGrants(spy).grant("https://app.test");
		createConnectionGrants(spy).revoke("https://app.test");
		// Reading which wallet is in use is not a read of the grant: the grant key is only written.
		expect(calls.filter((call) => call.endsWith(KEY))).toEqual([
			`set ${KEY}`,
			`remove ${KEY}`,
		]);
	});

	it("ties a grant to the wallet in use: another wallet signing in ends it, the first one back restores it", () => {
		const storage = memoryStorage({ [USER_ID_KEY]: "wallet-a" });
		const grants = createConnectionGrants(storage);
		grants.grant("https://app.test");
		expect(grants.has("https://app.test")).toBe(true);

		// "Use another passkey" signed in to wallet B.
		storage.setItem(USER_ID_KEY, "wallet-b");
		expect(grants.has("https://app.test")).toBe(false);
		expect(createConnectionGrants(storage).has("https://app.test")).toBe(false);

		storage.setItem(USER_ID_KEY, "wallet-a");
		expect(grants.has("https://app.test")).toBe(true);
	});

	it("does not honour a grant saved before grants named a wallet", () => {
		const grants = createConnectionGrants(
			memoryStorage({
				[KEY]: "2026-12-01T10:00:00.000Z",
				[USER_ID_KEY]: "wallet-a",
			}),
		);
		expect(grants.has("https://app.test")).toBe(false);
	});

	it("ties a grant to the wallet in use without storage too", () => {
		let user = "wallet-a";
		const grants = createConnectionGrants(null, () => user);
		grants.grant("https://app.test");
		expect(grants.has("https://app.test")).toBe(true);
		user = "wallet-b";
		expect(grants.has("https://app.test")).toBe(false);
	});

	it("treats unreadable storage as no grant", () => {
		const grants = createConnectionGrants({
			...memoryStorage({ [KEY]: "x" }),
			getItem: () => {
				throw new Error("SecurityError");
			},
		});
		expect(grants.has("https://app.test")).toBe(false);
	});

	it("throws and grants nothing when storage refuses the write", () => {
		const grants = createConnectionGrants({
			...memoryStorage(),
			setItem: refuse,
		});
		expect(() => grants.grant("https://app.test")).toThrow(
			"QuotaExceededError",
		);
		expect(grants.has("https://app.test")).toBe(false);
	});

	it("ends a grant in every open popup when one popup revokes it", () => {
		const storage = memoryStorage();
		const popupA = createConnectionGrants(storage);
		const popupB = createConnectionGrants(storage);
		popupA.grant("https://app.test");
		expect(popupB.has("https://app.test")).toBe(true);
		popupB.revoke("https://app.test");
		expect(popupA.has("https://app.test")).toBe(false);
	});

	it("throws on revoke when storage refuses the write, and stops granting in this popup", () => {
		const storage = memoryStorage({ [KEY]: "x" });
		const grants = createConnectionGrants({ ...storage, removeItem: refuse });
		expect(() => grants.revoke("https://app.test")).toThrow(
			"QuotaExceededError",
		);
		expect(grants.has("https://app.test")).toBe(false);
		expect(storage.data.has(KEY)).toBe(true);
	});

	describe("the default storage", () => {
		const original = Object.getOwnPropertyDescriptor(
			globalThis,
			"localStorage",
		);
		afterEach(() => {
			if (original) Object.defineProperty(globalThis, "localStorage", original);
			else Reflect.deleteProperty(globalThis, "localStorage");
			globalThis.localStorage?.clear();
		});

		it("uses the wallet origin's localStorage", () => {
			createConnectionGrants().grant("https://app.test");
			expect(globalThis.localStorage.getItem(KEY)).not.toBeNull();
		});

		it("fails a grant and a revoke when the localStorage getter throws, and grants nothing", () => {
			globalThis.localStorage.setItem(KEY, "x"); // granted before site data was blocked
			Object.defineProperty(globalThis, "localStorage", {
				configurable: true,
				get: () => {
					throw new Error("SecurityError");
				},
			});
			const grants = createConnectionGrants();
			expect(grants.has("https://app.test")).toBe(false);
			expect(() => grants.revoke("https://app.test")).toThrow("SecurityError");
			expect(() => grants.grant("https://other.test")).toThrow("SecurityError");
			expect(grants.has("https://other.test")).toBe(false);
		});
	});

	it("works with no storage at all", () => {
		const grants = createConnectionGrants(null);
		grants.grant("https://app.test");
		expect(grants.has("https://app.test")).toBe(true);
		grants.revoke("https://app.test");
		expect(grants.has("https://app.test")).toBe(false);
	});
});
