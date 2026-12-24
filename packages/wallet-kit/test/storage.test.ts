import { afterEach, describe, expect, it, vi } from "vitest";
import {
	browserStorage,
	browserStorageOrNull,
	CONNECTION_GRANT_KEY_PREFIX,
	INVITE_JOINS_KEY,
	PASSKEY_JOINING_UNTIL_KEY,
	PASSKEY_ON_DEVICE_KEY,
	SESSION_TOKEN_KEY,
	USER_ID_KEY,
} from "../src/storage";

describe("what the wallet origin stores in the browser", () => {
	afterEach(() => {
		vi.unstubAllGlobals();
		localStorage.removeItem("giano:storage-test");
	});

	it("keeps the key names devices in the field already hold", () => {
		expect({
			SESSION_TOKEN_KEY,
			USER_ID_KEY,
			CONNECTION_GRANT_KEY_PREFIX,
			PASSKEY_ON_DEVICE_KEY,
			PASSKEY_JOINING_UNTIL_KEY,
			INVITE_JOINS_KEY,
		}).toEqual({
			SESSION_TOKEN_KEY: "giano:session-token",
			USER_ID_KEY: "giano:external-user-id",
			CONNECTION_GRANT_KEY_PREFIX: "giano:connection-grant:",
			PASSKEY_ON_DEVICE_KEY: "giano:passkey-on-device",
			PASSKEY_JOINING_UNTIL_KEY: "giano:passkey-joining-until",
			INVITE_JOINS_KEY: "giano:invite-joins",
		});
	});

	it("reads, writes and removes through the origin's localStorage", () => {
		browserStorage.setItem("giano:storage-test", "value");
		expect(localStorage.getItem("giano:storage-test")).toBe("value");
		expect(browserStorage.getItem("giano:storage-test")).toBe("value");
		browserStorage.removeItem("giano:storage-test");
		expect(browserStorage.getItem("giano:storage-test")).toBeNull();
	});

	it("lets a blocked storage's error out of every method, for the caller to judge", () => {
		const blocked = new Error("site data is blocked");
		const refuse = () => {
			throw blocked;
		};
		vi.stubGlobal("localStorage", {
			getItem: refuse,
			setItem: refuse,
			removeItem: refuse,
		});
		expect(() => browserStorage.getItem("key")).toThrow(blocked);
		expect(() => browserStorage.setItem("key", "value")).toThrow(blocked);
		expect(() => browserStorage.removeItem("key")).toThrow(blocked);
	});

	it("reads the global at each call, so a storage replaced later is the one used", () => {
		const store = browserStorageOrNull();
		const getItem = vi.fn(() => "from-the-new-one");
		vi.stubGlobal("localStorage", { getItem });
		expect(store?.getItem("key")).toBe("from-the-new-one");
	});
});
