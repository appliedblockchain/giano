import { afterEach, describe, expect, it } from "vitest";
import { passkeyName } from "../src/passkey-name";
import {
	forgetPasskeyOnDevice,
	hasPasskeyOnDevice,
	markJoiningPasskeyOnDevice,
	markPasskeyOnDevice,
} from "../src/passkey-on-device";

describe("what the device remembers about its passkeys", () => {
	afterEach(() => {
		localStorage.removeItem("giano:passkey-on-device");
		localStorage.removeItem("giano:passkey-joining-until");
	});

	it("keeps a joining passkey's mark while its addition may still be approved", () => {
		const t0 = Date.parse("2026-12-03T10:00:00Z");
		markJoiningPasskeyOnDevice(t0);
		// Signed in before the other device approved: wallet-api does not know it yet.
		forgetPasskeyOnDevice(t0 + 5 * 60_000);
		expect(hasPasskeyOnDevice()).toBe(true);
		// Past the longest a pending addition can live, the refusal is final.
		forgetPasskeyOnDevice(t0 + 31 * 60_000);
		expect(hasPasskeyOnDevice()).toBe(false);
	});

	it("a sign-in ends the joining window, so a later refusal forgets at once", () => {
		const t0 = Date.parse("2026-12-03T10:00:00Z");
		markJoiningPasskeyOnDevice(t0);
		markPasskeyOnDevice();
		forgetPasskeyOnDevice(t0 + 60_000);
		expect(hasPasskeyOnDevice()).toBe(false);
	});

	it("knows of no passkey until one is marked, and forgets it when told", () => {
		expect(hasPasskeyOnDevice()).toBe(false);
		markPasskeyOnDevice();
		expect(hasPasskeyOnDevice()).toBe(true);
		forgetPasskeyOnDevice();
		expect(hasPasskeyOnDevice()).toBe(false);
	});

	it("treats blocked storage as holding none, and marking as a no-op", () => {
		const original = Object.getOwnPropertyDescriptor(
			globalThis,
			"localStorage",
		);
		Object.defineProperty(globalThis, "localStorage", {
			configurable: true,
			get: () => {
				throw new DOMException("blocked", "SecurityError");
			},
		});
		try {
			expect(() => markPasskeyOnDevice()).not.toThrow();
			expect(hasPasskeyOnDevice()).toBe(false);
		} finally {
			if (original) Object.defineProperty(globalThis, "localStorage", original);
		}
	});
});

describe("passkeyName", () => {
	const ADDRESS = "0xA34a51cFF899812e9B208Ad37f14A919f35F9227";

	it("names a passkey after the brand alone, without a name for its user", () => {
		expect(passkeyName("Giano")).toBe("Giano");
		expect(passkeyName("Giano", undefined)).toBe("Giano");
	});

	it("puts the brand before the user's name, trimmed", () => {
		expect(passkeyName("Portafino", " maria@example.com ")).toBe(
			"Portafino · maria@example.com",
		);
	});

	it.each([
		["too long", "a".repeat(121)],
		["only spaces", "  "],
		["a right-to-left override", "Ma\u202Eria"],
	])("falls back to the brand for an invalid name: %s", (_, name) => {
		expect(passkeyName("Giano", name)).toBe("Giano");
	});

	it("gives the brand alone for a wallet address, as older callers pass it", () => {
		expect(passkeyName("Giano", ADDRESS)).toBe("Giano");
	});

	it("takes the brand and the name, and nothing else", () => {
		expect(passkeyName).toHaveLength(2);
		expect(passkeyName("Giano", "Maria")).toBe("Giano · Maria");
	});
});
