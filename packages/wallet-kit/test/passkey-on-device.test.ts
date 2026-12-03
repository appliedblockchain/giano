import { afterEach, describe, expect, it } from "vitest";
import {
	forgetPasskeyOnDevice,
	hasPasskeyOnDevice,
	markJoiningPasskeyOnDevice,
	markPasskeyOnDevice,
	passkeyName,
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
	it("names a passkey after the wallet it joins, shortened", () => {
		expect(
			passkeyName("Giano", "0xA34a51cFF899812e9B208Ad37f14A919f35F9227"),
		).toBe("Giano · 0xA34a…9227");
	});

	it("names a first passkey after the day it was made, when its wallet is not known yet", () => {
		expect(passkeyName("Giano", undefined, new Date(2026, 10, 25, 18, 2))).toBe(
			"Giano · 2026-11-25",
		);
	});

	it("uses the local day, not the UTC one", () => {
		// 23:30 local on 25 November is the 25th here, whatever the UTC date is.
		expect(
			passkeyName("Giano", undefined, new Date(2026, 10, 25, 23, 30)),
		).toBe("Giano · 2026-11-25");
		expect(passkeyName("Giano", undefined, new Date(2026, 10, 26, 0, 30))).toBe(
			"Giano · 2026-11-26",
		);
	});

	it("ignores something that is not an address", () => {
		expect(
			passkeyName("Giano", "not-an-address", new Date(2026, 10, 25, 12, 0)),
		).toBe("Giano · 2026-11-25");
	});
});
