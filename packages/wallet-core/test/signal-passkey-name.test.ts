import { describe, expect, it, vi } from "vitest";
import { signalPasskeyName } from "../src/signal-passkey-name";

const params = {
	rpId: "wallet.test",
	userId: "AQID",
	name: "Giano · 0xA34a…9227",
};

describe("signalPasskeyName", () => {
	it("asks the browser to rename the passkeys of the user handle", async () => {
		const signalCurrentUserDetails = vi.fn().mockResolvedValue(undefined);

		await expect(
			signalPasskeyName(params, { signalCurrentUserDetails }),
		).resolves.toBe(true);

		expect(signalCurrentUserDetails).toHaveBeenCalledWith({
			rpId: "wallet.test",
			userId: "AQID",
			name: "Giano · 0xA34a…9227",
			displayName: "Giano · 0xA34a…9227",
		});
	});

	it("does nothing in a browser without the Signal API", async () => {
		await expect(signalPasskeyName(params, {})).resolves.toBe(false);
		await expect(signalPasskeyName(params, undefined)).resolves.toBe(false);
	});

	it("never throws when the browser refuses", async () => {
		const signalCurrentUserDetails = vi
			.fn()
			.mockRejectedValue(new DOMException("nope", "NotAllowedError"));

		await expect(
			signalPasskeyName(params, { signalCurrentUserDetails }),
		).resolves.toBe(false);
	});
});
