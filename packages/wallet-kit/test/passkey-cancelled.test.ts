import { describe, expect, it } from "vitest";
import { isPasskeyPromptCancelled } from "../src/passkey-cancelled";

const named = (name: string, cause?: unknown) =>
	Object.assign(new Error(name), { name, ...(cause ? { cause } : {}) });

describe("isPasskeyPromptCancelled (QA-1 bug 8)", () => {
	it("reads a dismissed prompt as cancelled, bare or under ox's wrappers", () => {
		expect(isPasskeyPromptCancelled(named("NotAllowedError"))).toBe(true);
		expect(isPasskeyPromptCancelled(named("AbortError"))).toBe(true);
		expect(
			isPasskeyPromptCancelled(
				named("Registration.CreateFailedError", named("NotAllowedError")),
			),
		).toBe(true);
		expect(
			isPasskeyPromptCancelled(
				named("Authentication.SignFailedError", named("AbortError")),
			),
		).toBe(true);
		expect(
			isPasskeyPromptCancelled(
				named("WebAuthnP256.CredentialRequestFailedError", named("AbortError")),
			),
		).toBe(true);
	});

	it("does not read an aborted request wrapped in another error as the user cancelling", () => {
		expect(isPasskeyPromptCancelled(named("Error", named("AbortError")))).toBe(
			false,
		);
		expect(
			isPasskeyPromptCancelled(
				named(
					"TypeError",
					named("Registration.CreateFailedError", named("AbortError")),
				),
			),
		).toBe(false);
	});

	it("is not fooled by other errors", () => {
		expect(isPasskeyPromptCancelled(named("TypeError"))).toBe(false);
		expect(isPasskeyPromptCancelled(null)).toBe(false);
		expect(isPasskeyPromptCancelled("AbortError")).toBe(false);
	});
});
