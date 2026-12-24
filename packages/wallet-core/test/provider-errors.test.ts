import { describe, expect, it } from "vitest";
import {
	GianoAccountOwnerError,
	GianoAddressMismatchError,
	GianoChainMismatchError,
	GianoError,
	GianoNotConnectedError,
	InvalidP256PublicKeyError,
	PendingAdditionKeyMismatchError,
	SEND_CALLS_ERRORS,
	SendCallsRequestError,
	SessionEndedError,
	SmartAccountDeploymentError,
	SponsorshipRefusedError,
	WaitForSmartAccountDeploymentError,
	WaitForSmartAccountDeploymentTimeoutError,
} from "../src";
import {
	assertConnected,
	assertOwnAddress,
	requireAccount,
} from "../src/provider/errors";

describe("typed provider errors", () => {
	it("carry a literal name, a numeric code and today's message", () => {
		const cases = [
			[
				new GianoNotConnectedError(),
				"GianoNotConnectedError",
				4900,
				"Giano not connected",
			],
			[
				new GianoAddressMismatchError(),
				"GianoAddressMismatchError",
				-32603,
				"Address mismatch",
			],
			[
				new GianoChainMismatchError(),
				"GianoChainMismatchError",
				-32603,
				"Chain mismatch",
			],
		] as const;
		for (const [error, name, code, message] of cases) {
			expect(error).toBeInstanceOf(Error);
			expect(error).toBeInstanceOf(GianoError);
			expect(error.name).toBe(name);
			expect(error.code).toBe(code);
			expect(error.message).toBe(message);
			expect(String(error.stack)).toContain(`${name}: ${message}`);
		}
	});

	it("keeps a custom message and the cause", () => {
		const cause = new Error("root");
		const error = new GianoNotConnectedError(
			"Giano not connected: no chain selected",
			{ cause },
		);
		expect(error.message).toBe("Giano not connected: no chain selected");
		expect(error.cause).toBe(cause);
		expect(error.code).toBe(4900);
	});

	it("requireAccount returns the account or throws not connected", () => {
		const account = { address: "0x1" };
		expect(requireAccount(account)).toBe(account);
		expect(() => requireAccount(null)).toThrow(GianoNotConnectedError);
		expect(() => requireAccount(undefined)).toThrow("Giano not connected");
		expect(() => assertConnected(null)).toThrow(GianoNotConnectedError);
		expect(() => assertConnected(account)).not.toThrow();
	});

	it("assertOwnAddress compares addresses without regard to case", () => {
		expect(() => assertOwnAddress("0xABCDEF", "0xabcdef")).not.toThrow();
		expect(() => assertOwnAddress("0xabcdee", "0xabcdef")).toThrow(
			GianoAddressMismatchError,
		);
		expect(() => assertOwnAddress("0xabcdee", "0xabcdef")).toThrow(
			"Address mismatch",
		);
	});
});

describe("names of the Giano error classes", () => {
	it("are the class names, as before they were literals", () => {
		const errors: [Error, string][] = [
			[new GianoError("x"), "GianoError"],
			[new GianoAccountOwnerError("x"), "GianoAccountOwnerError"],
			[new InvalidP256PublicKeyError("x"), "InvalidP256PublicKeyError"],
			[
				new PendingAdditionKeyMismatchError("x"),
				"PendingAdditionKeyMismatchError",
			],
			[
				new SendCallsRequestError(SEND_CALLS_ERRORS.BATCH_TOO_LARGE, "x"),
				"SendCallsRequestError",
			],
			[new SessionEndedError(), "SessionEndedError"],
			[new SmartAccountDeploymentError("x"), "SmartAccountDeploymentError"],
			[
				new SponsorshipRefusedError("x", {
					reason: "temporarily-unavailable",
					code: -32011,
				}),
				"SponsorshipRefusedError",
			],
			[
				new WaitForSmartAccountDeploymentError("x"),
				"WaitForSmartAccountDeploymentError",
			],
			[
				new WaitForSmartAccountDeploymentTimeoutError(5),
				"WaitForSmartAccountDeploymentTimeoutError",
			],
		];
		for (const [error, name] of errors) {
			expect(error.name).toBe(name);
			expect(error).toBeInstanceOf(GianoError);
			expect(String(error.stack).startsWith(`${name}: `)).toBe(true);
		}
	});
});
