import {
	SponsorshipRefusedError,
	WalletApiError,
	WalletManagementApiError,
} from "@appliedblockchain/giano-wallet-core";
import { describe, expect, it } from "vitest";
import { errorInfo, failureCode } from "../src/failure-code";

describe("failureCode", () => {
	it("keeps too-many-pending, which wallet-api answers with a 429", () => {
		expect(
			failureCode(
				new WalletManagementApiError("too-many-pending", "at most 3", 429),
			),
		).toBe("too-many-pending");
	});

	it("names any other 429 and a 5xx by their kind, whatever code they carry", () => {
		expect(
			failureCode(new WalletManagementApiError("429", "slow down", 429)),
		).toBe("rate-limited");
		expect(
			failureCode(new WalletManagementApiError("rate-limited", "slow", 429)),
		).toBe("rate-limited");
		expect(
			failureCode(new WalletManagementApiError("internal", "boom", 500)),
		).toBe("unavailable");
	});

	it("gives the reason of a sponsorship refusal, also when another error wraps it", () => {
		const refusal = new SponsorshipRefusedError("no balance left", {
			reason: "insufficient-balance",
			code: -32007,
		});
		expect(failureCode(refusal)).toBe("insufficient-balance");
		expect(
			failureCode(
				new Error("user operation failed", {
					cause: new Error("estimate failed", { cause: refusal }),
				}),
			),
		).toBe("insufficient-balance");
	});
});

describe("failureCode for a refusal of the bundler relay", () => {
	/** A JSON-RPC error as viem raises it: the code on the innermost error, wrapped twice. */
	const relayError = (code: number, message: string) =>
		new Error("user operation failed", {
			cause: new Error("the bundler refused the request", {
				cause: Object.assign(new Error(message), { code }),
			}),
		});

	it.each([
		[-32020, "policy-rejected"],
		[-32021, "rate-limited"],
		[-32022, "duplicate"],
		[-32023, "unavailable"],
	])(
		"names %i as %s, the code the REST route's status gave",
		(code, expected) => {
			expect(failureCode(relayError(code, "refused"))).toBe(expected);
			// Also when nothing wraps it.
			expect(failureCode(Object.assign(new Error("refused"), { code }))).toBe(
				expected,
			);
		},
	);

	it("gives the same codes the REST route's answers gave", () => {
		// What `POST /v1/userops` answered for the same four refusals, as wallet-core's error carried it.
		const rest = (code: string, status: number) =>
			failureCode(new WalletApiError("refused", { code, status }));
		expect(failureCode(relayError(-32020, "x"))).toBe(
			rest("policy-rejected", 403),
		);
		expect(failureCode(relayError(-32021, "x"))).toBe(
			rest("rate-limited", 429),
		);
		expect(failureCode(relayError(-32022, "x"))).toBe(rest("duplicate", 409));
		expect(failureCode(relayError(-32023, "x"))).toBe(
			rest("bundler-unavailable", 503),
		);
		expect(failureCode(relayError(-32023, "x"))).toBe(
			rest("send-outcome-unknown", 504),
		);
	});

	it("leaves a bundler's own error, and any other JSON-RPC code, a network failure", () => {
		expect(failureCode(relayError(-32500, "AA21 didn't pay prefund"))).toBe(
			"network",
		);
		expect(failureCode(relayError(-32602, "invalid params"))).toBe("network");
		expect(failureCode(relayError(-32010, "chain mismatch"))).toBe("network");
	});

	it("keeps a sponsorship refusal and a cancelled prompt ahead of the relay's code", () => {
		const refusal = new SponsorshipRefusedError("no balance left", {
			reason: "insufficient-balance",
			code: -32007,
		});
		expect(
			failureCode(
				new Error("failed", {
					cause: Object.assign(new Error("slow down"), {
						code: -32021,
						cause: refusal,
					}),
				}),
			),
		).toBe("insufficient-balance");
	});
});

describe("errorInfo", () => {
	it("reads the message, code and status wallet-api's errors carry", () => {
		expect(
			errorInfo(new WalletManagementApiError("pending-expired", "gone", 410)),
		).toEqual({ message: "gone", code: "pending-expired", status: 410 });
	});

	it("leaves the code and status undefined on a plain error", () => {
		expect(errorInfo(new TypeError("Failed to fetch"))).toEqual({
			message: "Failed to fetch",
			code: undefined,
			status: undefined,
		});
	});
});
