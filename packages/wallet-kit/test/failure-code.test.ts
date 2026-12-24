import {
	SponsorshipRefusedError,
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
