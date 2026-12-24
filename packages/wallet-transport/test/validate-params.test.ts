import { describe, expect, it } from "vitest";
import { invalidParamsReason } from "../src/validate-params";

const TO = "0x2222222222222222222222222222222222222222";

describe("invalidParamsReason (QA-1 bugs 1 and 2)", () => {
	it.each([
		["eth_sendTransaction", [{ to: "0x1234" }]],
		["eth_sendTransaction", [{ to: TO, data: "hello" }]],
		["eth_sendTransaction", [{ to: TO, data: "0x123" }]],
		["giano_signedCall", [{}]],
		["giano_signedCall", [{ to: TO }]],
		["giano_signedCall", [{ data: "0x12" }]],
		["giano_signedCall", [{ to: TO, data: "0x" }]],
		["personal_sign", [["pay‮you"], TO]],
	])("refuses %s %j", (method, params) => {
		expect(invalidParamsReason(method, params)).toEqual(expect.any(String));
	});

	it.each([
		["eth_sendTransaction", [{ to: TO }]],
		["eth_sendTransaction", [{ to: TO, data: "0x", value: "0x1" }]],
		["eth_sendTransaction", [{ data: "0x6080" }]],
		["eth_sendTransaction", [{ to: TO.toUpperCase().replace("0X", "0x") }]],
		["giano_signedCall", [{ to: TO, data: "0x70a08231" }]],
		// Shapes left to the wallet's own checks.
		["eth_sendTransaction", undefined],
		["eth_sendTransaction", [null]],
		["eth_sendTransaction", [{ to: new String(TO) }]],
		["personal_sign", ["hello", TO]],
	])("accepts or leaves alone %s %j", (method, params) => {
		expect(invalidParamsReason(method, params)).toBeNull();
	});
});
