import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
	invalidParams,
	originNotAllowed,
	popupBlocked,
	selfPaidNoFunds,
	unsupportedChain,
	userRejected,
} from "../src/lib/expected-errors.ts";

// QA-1 bug 3: a failure-lab control counts only its own failure as expected.
describe("expected-error matchers", () => {
	const closed = { name: "TransportRpcError", code: 4001, message: "closed" };
	const internal = {
		name: "TransportRpcError",
		code: -32603,
		message: "internal",
	};

	it("takes -32602 for a malformed request, and not the 4001 of a closed popup", () => {
		assert.equal(
			invalidParams({ name: "TransportRpcError", code: -32602, message: "" }),
			true,
		);
		assert.equal(invalidParams(closed), false);
		assert.equal(invalidParams(internal), false);
	});

	it("takes POPUP_BLOCKED only from the transport", () => {
		assert.equal(
			popupBlocked({
				name: "TransportError",
				code: "POPUP_BLOCKED",
				message: "",
			}),
			true,
		);
		assert.equal(popupBlocked(closed), false);
	});

	it("takes the handshake's 4902 for an unserved chain", () => {
		assert.equal(
			unsupportedChain({
				name: "UnsupportedChainError",
				code: 4902,
				reason: "unsupported-chain",
				message: "",
			}),
			true,
		);
		assert.equal(unsupportedChain(closed), false);
	});

	it("takes origin-not-allowed, not any handshake refusal", () => {
		assert.equal(
			originNotAllowed({
				name: "HandshakeRefusedError",
				reason: "origin-not-allowed",
				message: "",
			}),
			true,
		);
		assert.equal(
			originNotAllowed({ name: "HandshakeRefusedError", message: "" }),
			false,
		);
	});

	it("takes 4001 as a rejection and AA21 as a self-paid refusal", () => {
		assert.equal(userRejected(closed), true);
		assert.equal(userRejected(internal), false);
		assert.equal(
			selfPaidNoFunds({ ...internal, message: "AA21 didn't pay prefund" }),
			true,
		);
		assert.equal(selfPaidNoFunds(internal), false);
	});
});
