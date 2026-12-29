import { RPC_ERRORS } from "@appliedblockchain/giano-wallet-transport";
import { describe, expect, it } from "vitest";
import {
	connectHintsOf,
	inviteLabelOf,
	passkeyUserNameOf,
	pinBatch,
	pinSender,
	transactionCalls,
} from "../../src/host/params";

const ACCOUNT = "0x1111111111111111111111111111111111111111";
const OTHER = "0x2222222222222222222222222222222222222222";

describe("what the host reads off a request's params", () => {
	it("takes an invite's label only from [{ label }]", () => {
		expect(inviteLabelOf([{ label: "Maria" }])).toBe("Maria");
		expect(inviteLabelOf([{ label: "Maria" }, {}])).toBeNull();
		expect(inviteLabelOf({ label: "Maria" })).toBeNull();
		expect(inviteLabelOf([null])).toBeNull();
		expect(inviteLabelOf([{ label: "" }])).toBeNull();
	});

	it("ignores a name for the user that is missing or not valid, without failing", () => {
		expect(passkeyUserNameOf([{ passkeyUserName: "maria@example.com" }])).toBe(
			"maria@example.com",
		);
		expect(passkeyUserNameOf([{ passkeyUserName: 7 }])).toBeUndefined();
		expect(passkeyUserNameOf(undefined)).toBeUndefined();
	});

	it("drops the login hint of a connect that asks for a new account", () => {
		expect(connectHintsOf([{ loginHint: ACCOUNT }])).toEqual({
			loginHint: ACCOUNT,
			prompt: null,
		});
		expect(connectHintsOf([{ loginHint: ACCOUNT, prompt: "create" }])).toEqual({
			loginHint: null,
			prompt: "create",
		});
		expect(connectHintsOf(undefined)).toEqual({
			loginHint: null,
			prompt: null,
		});
	});
});

describe("what the host writes into the request the provider gets", () => {
	it("normalises the one call of a transaction, and refuses a value that is not an amount", () => {
		expect(transactionCalls([{ to: OTHER, value: 10 }])).toEqual([
			{ to: OTHER, value: "0xa", data: "0x" },
		]);
		expect(transactionCalls([{ data: "0x12" }])).toEqual([
			{ value: "0x0", data: "0x12" },
		]);
		for (const value of ["ten", -1, "-1"]) {
			expect(() => transactionCalls([{ to: OTHER, value }])).toThrow(
				expect.objectContaining({ code: RPC_ERRORS.INVALID_PARAMS }),
			);
		}
		expect(RPC_ERRORS.INVALID_PARAMS).toBe(-32602);
	});

	it("binds a batch to the checked account and the session's chain, and to nothing else of the request", () => {
		const calls = [{ to: OTHER as `0x${string}`, value: "0x0", data: "0x" }];
		expect(pinBatch(calls as never, 31337, ACCOUNT)).toEqual([
			{
				version: "2.0.0",
				chainId: "0x7a69",
				from: ACCOUNT,
				atomicRequired: true,
				calls,
			},
		]);
	});

	it("fills in the sender of a user operation to sign, and refuses another account's", () => {
		expect(
			pinSender(
				"giano_signUserOperation",
				[{ callData: "0x" }, "extra"],
				ACCOUNT,
			),
		).toEqual([{ callData: "0x", sender: ACCOUNT }, "extra"]);
		expect(() =>
			pinSender("giano_signUserOperation", [{ sender: OTHER }], ACCOUNT),
		).toThrow(expect.objectContaining({ code: RPC_ERRORS.UNAUTHORIZED }));
		const untouched = [{ sender: OTHER }];
		expect(pinSender("eth_sendTransaction", untouched, ACCOUNT)).toBe(
			untouched,
		);
	});
});
