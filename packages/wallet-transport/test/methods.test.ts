import { describe, expect, it } from "vitest";
import {
	WALLET_ACCOUNT_METHODS,
	WALLET_CONSENT_METHODS,
	WALLET_INTERNAL_METHODS,
	WALLET_METHOD_TABLE,
	WALLET_OPERATION_METHODS,
	WALLET_POPUP_METHODS,
	WALLET_TRANSACTION_METHODS,
	walletMethodsWhere,
} from "../src";

/**
 * The membership of every set, written out. These lists were maintained by hand in the connector
 * and in wallet-kit before the table existed; a change to one is a change of behaviour on the wire
 * (a method that leaves the popup set goes to the public RPC node) and must be made on purpose.
 */
describe("wallet method table", () => {
	it("popup methods: what the dApp-side provider sends to the wallet (connector WALLET_METHODS)", () => {
		expect([...WALLET_POPUP_METHODS]).toEqual([
			"eth_requestAccounts",
			"eth_sendTransaction",
			"wallet_sendCalls",
			"personal_sign",
			"eth_sign",
			"eth_signTypedData_v4",
			"eth_prepareUserOperation",
			"eth_signUserOperation",
			"eth_sendSignedUserOperation",
			"signed_eth_call",
			"giano_openWalletManagement",
			"giano_reviewPendingMembers",
			"giano_inviteMember",
		]);
	});

	it("consent methods (wallet-kit CONSENT_METHODS)", () => {
		expect([...WALLET_CONSENT_METHODS].sort()).toEqual(
			[
				"eth_sendTransaction",
				"wallet_sendCalls",
				"personal_sign",
				"eth_sign",
				"eth_signTypedData_v4",
				"eth_signUserOperation",
				"signed_eth_call",
			].sort(),
		);
	});

	it("transaction methods (wallet-kit TRANSACTION_METHODS)", () => {
		expect([...WALLET_TRANSACTION_METHODS].sort()).toEqual(
			["eth_sendTransaction", "wallet_sendCalls"].sort(),
		);
	});

	it("account methods (wallet-kit ACCOUNT_METHODS): the consent methods and two more", () => {
		expect([...WALLET_ACCOUNT_METHODS].sort()).toEqual(
			[
				"eth_sendTransaction",
				"wallet_sendCalls",
				"personal_sign",
				"eth_sign",
				"eth_signTypedData_v4",
				"eth_signUserOperation",
				"signed_eth_call",
				"eth_prepareUserOperation",
				"eth_sendSignedUserOperation",
			].sort(),
		);
		for (const method of WALLET_CONSENT_METHODS) {
			expect(WALLET_ACCOUNT_METHODS.has(method)).toBe(true);
		}
	});

	it("operation methods (wallet-kit OPERATION_METHODS)", () => {
		expect([...WALLET_OPERATION_METHODS].sort()).toEqual(
			[
				"eth_sendTransaction",
				"wallet_sendCalls",
				"eth_prepareUserOperation",
				"eth_signUserOperation",
				"eth_sendSignedUserOperation",
			].sort(),
		);
	});

	it("internal methods (wallet-kit INTERNAL_METHODS), none of which goes to the popup", () => {
		expect([...WALLET_INTERNAL_METHODS].sort()).toEqual(
			["giano_clearAccount", "giano_restoreAccount"].sort(),
		);
		for (const method of WALLET_INTERNAL_METHODS) {
			expect(WALLET_POPUP_METHODS.has(method)).toBe(false);
		}
	});

	it("holds exactly these methods", () => {
		expect(Object.keys(WALLET_METHOD_TABLE).sort()).toEqual(
			[...WALLET_POPUP_METHODS, ...WALLET_INTERNAL_METHODS].sort(),
		);
		expect(Object.keys(WALLET_METHOD_TABLE)).toHaveLength(15);
	});

	it("walletMethodsWhere derives a set from the traits", () => {
		expect([
			...walletMethodsWhere((traits) => traits.consent === "signature"),
		]).toEqual([
			"personal_sign",
			"eth_sign",
			"eth_signTypedData_v4",
			"eth_signUserOperation",
			"signed_eth_call",
		]);
	});
});
