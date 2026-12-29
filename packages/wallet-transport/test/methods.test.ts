import { describe, expect, it } from "vitest";
import {
	canonicalWalletMethod,
	isWalletMethod,
	WALLET_ACCOUNT_METHODS,
	WALLET_CHAIN_READ_METHODS,
	WALLET_CONSENT_METHODS,
	WALLET_INTERNAL_METHODS,
	WALLET_METHOD_ALIASES,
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
			"giano_prepareUserOperation",
			"giano_signUserOperation",
			"giano_sendSignedUserOperation",
			"giano_signedCall",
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
				"giano_signUserOperation",
				"giano_signedCall",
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
				"giano_signUserOperation",
				"giano_signedCall",
				"giano_prepareUserOperation",
				"giano_sendSignedUserOperation",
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
				"giano_prepareUserOperation",
				"giano_signUserOperation",
				"giano_sendSignedUserOperation",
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
			[
				...WALLET_POPUP_METHODS,
				...WALLET_INTERNAL_METHODS,
				// Neither opens a popup of its own, asks consent or is internal.
				"giano_waitForUserOperationReceipt",
				"giano_getSignOutHandle",
			].sort(),
		);
		expect(Object.keys(WALLET_METHOD_TABLE)).toHaveLength(17);
	});

	it("names every method that no Ethereum standard defines giano_* (B7)", () => {
		const standard =
			/^(eth_(requestAccounts|sendTransaction|sign|signTypedData_v4)|personal_sign|wallet_sendCalls)$/;
		for (const method of Object.keys(WALLET_METHOD_TABLE)) {
			if (standard.test(method)) continue;
			expect(method).toMatch(/^giano_[a-zA-Z]+$/);
		}
		for (const method of [
			"giano_signedCall",
			"giano_prepareUserOperation",
			"giano_signUserOperation",
			"giano_sendSignedUserOperation",
			"giano_waitForUserOperationReceipt",
			"giano_getSignOutHandle",
		]) {
			expect(isWalletMethod(method)).toBe(true);
		}
	});

	it("gives the two methods that were outside the table no trait: no popup, consent, grant or internal", () => {
		for (const method of [
			"giano_waitForUserOperationReceipt",
			"giano_getSignOutHandle",
		] as const) {
			expect(WALLET_METHOD_TABLE[method]).toEqual({
				popup: false,
				consent: null,
				account: false,
				operation: false,
				internal: false,
			});
		}
	});

	it("walletMethodsWhere derives a set from the traits", () => {
		expect([
			...walletMethodsWhere((traits) => traits.consent === "signature"),
		]).toEqual([
			"personal_sign",
			"eth_sign",
			"eth_signTypedData_v4",
			"giano_signUserOperation",
			"giano_signedCall",
		]);
	});
});

describe("the former method names (B7)", () => {
	it("maps each of the five former names to its giano_* name, which is in the table", () => {
		expect(WALLET_METHOD_ALIASES).toEqual({
			signed_eth_call: "giano_signedCall",
			eth_prepareUserOperation: "giano_prepareUserOperation",
			eth_signUserOperation: "giano_signUserOperation",
			eth_sendSignedUserOperation: "giano_sendSignedUserOperation",
			waitForUserOperationReceipt: "giano_waitForUserOperationReceipt",
		});
		for (const [former, current] of Object.entries(WALLET_METHOD_ALIASES)) {
			expect(isWalletMethod(former)).toBe(false);
			expect(isWalletMethod(current)).toBe(true);
			expect(canonicalWalletMethod(former)).toBe(current);
			expect(canonicalWalletMethod(current)).toBe(current);
		}
	});

	it("gives a former name the traits of the name it stands for", () => {
		expect(WALLET_CONSENT_METHODS.has("eth_signUserOperation")).toBe(false);
		expect(
			WALLET_CONSENT_METHODS.has(
				canonicalWalletMethod("eth_signUserOperation"),
			),
		).toBe(true);
		expect(
			WALLET_ACCOUNT_METHODS.has(canonicalWalletMethod("signed_eth_call")),
		).toBe(true);
	});

	it("leaves every other name as it is, inherited object keys included", () => {
		for (const method of [
			"eth_call",
			"giano_somethingNew",
			"constructor",
			"toString",
			"__proto__",
			"",
		]) {
			expect(canonicalWalletMethod(method)).toBe(method);
			expect(isWalletMethod(method)).toBe(false);
		}
	});
});

describe("chain reads (B7)", () => {
	it("lists the read-only node methods a wallet forwards, and nothing that spends or signs", () => {
		expect([...WALLET_CHAIN_READ_METHODS].sort()).toEqual(
			[
				"eth_call",
				"eth_getCode",
				"eth_getBalance",
				"eth_getStorageAt",
				"eth_getTransactionCount",
				"eth_estimateGas",
				"eth_gasPrice",
				"eth_maxPriorityFeePerGas",
				"eth_feeHistory",
				"eth_blockNumber",
				"eth_getBlockByNumber",
				"eth_getBlockByHash",
				"eth_getTransactionByHash",
				"eth_getTransactionReceipt",
				"eth_getLogs",
				"net_version",
			].sort(),
		);
		for (const method of [
			"eth_sendRawTransaction",
			"eth_sendTransaction",
			"eth_sendUserOperation",
			"giano_somethingNew",
			...Object.keys(WALLET_METHOD_TABLE),
			...Object.keys(WALLET_METHOD_ALIASES),
		]) {
			expect(WALLET_CHAIN_READ_METHODS.has(method)).toBe(false);
		}
	});
});
