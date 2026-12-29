import type { gianoPaymasterAbi } from "@appliedblockchain/giano-contracts";
import type {
	Address,
	ContractFunctionArgs,
	ContractFunctionName,
	Hex,
} from "viem";
import {
	DEFAULT_ADMIN_ROLE,
	PAYMASTER_ROLES,
	type PaymasterRoleName,
} from "../roles";
import { toTenantId } from "../tenant-id";

/**
 * Every write `GianoPaymasterClient` sends, as data: the function, its arguments, the words an
 * error names the operation with, and the value it carries. The client's methods are one line
 * each over this list, so what a write sends can be read, and tested, without a chain.
 */

type WriteMutability = "nonpayable" | "payable";
type WriteName = ContractFunctionName<
	typeof gianoPaymasterAbi,
	WriteMutability
>;

/** One write, ready for the client to simulate and send. */
export type PaymasterWrite = {
	functionName: WriteName;
	args: readonly unknown[];
	/** What the write does, for `SignerRequiredError` and the translated revert. */
	operation: string;
	/** Wei sent with the call. Only the two payable functions carry any. */
	value?: bigint;
};

/** Checks the arguments against the ABI where the write is described, then forgets their type. */
const write = <TName extends WriteName>(
	functionName: TName,
	args: ContractFunctionArgs<typeof gianoPaymasterAbi, WriteMutability, TName>,
	operation: string,
	value?: bigint,
): PaymasterWrite => ({
	functionName,
	args: args as readonly unknown[],
	operation,
	value,
});

const roleHash = (role: PaymasterRoleName | "DEFAULT_ADMIN_ROLE"): Hex =>
	role === "DEFAULT_ADMIN_ROLE" ? DEFAULT_ADMIN_ROLE : PAYMASTER_ROLES[role];

export const paymasterWrites = {
	// --- tenant administration (TENANT_ADMIN_ROLE) ---------------------------------------------

	registerTenant(
		tenantId: string,
		withdrawAddress: Address,
		slug: string,
	): PaymasterWrite {
		const id = toTenantId(tenantId);
		return write(
			"registerTenant",
			[id, withdrawAddress, slug],
			`register tenant ${id}`,
		);
	},

	/** WITHDRAW_ADDRESS_ADMIN_ROLE, not TENANT_ADMIN_ROLE. */
	setTenantWithdrawAddress(
		tenantId: string,
		withdrawAddress: Address,
	): PaymasterWrite {
		const id = toTenantId(tenantId);
		return write(
			"setTenantWithdrawAddress",
			[id, withdrawAddress],
			`set the withdrawal address for tenant ${id}`,
		);
	},

	setTenantEnabled(tenantId: string, enabled: boolean): PaymasterWrite {
		const id = toTenantId(tenantId);
		return write(
			"setTenantEnabled",
			[id, enabled],
			`${enabled ? "enable" : "disable"} tenant ${id}`,
		);
	},

	// --- funding (anyone) and withdrawal (the tenant's own address) -----------------------------

	depositFor(tenantId: string, amountWei: bigint): PaymasterWrite {
		const id = toTenantId(tenantId);
		return write("depositFor", [id], `fund tenant ${id}`, amountWei);
	},

	withdrawTenant(
		tenantId: string,
		amountWei: bigint,
		to: Address,
	): PaymasterWrite {
		const id = toTenantId(tenantId);
		return write(
			"withdrawTenant",
			[id, amountWei, to],
			`withdraw from tenant ${id}`,
		);
	},

	/** FEE_COLLECTOR_ROLE. */
	withdrawFees(to: Address, amountWei: bigint): PaymasterWrite {
		return write("withdrawFees", [to, amountWei], "withdraw treasury fees");
	},

	// --- signing keys (SIGNER_ADMIN_ROLE) -------------------------------------------------------

	addSigner(signer: Address): PaymasterWrite {
		return write(
			"addSigner",
			[signer],
			`authorise sponsorship signer ${signer}`,
		);
	},

	removeSigner(signer: Address): PaymasterWrite {
		return write(
			"removeSigner",
			[signer],
			`revoke sponsorship signer ${signer}`,
		);
	},

	// --- fees (FEE_ADMIN_ROLE, timelocked) ------------------------------------------------------

	setDefaultFee(feeWei: bigint): PaymasterWrite {
		return write("setDefaultFee", [feeWei], "set the default platform fee");
	},

	/** A cleared override is sent with a zero fee, whatever fee was passed. */
	setTenantFee(
		tenantId: string,
		hasOverride: boolean,
		feeWei: bigint,
	): PaymasterWrite {
		const id = toTenantId(tenantId);
		return write(
			"setTenantFee",
			[id, hasOverride, hasOverride ? feeWei : 0n],
			`set the fee override for tenant ${id}`,
		);
	},

	// --- operational parameters (PARAM_ADMIN_ROLE) ----------------------------------------------

	setPostOpGasAllowance(gasUnits: number): PaymasterWrite {
		return write(
			"setPostOpGasAllowance",
			[gasUnits],
			"set the post-op gas allowance",
		);
	},

	setPenaltyBps(bps: number): PaymasterWrite {
		return write("setPenaltyBps", [bps], "set the penalty basis points");
	},

	// --- pause (PAUSER_ROLE) --------------------------------------------------------------------

	pause(): PaymasterWrite {
		return write("pause", [], "pause the paymaster");
	},

	unpause(): PaymasterWrite {
		return write("unpause", [], "unpause the paymaster");
	},

	// --- stake (STAKE_ADMIN_ROLE) ---------------------------------------------------------------

	addStake(amountWei: bigint, unstakeDelaySec: number): PaymasterWrite {
		return write("addStake", [unstakeDelaySec], "add stake", amountWei);
	},

	unlockStake(): PaymasterWrite {
		return write("unlockStake", [], "unlock the stake");
	},

	withdrawStake(to: Address): PaymasterWrite {
		return write("withdrawStake", [to], "withdraw the stake");
	},

	// --- upgrade (UPGRADER_ROLE, timelocked) ---------------------------------------------------

	upgradeToAndCall(implementation: Address, data: Hex): PaymasterWrite {
		return write(
			"upgradeToAndCall",
			[implementation, data],
			"upgrade the paymaster",
		);
	},

	// --- roles (ROLE_ADMIN, timelocked) ---------------------------------------------------------

	grantRole(role: PaymasterRoleName, account: Address): PaymasterWrite {
		return write(
			"grantRole",
			[PAYMASTER_ROLES[role], account],
			`grant ${role} to ${account}`,
		);
	},

	revokeRole(
		role: PaymasterRoleName | "DEFAULT_ADMIN_ROLE",
		account: Address,
	): PaymasterWrite {
		return write(
			"revokeRole",
			[roleHash(role), account],
			`revoke ${role} from ${account}`,
		);
	},

	renounceRole(
		role: PaymasterRoleName | "DEFAULT_ADMIN_ROLE",
		account: Address,
	): PaymasterWrite {
		return write("renounceRole", [roleHash(role), account], `renounce ${role}`);
	},
};
