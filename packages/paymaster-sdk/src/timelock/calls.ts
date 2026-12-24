import {
	formatDuration,
	gianoPaymasterAbi,
	gianoTimelockAbi,
	paymasterSelector,
	TIMELOCKED_FUNCTION_NAMES,
	type TimelockCall,
} from "@appliedblockchain/giano-contracts";
import {
	type Address,
	encodeFunctionData,
	formatEther,
	type Hex,
	isAddressEqual,
} from "viem";
import {
	PAYMASTER_ROLES,
	type PaymasterRoleName,
	roleName as paymasterRoleName,
} from "../roles";
import { toTenantId, toTenantUuid } from "../tenant-id";
import {
	TIMELOCK_ROLES,
	type TimelockRoleName,
	timelockRoleName,
} from "./roles";

/**
 * The catalogue of calls an operator proposes through the timelock: each one's contract, function
 * and arguments, with the sentence that describes it beside it. `GianoTimelockClient`'s `propose*`
 * methods, the operator CLI and the admin console all build their calls from this list, and
 * `GianoTimelockClient.decodeCall` reads its sentences from it, so a call is encoded and described
 * in one place.
 */

/** A call before it is encoded: which contract, which function, which arguments. */
export type TimelockCallSpec = {
	/** `paymaster` for the proxy the timelock administers, `timelock` for the timelock itself. */
	contract: "paymaster" | "timelock";
	functionName: string;
	args: readonly unknown[];
};

/** The addresses a {@link TimelockCallSpec} is encoded against. */
export type TimelockCallTargets = { paymaster: Address; timelock: Address };

/** What a sentence needs beyond the arguments: the paymaster the timelock administers. */
type SummaryContext = { paymaster: Address };

type CatalogueEntry = {
	contract: TimelockCallSpec["contract"];
	functionName: string;
	/** The sentence for a decoded call to this function, from its decoded arguments. */
	summary: (args: readonly unknown[], context: SummaryContext) => string;
};

const tenant = (id: unknown): string => {
	try {
		return toTenantUuid(id as Hex);
	} catch {
		return String(id);
	}
};

const paymasterRole = (hash: unknown): string =>
	paymasterRoleName(hash as Hex) ?? String(hash);

const timelockRole = (hash: unknown): string =>
	timelockRoleName(hash as Hex) ?? String(hash);

/**
 * Every call with a sentence of its own, keyed by the name its builder has in
 * {@link timelockCalls}. `renounceRole` has a sentence and no builder: it is not proposed from
 * here, but an operation that makes the timelock give up a role must still read as what it is.
 */
const CATALOGUE = {
	setDefaultFee: {
		contract: "paymaster",
		functionName: "setDefaultFee",
		summary: (args) =>
			`set the default fee to ${formatEther(args[0] as bigint)} ETH`,
	},
	setTenantFee: {
		contract: "paymaster",
		functionName: "setTenantFee",
		summary: (args) =>
			args[1]
				? `set tenant ${tenant(args[0])}'s fee to ${formatEther(args[2] as bigint)} ETH`
				: `clear tenant ${tenant(args[0])}'s fee override`,
	},
	setTenantWithdrawAddress: {
		contract: "paymaster",
		functionName: "setTenantWithdrawAddress",
		summary: (args) =>
			`point tenant ${tenant(args[0])}'s withdrawals at ${args[1]}`,
	},
	grantRole: {
		contract: "paymaster",
		functionName: "grantRole",
		summary: (args) =>
			`grant ${paymasterRole(args[0])} on the paymaster to ${args[1]}`,
	},
	revokeRole: {
		contract: "paymaster",
		functionName: "revokeRole",
		summary: (args) =>
			`revoke ${paymasterRole(args[0])} on the paymaster from ${args[1]}`,
	},
	renounceRole: {
		contract: "paymaster",
		functionName: "renounceRole",
		summary: (args) =>
			`renounce ${paymasterRole(args[0])} on the paymaster (held by ${args[1]})`,
	},
	upgradeToAndCall: {
		contract: "paymaster",
		functionName: "upgradeToAndCall",
		summary: (args) =>
			`upgrade the paymaster to ${args[0]}${args[1] && args[1] !== "0x" ? " and call it" : ""}`,
	},
	setFunctionDelay: {
		contract: "timelock",
		functionName: "setFunctionDelay",
		summary: (args, { paymaster }) => {
			const [target, selector, delay] = args as [Address, Hex, bigint];
			const name = isAddressEqual(target, paymaster)
				? TIMELOCKED_FUNCTION_NAMES.find(
						(candidate) => paymasterSelector(candidate) === selector,
					)
				: undefined;
			return `set the delay of ${name ?? `${selector} on ${target}`} to ${formatDuration(delay)}`;
		},
	},
	updateDelay: {
		contract: "timelock",
		functionName: "updateDelay",
		summary: (args) =>
			`set the timelock's minimum delay to ${formatDuration(args[0] as bigint)}`,
	},
	grantTimelockRole: {
		contract: "timelock",
		functionName: "grantRole",
		summary: (args) =>
			`grant ${timelockRole(args[0])} on the timelock to ${args[1]}`,
	},
	revokeTimelockRole: {
		contract: "timelock",
		functionName: "revokeRole",
		summary: (args) =>
			`revoke ${timelockRole(args[0])} on the timelock from ${args[1]}`,
	},
} as const satisfies Record<string, CatalogueEntry>;

const spec = (
	name: keyof typeof CATALOGUE,
	args: readonly unknown[],
): TimelockCallSpec => {
	const { contract, functionName } = CATALOGUE[name];
	return { contract, functionName, args };
};

/** The builders of {@link timelockCalls}, one per call an operator proposes. */
export type TimelockCallBuilders = {
	/** `setDefaultFee` on the paymaster. (FEE_ADMIN_ROLE) */
	setDefaultFee(feeWei: bigint): TimelockCallSpec;
	/**
	 * `setTenantFee` on the paymaster. The fee is encoded as given, also when `hasOverride` is
	 * false: a caller that wants a cleared override to carry a zero fee passes zero. (FEE_ADMIN_ROLE)
	 */
	setTenantFee(
		tenantId: string,
		hasOverride: boolean,
		feeWei: bigint,
	): TimelockCallSpec;
	/** `setTenantWithdrawAddress` on the paymaster. (WITHDRAW_ADDRESS_ADMIN_ROLE) */
	setTenantWithdrawAddress(
		tenantId: string,
		withdrawAddress: Address,
	): TimelockCallSpec;
	/** `grantRole` on the paymaster. (ROLE_ADMIN) */
	grantRole(role: PaymasterRoleName, account: Address): TimelockCallSpec;
	/** `revokeRole` on the paymaster. (ROLE_ADMIN) */
	revokeRole(role: PaymasterRoleName, account: Address): TimelockCallSpec;
	/** `upgradeToAndCall` on the paymaster proxy. (UPGRADER_ROLE) */
	upgradeToAndCall(implementation: Address, data: Hex): TimelockCallSpec;
	/** `updateDelay` on the timelock: the floor every operation waits. */
	updateDelay(seconds: bigint): TimelockCallSpec;
	/**
	 * `setFunctionDelay` on the timelock, for the function with `selector` on `target` (the
	 * paymaster). `0` removes the function's own delay, so it waits the minimum.
	 */
	setFunctionDelay(
		target: Address,
		selector: Hex,
		seconds: bigint,
	): TimelockCallSpec;
	/** `grantRole` on the timelock: a new proposer, canceller or executor. */
	grantTimelockRole(role: TimelockRoleName, account: Address): TimelockCallSpec;
	/** `revokeRole` on the timelock. */
	revokeTimelockRole(
		role: TimelockRoleName,
		account: Address,
	): TimelockCallSpec;
};

/**
 * One builder per call an operator proposes through the timelock. Pure: each returns the contract,
 * function and arguments, and {@link encodeTimelockCall} turns that into the call itself.
 */
export const timelockCalls: TimelockCallBuilders = {
	setDefaultFee: (feeWei) => spec("setDefaultFee", [feeWei]),
	setTenantFee: (tenantId, hasOverride, feeWei) =>
		spec("setTenantFee", [toTenantId(tenantId), hasOverride, feeWei]),
	setTenantWithdrawAddress: (tenantId, withdrawAddress) =>
		spec("setTenantWithdrawAddress", [toTenantId(tenantId), withdrawAddress]),
	grantRole: (role, account) =>
		spec("grantRole", [PAYMASTER_ROLES[role], account]),
	revokeRole: (role, account) =>
		spec("revokeRole", [PAYMASTER_ROLES[role], account]),
	upgradeToAndCall: (implementation, data) =>
		spec("upgradeToAndCall", [implementation, data]),
	updateDelay: (seconds) => spec("updateDelay", [seconds]),
	setFunctionDelay: (target, selector, seconds) =>
		spec("setFunctionDelay", [target, selector, seconds]),
	grantTimelockRole: (role, account) =>
		spec("grantTimelockRole", [TIMELOCK_ROLES[role], account]),
	revokeTimelockRole: (role, account) =>
		spec("revokeTimelockRole", [TIMELOCK_ROLES[role], account]),
};

/** Encodes a paymaster function call for the timelock to make on `paymaster`. */
export function encodePaymasterCall(
	paymaster: Address,
	functionName: string,
	args: readonly unknown[],
): TimelockCall {
	return {
		target: paymaster,
		data: encodeFunctionData({
			abi: gianoPaymasterAbi,
			functionName,
			args,
		} as never),
	};
}

/** Encodes a call the timelock makes on itself, at `timelock`. */
export function encodeTimelockSelfCall(
	timelock: Address,
	functionName: string,
	args: readonly unknown[],
): TimelockCall {
	return {
		target: timelock,
		data: encodeFunctionData({
			abi: gianoTimelockAbi,
			functionName,
			args,
		} as never),
	};
}

/** The encoded call for a {@link TimelockCallSpec}: its target and calldata. */
export function encodeTimelockCall(
	call: TimelockCallSpec,
	targets: TimelockCallTargets,
): TimelockCall {
	return call.contract === "paymaster"
		? encodePaymasterCall(targets.paymaster, call.functionName, call.args)
		: encodeTimelockSelfCall(targets.timelock, call.functionName, call.args);
}

const SUMMARY_BY_FUNCTION: ReadonlyMap<string, CatalogueEntry["summary"]> =
	new Map(
		Object.values<CatalogueEntry>(CATALOGUE).map((entry) => [
			`${entry.contract}.${entry.functionName}`,
			entry.summary,
		]),
	);

/** A sentence for a decoded call. Unknown functions fall back to their name and raw arguments. */
export function summariseCall(
	contract: "paymaster" | "timelock",
	functionName: string,
	args: readonly unknown[],
	paymaster: Address,
): string {
	const summary = SUMMARY_BY_FUNCTION.get(`${contract}.${functionName}`);
	return summary
		? summary(args, { paymaster })
		: `${functionName}(${args.map(String).join(", ")}) on the ${contract}`;
}
