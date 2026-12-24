import type {
	TimelockedFunctionName,
	TimelockedOperation,
	TimelockProposal,
} from "@appliedblockchain/giano-contracts";
import type { Address, Hash, Hex } from "viem";
import type { PaymasterPublicClient, PaymasterWalletClient } from "../client";
import type { BlockRange } from "../log-window";

/**
 * Where an operation is.
 *
 * The first four are `TimelockController.getOperationState`. `cancelled` is not a state the
 * contract has — cancelling deletes the operation, which reads back as `unset` — and is recovered
 * from the `Cancelled` log, because "it was cancelled" and "it never existed" are different answers
 * for an operator who proposed it.
 */
export type TimelockOperationState =
	| "unset"
	| "waiting"
	| "ready"
	| "done"
	| "cancelled";

/** One timelocked paymaster function's delay, as the timelock will enforce it. */
export type TimelockFunctionDelay = {
	functionName: TimelockedFunctionName;
	selector: Hex;
	/** The paymaster role the timelock holds to make this call. */
	role: TimelockedOperation["role"];
	/** Why it is timelocked, in the policy's words. */
	why: string;
	/** The function's own configured delay; 0 when it has none and falls back to `minDelay`. */
	functionDelay: bigint;
	/** What a proposal must wait: `max(minDelay, functionDelay)`. */
	effectiveDelay: bigint;
};

export type TimelockConfig = {
	address: Address;
	paymaster: Address;
	chainId: number;
	/** The floor every operation waits, and the delay of any call without its own. */
	minDelay: bigint;
	functions: readonly TimelockFunctionDelay[];
	/**
	 * True when `EXECUTOR_ROLE` is held by `address(0)`, so anyone may execute a ready operation —
	 * which is what makes {@link GianoTimelockClient.executeOperation} usable from any key.
	 */
	executorsOpen: boolean;
	/**
	 * Whether the timelock holds each timelocked paymaster role. All true once the deployment has
	 * been handed off; a false entry means that role's functions are still sent from a key.
	 */
	holdsRole: Record<TimelockedOperation["role"], boolean>;
};

/** A call decoded against the paymaster or the timelock, with a sentence for a person. */
export type DecodedTimelockCall = {
	contract: "paymaster" | "timelock";
	functionName: string;
	args: readonly unknown[];
	/** e.g. `set the default fee to 0.0001 ETH`. */
	summary: string;
};

export type TimelockOperationCall = {
	target: Address;
	value: bigint;
	data: Hex;
	/** Absent for a call this client cannot decode — an unknown target or selector. */
	decoded?: DecodedTimelockCall;
};

/** A scheduled operation, reassembled from the timelock's logs and its on-chain state. */
export type TimelockOperation = {
	id: Hex;
	calls: readonly TimelockOperationCall[];
	predecessor: Hex;
	salt: Hex;
	/** The delay it was scheduled with, in seconds. Unknown when its scheduling predates the window. */
	delay?: bigint;
	state: TimelockOperationState;
	/**
	 * Unix seconds from which it can execute (`getTimestamp`). Present while it is waiting or ready;
	 * the contract forgets it once the operation is done or cancelled.
	 */
	readyAt?: number;
	scheduledBlock?: bigint;
	scheduledTransaction?: Hash;
	executedBlock?: bigint;
	executedTransaction?: Hash;
	cancelledBlock?: bigint;
	cancelledTransaction?: Hash;
	/**
	 * True when every call's scheduling log was in the window, so the calls, predecessor and salt
	 * are known exactly and the operation can be executed from here. An operation scheduled before
	 * the window and executed or cancelled within it is still listed, with what its later logs say.
	 */
	complete: boolean;
};

/** A proposal ready to hand to a proposer, with what a person needs to review it. */
export type TimelockProposalDraft = TimelockProposal & {
	chainId: number;
	/** The least delay the timelock will accept for these calls (`getDelay` / `getBatchDelay`). */
	requiredDelay: bigint;
	/** Unix seconds it would become executable if scheduled in the latest block. */
	readyAtIfScheduledNow: number;
	/** One line per call, from the decoded calldata. */
	summary: string;
	decoded: readonly (DecodedTimelockCall | undefined)[];
};

export type ProposeOptions = {
	/**
	 * Defaults to a random salt, because the operation id is a hash of the calls and the salt: a
	 * second proposal of the same change under the same salt is the same id, and the timelock
	 * refuses to schedule an id it has seen. Pass one to reproduce a proposal exactly.
	 */
	salt?: Hex;
	predecessor?: Hex;
	/** Seconds. Defaults to the delay the timelock requires; anything shorter is refused here. */
	delay?: bigint;
};

export type TimelockClientConfig = {
	/** The GianoTimelock. */
	address: Address;
	/** The paymaster proxy whose timelocked roles it holds. Its delays are keyed on this target. */
	paymaster: Address;
	publicClient: PaymasterPublicClient;
	/** Only needed to execute (or, where a key is a proposer, schedule or cancel). */
	walletClient?: PaymasterWalletClient;
	/** As on `GianoPaymasterClient`: the span one log read covers, narrowed on refusal. */
	logWindow?: bigint;
	/** As on `GianoPaymasterClient`. */
	writeGasLimit?: bigint;
};

export type TimelockOperationsOptions = {
	/** The newest window to read. Defaults to the one ending at the head. */
	range?: Partial<BlockRange>;
	/**
	 * Consecutive windows to read, newest first. Defaults to 1. An operation's logs span from its
	 * scheduling to its execution — at least its delay apart — so a list meant to show what is
	 * pending should read back at least as far as the longest delay.
	 */
	windows?: number;
};
