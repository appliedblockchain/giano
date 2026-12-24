/**
 * The paymaster's timelock (G9), from the operator's side.
 *
 * Every paymaster function in `TIMELOCKED_OPERATIONS` — upgrades, role changes, withdrawal
 * addresses and fees — is gated by a role only the timelock holds on a handed-off deployment, so
 * it cannot be sent from a key at all. It is *proposed* (the timelock's `schedule`), waits out a
 * public delay during which tenants can see it coming, and is then *executed*. This module is what
 * lets an operator do that without hand-encoding calldata (R5): it reads the delays, builds each
 * proposal with the delay the timelock will actually demand, lists what is pending with its ETA,
 * and executes a ready operation from its own logs.
 *
 * It never assumes the proposer is a key that signs here. In production the proposer is a Safe
 * (R3), so a proposal is data — the `schedule` calldata, and the Safe Transaction Builder batch
 * that sends it — and sending it is the Safe's business. The writes on this client are for the
 * cases where a key legitimately acts: an executor role opened to anyone (`address(0)`), and a
 * devnet where one EOA holds everything.
 *
 * The policy itself — which functions are timelocked, by which role, and the encoders — lives in
 * `@appliedblockchain/giano-contracts` (`timelock.ts`) and is re-exported here rather than copied,
 * so this client, the deploy CLI and giano-doctor cannot disagree about it.
 */

export {
	encodeTimelockProposal,
	formatDuration,
	parseDelayList,
	parseDuration,
	type SafeTransactionBatch,
	safeTransactionBatch,
	TIMELOCKED_FUNCTION_NAMES,
	TIMELOCKED_OPERATIONS,
	TIMELOCKED_ROLES,
	type TimelockCall,
	type TimelockDelays,
	type TimelockedFunctionName,
	type TimelockedOperation,
	type TimelockProposal,
} from "@appliedblockchain/giano-contracts";

export {
	encodeTimelockCall,
	type TimelockCallBuilders,
	type TimelockCallSpec,
	type TimelockCallTargets,
	timelockCalls,
} from "./timelock/calls";
export { GianoTimelockClient, timelockDelays } from "./timelock/client";
export {
	TIMELOCK_ROLE_NAMES,
	TIMELOCK_ROLES,
	type TimelockRoleName,
	timelockRoleName,
} from "./timelock/roles";
export type {
	DecodedTimelockCall,
	ProposeOptions,
	TimelockClientConfig,
	TimelockConfig,
	TimelockFunctionDelay,
	TimelockOperation,
	TimelockOperationCall,
	TimelockOperationState,
	TimelockOperationsOptions,
	TimelockProposalDraft,
} from "./timelock/types";
