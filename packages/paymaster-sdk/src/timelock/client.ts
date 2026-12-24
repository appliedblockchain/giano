import {
	encodeTimelockProposal,
	formatDuration,
	gianoPaymasterAbi,
	gianoTimelockAbi,
	paymasterSelector,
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
import {
	type Address,
	encodeFunctionData,
	type Hex,
	toHex,
	zeroAddress,
} from "viem";
import type { PaymasterPublicClient, PaymasterWalletClient } from "../client";
import { PaymasterSdkError } from "../errors";
import { ContractIo } from "../internal/contract";
import type { BlockRange, Page } from "../log-window";
import {
	PAYMASTER_ROLES,
	type PaymasterRoleName,
	roleName as paymasterRoleName,
} from "../roles";
import type { WriteResult } from "../types";
import {
	encodePaymasterCall,
	encodeTimelockSelfCall,
	type TimelockCallSpec,
	timelockCalls,
} from "./calls";
import { decodeTimelockCall } from "./decode";
import {
	assemble,
	latestBlock,
	ON_CHAIN_STATES,
	type TimelockLog,
} from "./operations";
import {
	TIMELOCK_ROLES,
	type TimelockRoleName,
	timelockRoleName,
} from "./roles";
import type {
	DecodedTimelockCall,
	ProposeOptions,
	TimelockClientConfig,
	TimelockConfig,
	TimelockOperation,
	TimelockOperationState,
	TimelockOperationsOptions,
	TimelockProposalDraft,
} from "./types";

/**
 * What a timelock enforces, as `assessHealth` and `delayShortfalls` take it: its `minDelay`, and
 * each timelocked function's effective delay.
 */
export function timelockDelays(config: TimelockConfig): TimelockDelays {
	const delays = { minDelay: Number(config.minDelay) } as TimelockDelays;
	for (const entry of config.functions)
		delays[entry.functionName] = Number(entry.effectiveDelay);
	return delays;
}

/**
 * Client for the paymaster's GianoTimelock.
 *
 * ```ts
 * const timelock = new GianoTimelockClient({ address, paymaster: paymaster.address, publicClient });
 * const proposal = await timelock.proposeSetDefaultFee(parseEther('0.0002'));
 * proposal.schedule;                       // calldata for the proposer
 * timelock.safeBatch(proposal);            // the Safe Transaction Builder file that sends it
 * const { operations } = await timelock.getOperations({ windows: 10 });
 * ```
 */
export class GianoTimelockClient {
	readonly address: Address;
	readonly paymaster: Address;
	readonly publicClient: PaymasterPublicClient;
	readonly walletClient?: PaymasterWalletClient;

	/** Reads, writes and log windows against the timelock; holds the log span and the gas limit. */
	private readonly io: ContractIo<
		typeof gianoTimelockAbi,
		typeof EXECUTION_ABI
	>;

	constructor(config: TimelockClientConfig) {
		this.address = config.address;
		this.paymaster = config.paymaster;
		this.publicClient = config.publicClient;
		this.walletClient = config.walletClient;
		this.io = new ContractIo({
			address: config.address,
			abi: gianoTimelockAbi,
			writeAbi: EXECUTION_ABI,
			publicClient: config.publicClient,
			walletClient: config.walletClient,
			logWindow: config.logWindow,
			writeGasLimit: config.writeGasLimit,
			lookupRoleName: (role) =>
				timelockRoleName(role) ?? paymasterRoleName(role),
		});
	}

	/** A copy of this client bound to a different (or a newly connected) wallet. */
	withWallet(walletClient: PaymasterWalletClient): GianoTimelockClient {
		return new GianoTimelockClient({
			address: this.address,
			paymaster: this.paymaster,
			publicClient: this.publicClient,
			walletClient,
			logWindow: this.io.logWindow,
			writeGasLimit: this.io.writeGasLimit,
		});
	}

	// -------------------------------------------------------------------------------------------
	// Reads — configuration
	// -------------------------------------------------------------------------------------------

	getMinDelay(): Promise<bigint> {
		return this.io.read("getMinDelay");
	}

	/** The delay a call to `functionName` on the paymaster waits: `max(minDelay, its own)`. */
	getEffectiveDelay(functionName: TimelockedFunctionName): Promise<bigint> {
		return this.io.read("getEffectiveDelay", [
			this.paymaster,
			paymasterSelector(functionName),
		]);
	}

	hasRole(role: TimelockRoleName, account: Address): Promise<boolean> {
		return this.io.read("hasRole", [TIMELOCK_ROLES[role], account]);
	}

	/** Whether anyone may execute a ready operation (`EXECUTOR_ROLE` held by `address(0)`). */
	executorsOpen(): Promise<boolean> {
		return this.hasRole("EXECUTOR_ROLE", zeroAddress);
	}

	/**
	 * The timelock's delays for every timelocked paymaster function, and whether it actually holds
	 * the roles it is meant to. One call, for a status screen.
	 */
	async getConfig(): Promise<TimelockConfig> {
		const [chainId, minDelay, executorsOpen, functions, held] =
			await Promise.all([
				this.publicClient.getChainId(),
				this.getMinDelay(),
				this.executorsOpen(),
				Promise.all(
					TIMELOCKED_FUNCTION_NAMES.map(async (functionName) => {
						const selector = paymasterSelector(functionName);
						const [functionDelay, effectiveDelay] = await Promise.all([
							this.io.read("getFunctionDelay", [this.paymaster, selector]),
							this.io.read("getEffectiveDelay", [this.paymaster, selector]),
						]);
						const { role, why } = TIMELOCKED_OPERATIONS[functionName];
						return {
							functionName,
							selector,
							role,
							why,
							functionDelay,
							effectiveDelay,
						};
					}),
				),
				Promise.all(
					TIMELOCKED_ROLES.map((role) =>
						this.publicClient.readContract({
							address: this.paymaster,
							abi: gianoPaymasterAbi,
							functionName: "hasRole",
							args: [PAYMASTER_ROLES[role], this.address],
						}),
					),
				),
			]);

		return {
			address: this.address,
			paymaster: this.paymaster,
			chainId,
			minDelay,
			functions,
			executorsOpen,
			holdsRole: Object.fromEntries(
				TIMELOCKED_ROLES.map((role, index) => [role, held[index]]),
			) as Record<TimelockedOperation["role"], boolean>,
		};
	}

	// -------------------------------------------------------------------------------------------
	// Reads — operations
	// -------------------------------------------------------------------------------------------

	/** The on-chain state of one operation. `cancelled` needs the logs; see {@link getOperations}. */
	async getOperationState(id: Hex): Promise<TimelockOperationState> {
		const state = await this.io.read("getOperationState", [id]);
		return ON_CHAIN_STATES[Number(state)] ?? "unset";
	}

	/**
	 * Operations scheduled, executed or cancelled within one or more windows of blocks, newest
	 * first, with the range that was read.
	 *
	 * Like every log read in this SDK this is a window, not the whole history — see
	 * `GianoPaymasterClient.getSponsorships`. One query per window covers all four timelock events,
	 * so reading back a week costs the same few queries whatever the timelock did in it. Each
	 * operation's state and ETA come from the contract, not the logs, so "ready" means ready now.
	 */
	async getOperations(
		options: TimelockOperationsOptions = {},
	): Promise<Page & { operations: readonly TimelockOperation[] }> {
		const windows = options.windows ?? 1;
		if (!Number.isSafeInteger(windows) || windows < 1)
			throw new RangeError(`windows must be a positive whole number`);

		const logs: TimelockLog[] = [];
		let page = await this.readLogs(options.range);
		const toBlock = page.toBlock;
		logs.push(...page.logs);
		for (let read = 1; read < windows && page.older; read++) {
			page = await this.readLogs(page.older);
			logs.push(...page.logs);
		}

		const operations = await Promise.all(
			assemble(logs).map((partial) => this.withState(partial)),
		);
		operations.sort((a, b) => Number(latestBlock(b) - latestBlock(a)));
		return {
			fromBlock: page.fromBlock,
			toBlock,
			older: page.older,
			operations,
		};
	}

	/** One operation, found in the windows {@link getOperations} reads. `undefined` if not there. */
	async findOperation(
		id: Hex,
		options: TimelockOperationsOptions = {},
	): Promise<TimelockOperation | undefined> {
		const { operations } = await this.getOperations(options);
		return operations.find(
			(operation) => operation.id.toLowerCase() === id.toLowerCase(),
		);
	}

	private async withState(
		partial: Omit<TimelockOperation, "state" | "readyAt">,
	): Promise<TimelockOperation> {
		const [state, timestamp] = await Promise.all([
			this.getOperationState(partial.id),
			this.io.read("getTimestamp", [partial.id]),
		]);
		return {
			...partial,
			calls: partial.calls.map((call) => ({
				...call,
				decoded: this.decodeCall(call.target, call.data),
			})),
			state:
				state === "unset" && partial.cancelledBlock !== undefined
					? "cancelled"
					: state,
			// The contract stores 1 for a done operation and 0 for none; neither is a time.
			readyAt:
				state === "waiting" || state === "ready"
					? Number(timestamp)
					: undefined,
		};
	}

	/** Every timelock event in one window, with the node's real span discovered on refusal. */
	private readLogs(range: Partial<BlockRange> | undefined) {
		return this.io.readLogs<TimelockLog>(range);
	}

	/**
	 * Decodes a call the timelock would make, against the paymaster or the timelock itself, into the
	 * function, its arguments and a sentence. `undefined` for any other target or an unknown selector
	 * — an operator should see raw calldata rather than a confident wrong reading of it.
	 */
	decodeCall(target: Address, data: Hex): DecodedTimelockCall | undefined {
		return decodeTimelockCall(target, data, {
			paymaster: this.paymaster,
			timelock: this.address,
		});
	}

	// -------------------------------------------------------------------------------------------
	// Proposals
	// -------------------------------------------------------------------------------------------

	/**
	 * Builds the proposal for any calls the timelock should make, with the delay read from the
	 * timelock (`getDelay` for one call, `getBatchDelay` for several) rather than from a profile
	 * that may have drifted from what it enforces.
	 *
	 * Sends nothing. The result carries the `schedule`, `execute` and `cancel` calldata, and
	 * {@link safeBatch} turns it into the file a Safe proposer uploads.
	 */
	async propose(
		calls: readonly TimelockCall[],
		options: ProposeOptions = {},
	): Promise<TimelockProposalDraft> {
		if (calls.length === 0)
			throw new PaymasterSdkError("a proposal needs at least one call");

		const [chainId, requiredDelay, head] = await Promise.all([
			this.publicClient.getChainId(),
			calls.length === 1
				? this.io.read("getDelay", [calls[0].target, calls[0].data])
				: this.io.read("getBatchDelay", [
						calls.map((call) => call.target),
						calls.map((call) => call.data),
					]),
			this.publicClient.getBlock(),
		]);

		const delay = options.delay ?? requiredDelay;
		if (delay < requiredDelay)
			throw new PaymasterSdkError(
				`a delay of ${formatDuration(delay)} is shorter than the ${formatDuration(requiredDelay)} the timelock requires for this proposal; it would refuse to schedule it`,
			);

		const proposal = encodeTimelockProposal({
			timelock: this.address,
			calls: [...calls],
			delay,
			salt: options.salt ?? randomSalt(),
			predecessor: options.predecessor,
		});

		// A caller-supplied salt can collide with an operation that already exists; the timelock
		// would refuse the schedule, so say so now rather than after a Safe has collected signatures.
		const existing = await this.getOperationState(proposal.id);
		if (existing !== "unset")
			throw new PaymasterSdkError(
				`operation ${proposal.id} already exists on the timelock (${existing}); propose it again with a different salt`,
			);

		const decoded = calls.map((call) =>
			this.decodeCall(call.target, call.data),
		);
		// The schedule lands in a block no earlier than now; a quiet devnet's head can lag the clock.
		const scheduledAt = Math.max(
			Number(head.timestamp),
			Math.floor(Date.now() / 1000),
		);
		return {
			...proposal,
			chainId,
			requiredDelay,
			readyAtIfScheduledNow: scheduledAt + Number(delay),
			summary: decoded
				.map(
					(entry, index) =>
						entry?.summary ??
						`call ${calls[index].target} with ${calls[index].data.slice(0, 10)}…`,
				)
				.join("; "),
			decoded,
		};
	}

	/** A paymaster call for {@link propose}. */
	paymasterCall(functionName: string, args: readonly unknown[]): TimelockCall {
		return encodePaymasterCall(this.paymaster, functionName, args);
	}

	/**
	 * A call on the timelock itself, for {@link propose}. The timelock administers itself: its delays
	 * and its own roles change only through an operation it executes, after its own delay.
	 */
	timelockCall(functionName: string, args: readonly unknown[]): TimelockCall {
		return encodeTimelockSelfCall(this.address, functionName, args);
	}

	/** One catalogue call ({@link timelockCalls}), proposed on its own. */
	private proposeCall(
		call: TimelockCallSpec,
		options?: ProposeOptions,
	): Promise<TimelockProposalDraft> {
		return this.propose(
			[
				call.contract === "paymaster"
					? this.paymasterCall(call.functionName, call.args)
					: this.timelockCall(call.functionName, call.args),
			],
			options,
		);
	}

	/** `updateDelay` on the timelock: the floor every operation waits. (the timelock itself) */
	proposeUpdateDelay(
		seconds: bigint,
		options?: ProposeOptions,
	): Promise<TimelockProposalDraft> {
		return this.proposeCall(timelockCalls.updateDelay(seconds), options);
	}

	/**
	 * `setFunctionDelay` on the timelock for one timelocked paymaster function. `0` removes its own
	 * delay, so it waits the minimum. (the timelock itself)
	 */
	proposeSetFunctionDelay(
		functionName: TimelockedFunctionName,
		seconds: bigint,
		options?: ProposeOptions,
	): Promise<TimelockProposalDraft> {
		return this.proposeCall(
			timelockCalls.setFunctionDelay(
				this.paymaster,
				paymasterSelector(functionName),
				seconds,
			),
			options,
		);
	}

	/** `grantRole` on the timelock: a new proposer, canceller or executor. (the timelock itself) */
	proposeGrantTimelockRole(
		role: TimelockRoleName,
		account: Address,
		options?: ProposeOptions,
	): Promise<TimelockProposalDraft> {
		return this.proposeCall(
			timelockCalls.grantTimelockRole(role, account),
			options,
		);
	}

	/** `revokeRole` on the timelock. (the timelock itself) */
	proposeRevokeTimelockRole(
		role: TimelockRoleName,
		account: Address,
		options?: ProposeOptions,
	): Promise<TimelockProposalDraft> {
		return this.proposeCall(
			timelockCalls.revokeTimelockRole(role, account),
			options,
		);
	}

	/** `cancel` calldata for an operation id, for a canceller that is a Safe — even one whose scheduling is not in the blocks read. */
	cancelCalldata(id: Hex): Hex {
		return encodeFunctionData({
			abi: gianoTimelockAbi,
			functionName: "cancel",
			args: [id],
		} as never);
	}

	/** `setDefaultFee`, through the timelock. (FEE_ADMIN_ROLE) */
	proposeSetDefaultFee(
		feeWei: bigint,
		options?: ProposeOptions,
	): Promise<TimelockProposalDraft> {
		return this.proposeCall(timelockCalls.setDefaultFee(feeWei), options);
	}

	/** `setTenantFee`, through the timelock. `hasOverride: false` clears it. (FEE_ADMIN_ROLE) */
	proposeSetTenantFee(
		tenantId: string,
		hasOverride: boolean,
		feeWei: bigint,
		options?: ProposeOptions,
	): Promise<TimelockProposalDraft> {
		// A cleared override is proposed with a zero fee, whatever the caller passed.
		return this.proposeCall(
			timelockCalls.setTenantFee(
				tenantId,
				hasOverride,
				hasOverride ? feeWei : 0n,
			),
			options,
		);
	}

	/** `setTenantWithdrawAddress`, through the timelock. (WITHDRAW_ADDRESS_ADMIN_ROLE) */
	proposeSetTenantWithdrawAddress(
		tenantId: string,
		withdrawAddress: Address,
		options?: ProposeOptions,
	): Promise<TimelockProposalDraft> {
		return this.proposeCall(
			timelockCalls.setTenantWithdrawAddress(tenantId, withdrawAddress),
			options,
		);
	}

	/** `grantRole` on the paymaster, through the timelock. (ROLE_ADMIN) */
	proposeGrantRole(
		role: PaymasterRoleName,
		account: Address,
		options?: ProposeOptions,
	): Promise<TimelockProposalDraft> {
		return this.proposeCall(timelockCalls.grantRole(role, account), options);
	}

	/** `revokeRole` on the paymaster, through the timelock. (ROLE_ADMIN) */
	proposeRevokeRole(
		role: PaymasterRoleName,
		account: Address,
		options?: ProposeOptions,
	): Promise<TimelockProposalDraft> {
		return this.proposeCall(timelockCalls.revokeRole(role, account), options);
	}

	/** `upgradeToAndCall` on the paymaster proxy, through the timelock. (UPGRADER_ROLE) */
	proposeUpgrade(
		implementation: Address,
		data: Hex = "0x",
		options?: ProposeOptions,
	): Promise<TimelockProposalDraft> {
		return this.proposeCall(
			timelockCalls.upgradeToAndCall(implementation, data),
			options,
		);
	}

	/**
	 * The Safe Transaction Builder file for one step of a proposal: `schedule` for the proposer
	 * Safe, `execute` once ready (when executors are restricted to the Safe), or `cancel`.
	 */
	safeBatch(
		proposal: TimelockProposalDraft,
		step: "schedule" | "execute" | "cancel" = "schedule",
	): SafeTransactionBatch {
		return safeTransactionBatch(proposal, {
			chainId: proposal.chainId,
			step,
			description: `${step[0].toUpperCase()}${step.slice(1)} on timelock ${proposal.timelock}: ${proposal.summary} (delay ${formatDuration(proposal.delay)})`,
		});
	}

	/**
	 * The proposal an operation was scheduled from, rebuilt from its logs: the `execute` and `cancel`
	 * calldata for a scheduled operation, for an executor or canceller that is a Safe. Only for a
	 * complete operation, whose calls, predecessor, salt and delay are all known.
	 */
	toProposal(operation: TimelockOperation): TimelockProposal {
		if (!operation.complete || operation.delay === undefined)
			throw new PaymasterSdkError(
				`operation ${operation.id} was scheduled before the blocks read, so its calls cannot be rebuilt from here; read further back`,
			);
		const proposal = encodeTimelockProposal({
			timelock: this.address,
			calls: operation.calls.map(({ target, value, data }) => ({
				target,
				value,
				data,
			})),
			delay: operation.delay,
			salt: operation.salt,
			predecessor: operation.predecessor,
		});
		// The id is a hash of exactly these fields, so a mismatch means the logs were misread.
		if (proposal.id.toLowerCase() !== operation.id.toLowerCase())
			throw new PaymasterSdkError(
				`rebuilt operation ${proposal.id} does not match ${operation.id}; its logs were not read completely`,
			);
		return proposal;
	}

	// -------------------------------------------------------------------------------------------
	// Writes
	// -------------------------------------------------------------------------------------------

	/**
	 * Executes a ready operation from its logs.
	 *
	 * Meant for a timelock whose executors are open, where any account may execute — the delay is
	 * the protection, not who presses the button. Takes an operation from {@link getOperations}, or
	 * an id to look up there; the calls, predecessor and salt are rebuilt from the scheduling logs,
	 * so nobody has to keep the original proposal around.
	 */
	async executeOperation(
		operation: TimelockOperation | Hex,
		options: TimelockOperationsOptions = {},
	): Promise<WriteResult> {
		const found =
			typeof operation === "string"
				? await this.findOperation(operation, options)
				: operation;
		const id = typeof operation === "string" ? operation : operation.id;
		if (!found)
			throw new PaymasterSdkError(
				`operation ${id} is not in the blocks read (${options.windows ?? 1} window(s) back from ${options.range?.toBlock ?? "the head"}); read further back to find its scheduling`,
			);
		if (!found.complete)
			throw new PaymasterSdkError(
				`operation ${id} was scheduled before the blocks read, so its calls cannot be rebuilt from here; read further back`,
			);
		if (found.state !== "ready")
			throw new PaymasterSdkError(
				found.state === "waiting" && found.readyAt
					? `operation ${id} is not ready until ${new Date(found.readyAt * 1000).toISOString()}`
					: `operation ${id} is ${found.state}, not ready to execute`,
			);

		// Rebuilding checks the logs hash back to the id, so nothing misread is ever executed.
		this.toProposal(found);
		const targets = found.calls.map((call) => call.target);
		const values = found.calls.map((call) => call.value);
		const payloads = found.calls.map((call) => call.data);
		// A zero value is sent as none.
		const sent = values.reduce((sum, each) => sum + each, 0n) || undefined;
		return found.calls.length === 1
			? this.io.send(
					"execute",
					[targets[0], values[0], payloads[0], found.predecessor, found.salt],
					`execute timelock operation ${id}`,
					sent,
				)
			: this.io.send(
					"executeBatch",
					[targets, values, payloads, found.predecessor, found.salt],
					`execute timelock operation ${id}`,
					sent,
				);
	}

	/**
	 * Schedules a proposal from the connected wallet. Only for a key that holds `PROPOSER_ROLE` — a
	 * devnet or a test. In production the proposer is a Safe: hand it {@link safeBatch} instead.
	 */
	schedule(proposal: TimelockProposal): Promise<WriteResult> {
		const targets = proposal.calls.map((call) => call.target);
		const values = proposal.calls.map((call) => call.value ?? 0n);
		const payloads = proposal.calls.map((call) => call.data);
		return proposal.calls.length === 1
			? this.io.send(
					"schedule",
					[
						targets[0],
						values[0],
						payloads[0],
						proposal.predecessor,
						proposal.salt,
						proposal.delay,
					],
					`schedule timelock operation ${proposal.id}`,
				)
			: this.io.send(
					"scheduleBatch",
					[
						targets,
						values,
						payloads,
						proposal.predecessor,
						proposal.salt,
						proposal.delay,
					],
					`schedule timelock operation ${proposal.id}`,
				);
	}

	/** Cancels a pending operation. Needs `CANCELLER_ROLE`, which the proposers hold. */
	cancel(id: Hex): Promise<WriteResult> {
		return this.io.send("cancel", [id], `cancel timelock operation ${id}`);
	}
}

/**
 * The timelock's ABI plus the paymaster's errors.
 *
 * An executed call that reverts in the paymaster bubbles the paymaster's own revert data out of
 * the timelock, so decoding against the timelock's ABI alone would turn `UnknownTenant` into an
 * unreadable selector. With the paymaster's errors alongside, the SDK's usual translation applies.
 */
const EXECUTION_ABI = [
	...gianoTimelockAbi,
	...gianoPaymasterAbi.filter(
		(item) =>
			item.type === "error" &&
			!gianoTimelockAbi.some(
				(own) => own.type === "error" && own.name === item.name,
			),
	),
];

function randomSalt(): Hex {
	const bytes = new Uint8Array(32);
	globalThis.crypto.getRandomValues(bytes);
	return toHex(bytes);
}
