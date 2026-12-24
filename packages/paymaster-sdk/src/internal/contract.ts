import { waitForReceipt } from "@appliedblockchain/giano-contracts";
import type {
	Abi,
	Account,
	Address,
	Chain,
	ContractFunctionArgs,
	ContractFunctionName,
	ContractFunctionReturnType,
	PublicClient,
	Transport,
	WalletClient,
} from "viem";
import {
	PaymasterSdkError,
	type RoleNameLookup,
	SignerRequiredError,
	translateContractError,
} from "../errors";
import { checkWriteGasLimit, prepareWrite } from "../gas";
import {
	type BlockRange,
	DEFAULT_LOG_WINDOW,
	readWindow,
	resolveWindow,
	type Windowed,
} from "../log-window";
import type { WriteResult } from "../types";

/**
 * The contract plumbing `GianoPaymasterClient` and `GianoTimelockClient` share: a typed read, the
 * simulate-then-send write with its error translation, and the windowed log read. Internal: not
 * exported from the package.
 */

type ReadMutability = "pure" | "view";
type WriteMutability = "nonpayable" | "payable";

// The same shapes `client.ts` exports as `PaymasterPublicClient` / `PaymasterWalletClient`; spelled
// out here so this module does not import the client that is built on it.
type IoPublicClient = PublicClient<Transport, Chain | undefined>;
type IoWalletClient = WalletClient<
	Transport,
	Chain | undefined,
	Account | undefined
>;

export type ContractIoConfig<TAbi extends Abi, TWriteAbi extends Abi> = {
	address: Address;
	/** Reads and log queries are made against this ABI. */
	abi: TAbi;
	/**
	 * Writes are simulated and sent against this one. Defaults to `abi`; the timelock passes its ABI
	 * with the paymaster's errors added, so a revert bubbling out of an executed call is decoded.
	 */
	writeAbi?: TWriteAbi;
	publicClient: IoPublicClient;
	walletClient?: IoWalletClient;
	/** Blocks one log read covers. Defaults to {@link DEFAULT_LOG_WINDOW}; narrows on refusal. */
	logWindow?: bigint;
	/** Sends writes with this gas limit, without simulating them. Checked here. */
	writeGasLimit?: bigint;
	/** Names the role in a missing-role revert. */
	lookupRoleName: RoleNameLookup;
};

export class ContractIo<
	const TAbi extends Abi,
	const TWriteAbi extends Abi = TAbi,
> {
	readonly address: Address;
	readonly abi: TAbi;
	readonly publicClient: IoPublicClient;
	readonly walletClient?: IoWalletClient;
	readonly writeGasLimit?: bigint;
	/**
	 * The span this node has actually served. Starts at the configured window and only ever narrows,
	 * so a provider with a tighter cap is discovered once rather than at every read.
	 */
	logWindow: bigint;

	private readonly writeAbi: Abi;
	private readonly lookupRoleName: RoleNameLookup;

	constructor(config: ContractIoConfig<TAbi, TWriteAbi>) {
		this.address = config.address;
		this.abi = config.abi;
		this.writeAbi = config.writeAbi ?? config.abi;
		this.publicClient = config.publicClient;
		this.walletClient = config.walletClient;
		this.logWindow = config.logWindow ?? DEFAULT_LOG_WINDOW;
		checkWriteGasLimit(config.writeGasLimit);
		this.writeGasLimit = config.writeGasLimit;
		this.lookupRoleName = config.lookupRoleName;
	}

	/** One view call. The function name and its arguments are checked against the ABI. */
	read<
		TName extends ContractFunctionName<TAbi, ReadMutability>,
		const TArgs extends ContractFunctionArgs<TAbi, ReadMutability, TName>,
	>(
		functionName: TName,
		...[args]: TArgs extends readonly [] ? [args?: TArgs] : [args: TArgs]
	): Promise<ContractFunctionReturnType<TAbi, ReadMutability, TName, TArgs>> {
		return this.publicClient.readContract({
			address: this.address,
			abi: this.abi,
			functionName,
			args: args ?? [],
		} as never) as Promise<
			ContractFunctionReturnType<TAbi, ReadMutability, TName, TArgs>
		>;
	}

	/**
	 * Simulate, then send.
	 *
	 * The simulation is not an optimisation — it is where the legible failure comes from. A write
	 * sent blind reverts on-chain and costs gas to learn "you do not hold FEE_COLLECTOR_ROLE";
	 * simulated first, the same fact arrives as a typed error before anything is signed.
	 */
	async send<TName extends ContractFunctionName<TWriteAbi, WriteMutability>>(
		functionName: TName,
		args: ContractFunctionArgs<TWriteAbi, WriteMutability, TName>,
		operation: string,
		value?: bigint,
	): Promise<WriteResult> {
		const walletClient = this.walletClient;
		if (!walletClient) throw new SignerRequiredError(operation);

		const account = walletClient.account;
		if (!account) {
			throw new PaymasterSdkError(
				`${operation} needs an account: the supplied wallet client has none. Pass one when creating it, or connect first.`,
			);
		}

		try {
			const request = await prepareWrite(
				this.publicClient,
				{
					address: this.address,
					abi: this.writeAbi,
					functionName,
					args,
					account,
					value,
					chain: walletClient.chain ?? this.publicClient.chain,
				},
				this.writeGasLimit,
			);
			const hash = await walletClient.writeContract(request as never);
			return {
				hash,
				wait: (confirmations?: number) =>
					waitForReceipt(this.publicClient, { hash, confirmations }),
			};
		} catch (error) {
			throw translateContractError(error, {
				operation,
				account: account.address,
				lookupRoleName: this.lookupRoleName,
			});
		}
	}

	/**
	 * The contract's logs over one window, with the node's real span discovered on refusal. With an
	 * `event` it is that event's logs, filtered on its indexed `args`; without, every event the ABI
	 * has. `T` is the caller's: a conditionally built filter widens viem's own type past usefulness.
	 */
	readLogs<T>(
		range: Partial<BlockRange> | undefined,
		event?: { eventName: string; args?: Record<string, unknown> },
	): Promise<Windowed<T>> {
		return resolveWindow(this.publicClient, range, this.logWindow).then(
			(resolved) =>
				readWindow<T>(
					resolved,
					({ fromBlock, toBlock }) =>
						this.publicClient.getContractEvents({
							address: this.address,
							abi: this.abi,
							...(event
								? { eventName: event.eventName, args: event.args }
								: undefined),
							fromBlock,
							toBlock,
						} as never) as unknown as Promise<readonly T[]>,
					(narrowed) => {
						this.logWindow = narrowed;
					},
				),
		);
	}
}
