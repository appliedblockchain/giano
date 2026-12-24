import type {
	Address,
	Call,
	Chain,
	EIP1193EventMap,
	EIP1193Provider,
	EIP1193RequestFn,
	EIP1474Methods,
	ExactPartial,
	Hash,
	Hex,
	RpcTransactionRequest,
	TransactionRequest,
	Transport,
} from "viem";
import type {
	BundlerClient,
	SendUserOperationParameters,
	SmartAccount,
	UserOperation,
	UserOperationReceipt,
} from "viem/account-abstraction";
import type { GianoSmartAccountImplementation } from "../account";
import type { GianoEntryPointVersion } from "../giano-entry-point";
import type { GianoLogger } from "../logger";
import type { PasskeyDevicePreference } from "../passkey-device-preference";
import type { GianoProviderInjection } from "../provider-injection";

export type PrepareUserOperationOptions = Partial<
	Omit<
		SendUserOperationParameters<
			SmartAccount<GianoSmartAccountImplementation>,
			undefined,
			TransactionRequest[]
		>,
		"account" | "calls" | "callData"
	>
>;

/**
 * One chain a provider serves, with everything that is bound to it. One entry per chain, so a
 * chain cannot be configured for reads and not for submission: submission is a chain-bound
 * resource, and no operation for one chain may ever be submitted through another chain's endpoint
 * (MC-43, MC-58).
 */
export type GianoProviderChain = {
	chain: Chain;
	/** The read transport of this chain's node. */
	transport: Transport;
	/**
	 * This chain's bundler client. The provider submits every user operation through it. Give it
	 * `userOperation.estimateFeesPerGas` unless the provider gets `estimateFeesPerGas`: one of the
	 * two is required, so fees are resolved before the paymaster hooks run (WK-04).
	 */
	bundler: BundlerClient;
	/**
	 * The factory on this chain. Per chain even though address identity (MC-19) makes the values
	 * equal on a canonical deployment: a deployment that is NOT address-identical must still be
	 * expressible.
	 */
	factoryAddress: Address;
};

export type CreateGianoProviderParams = {
	passkeyDevicePreference?: PasskeyDevicePreference;
	/** The chain the provider starts on. It must be one of `chains`. */
	initialChainId: number;
	/**
	 * The chains the provider serves. Checked when the provider is created: an empty list, a chain
	 * listed twice, an entry that lacks a field, or an `initialChainId` that is not listed fails
	 * there, with the chain id and the field in the message.
	 */
	chains: readonly GianoProviderChain[];
	injection: GianoProviderInjection;
	/** Optional logger; defaults to silent-except-errors. */
	logger?: GianoLogger;
	/**
	 * Fee estimation for a request that carries no fees, resolved per chain: fee levels differ
	 * between chains by orders of magnitude, so one figure cannot serve them all. Required unless
	 * every chain's bundler client has its own `userOperation.estimateFeesPerGas`; a bundler
	 * client's own estimate is used for the operations sent through it.
	 */
	estimateFeesPerGas?: (
		chainId: number,
	) => Promise<{ maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }>;
};

export type EventHandler<E extends keyof EIP1193EventMap> = (
	payload: Parameters<EIP1193EventMap[E]>[0],
) => void;
export type EventListeners = {
	[E in keyof EIP1193EventMap]: Set<EventHandler<E>>;
};

/** Sends one provider event to its listeners. */
export type Emit = <E extends keyof EIP1193EventMap>(
	event: E,
	payload: Parameters<EIP1193EventMap[E]>[0],
) => void;

export type GianoProviderCustomMethods = [
	{
		Method: "giano_waitForUserOperationReceipt";
		Parameters: [hash: Hash];
		ReturnType: UserOperationReceipt;
	},
	{
		/**
		 * Silently rebuilds the in-memory smart account from the stored public key and the
		 * persisted wallet-api session — no passkey ceremony. Used to recover a connected
		 * account after the wallet page was reloaded/reopened. Returns the account address,
		 * or an empty array when it cannot be restored without a fresh sign-in.
		 */
		Method: "giano_restoreAccount";
		Parameters: [];
		ReturnType: Address[];
	},
	{
		/**
		 * Drops the in-memory smart account, with no event: the wallet calls it when the account the
		 * provider holds may no longer be the signed-in one (a logout, a sign-in that may name another
		 * wallet), so the next operation restores the account of the session in force rather than
		 * signing from a stale one. Never available to an application (the wallet host refuses it).
		 */
		Method: "giano_clearAccount";
		Parameters: [];
		ReturnType: null;
	},
	{
		Method: "giano_signedCall";
		Parameters: readonly [call: ExactPartial<RpcTransactionRequest>];
		ReturnType: Hex;
	},
	{
		Method: "giano_prepareUserOperation";
		Parameters: [calls: Call[], options?: PrepareUserOperationOptions];
		ReturnType: UserOperation<GianoEntryPointVersion>;
	},
	{
		Method: "giano_signUserOperation";
		Parameters: [userOp: UserOperation<GianoEntryPointVersion>];
		ReturnType: Hex;
	},
	{
		Method: "giano_sendSignedUserOperation";
		Parameters: [signedUserOp: UserOperation<GianoEntryPointVersion>];
		ReturnType: Hash;
	},
];

export type ProviderRequestMethod<
	T extends EIP1474Methods | GianoProviderCustomMethods,
	Name extends T[number]["Method"],
> = (
	params: Extract<T[number], { Method: Name }>["Parameters"],
) => Promise<Extract<T[number], { Method: Name }>["ReturnType"]>;

/**
 * EIP1474 methods as optional
 * Giano custom methods as required
 **/
export type GianoProviderMethodsMap = Partial<{
	[T in EIP1474Methods[number] as T["Method"]]: ProviderRequestMethod<
		EIP1474Methods,
		T["Method"]
	>;
}> &
	Required<{
		[T in GianoProviderCustomMethods[number] as T["Method"]]: ProviderRequestMethod<
			GianoProviderCustomMethods,
			T["Method"]
		>;
	}>;

/**
 * What a wallet gives the provider with one `eth_requestAccounts` call, as the second argument of
 * `request` and never in the params, which may be an application's own.
 */
export type GianoConnectOptions = {
	/**
	 * The full name of the passkey this connect may create, in place of the injection's
	 * `getNameForCredential()`. The provider uses it as it is: the wallet puts its brand first,
	 * checks an application's part of it, and shows it to the user before the connect.
	 */
	passkeyName?: string;
};

type GianoConnectRequestFn = (
	args: { method: "eth_requestAccounts"; params?: unknown },
	options?: GianoConnectOptions,
) => Promise<Address[]>;

export type GianoProvider = EIP1193Provider & {
	request: GianoConnectRequestFn & EIP1193RequestFn<GianoProviderCustomMethods>;
	getSmartAccount: () => SmartAccount<GianoSmartAccountImplementation> | null;
};

/**
 * What giano_signUserOperation accepts: the account's own signing parameters. `sender` is optional,
 * and `chainId` is accepted only to be checked against the connected chain.
 */
export type SignUserOperationRequest = Parameters<
	SmartAccount<GianoSmartAccountImplementation>["signUserOperation"]
>[0];
