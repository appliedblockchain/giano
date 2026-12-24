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

export type CreateGianoProviderParams = {
	passkeyDevicePreference?: PasskeyDevicePreference;
	initialChainId: number;
	/**
	 * One bundler per chain. A map even when one chain is configured: submission is a
	 * chain-bound resource, and no operation for one chain may ever be submitted through
	 * another chain's endpoint (MC-43, MC-58).
	 */
	bundlers: Record<number, BundlerClient>;
	chains: readonly Chain[];
	transports: Record<number, Transport> | undefined;
	injection: GianoProviderInjection;
	/**
	 * One factory address per chain. Deliberately a map even though address identity (MC-19)
	 * guarantees the values are equal on a canonical deployment: passing one address would
	 * encode the invariant in the type where nothing checks it, and a deployment that is NOT
	 * address-identical must still be expressible.
	 */
	factoryAddresses: Record<number, Address>;
	/** Optional logger; defaults to silent-except-errors. */
	logger?: GianoLogger;
	/**
	 * Fallback fee estimation used when neither the request nor the bundler's
	 * prepared op carries fees, resolved per chain — fee levels differ between chains
	 * by orders of magnitude, so one figure cannot serve them all. Defaults to the current
	 * chain's own estimate (`eth_maxPriorityFeePerGas` and the latest base fee, or `eth_gasPrice`
	 * as both fields on a chain without EIP-1559 fees).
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
