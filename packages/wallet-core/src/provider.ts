import { v4 as uuidv4 } from "uuid";
import type {
	EIP1193EventMap,
	EIP1193Parameters,
	EIP1193RequestFn,
	EIP1474Methods,
} from "viem";
import {
	type Address,
	BaseError,
	type Call,
	type Chain,
	ContractFunctionRevertedError,
	concatHex,
	createPublicClient,
	type EIP1193Provider,
	Eip1559FeesNotSupportedError,
	type ExactPartial,
	type Hash,
	type Hex,
	hexToBytes,
	isHex,
	type PublicClient,
	type RpcTransactionRequest,
	stringToBytes,
	type TransactionRequest,
	type Transport,
	toHex,
} from "viem";
import type {
	BundlerClient,
	SendUserOperationParameters,
	SmartAccount,
	UserOperation,
	UserOperationReceipt,
} from "viem/account-abstraction";
import {
	createWebAuthnCredential,
	sendUserOperation,
	toWebAuthnAccount,
} from "viem/account-abstraction";
import type { GianoSmartAccountImplementation } from "./account";
import {
	connectGianoSmartAccount,
	GianoAccountOwnerError,
	STATIC_CALL_SIGNED_AT_BACKDATE_SECONDS,
	signInWithWebAuthn,
	toGianoSmartAccount,
} from "./account";
import {
	ensureSmartAccountIsDeployed,
	isSmartAccountDeployed,
} from "./account/deployment";
import {
	GianoEntryPointAddress,
	type GianoEntryPointVersion,
} from "./giano-entry-point";
import { GianoError } from "./giano-error";
import type { GianoLogger } from "./logger";
import { defaultGianoLogger } from "./logger";
import { parseP256PublicKey } from "./management/p256-public-key";
import {
	type PasskeyDevicePreference,
	passkeyCredentialCreate,
	passkeyCredentialGet,
	resolvePasskeyDevicePreference,
} from "./passkey-device-preference";
import {
	DEFAULT_RESIDENT_KEY_REQUIREMENT,
	DEFAULT_USER_VERIFICATION_REQUIREMENT,
	type GianoProviderInjection,
} from "./provider-injection";
import { withValidation } from "./provider-injection/_with-validation";
import { toBase64Url } from "./provider-injection/wallet-api/serialization";
import { checkSendCallsRequest } from "./send-calls";
import { signalPasskeyName } from "./signal-passkey-name";
import {
	checkUserOperationBounds,
	needsUserOperationBounds,
	userOperationBoundsUnavailable,
	userOperationCost,
} from "./user-operation-cost";

/**
 * Chain family encoded into the WebAuthn user id (1 byte). EVM covers every chain Giano
 * currently deploys to; the byte exists so a future non-EVM family can be distinguished
 * without changing the id layout. `HARDHAT` is kept as a deprecated alias of the EVM
 * value so existing encoded ids keep decoding.
 */
export enum ChainType {
	EVM = 0,
	/** @deprecated use EVM — retained as a 0-valued alias for backward compatibility */
	// biome-ignore lint/suspicious/noDuplicateEnumValues: deprecated alias of EVM, kept so existing encoded ids decode
	HARDHAT = 0,
}

type PrepareUserOperationOptions = Partial<
	Omit<
		SendUserOperationParameters<
			SmartAccount<GianoSmartAccountImplementation>,
			undefined,
			TransactionRequest[]
		>,
		"account" | "calls" | "callData"
	>
>;

export const isChainType = (x: unknown): x is ChainType => {
	return typeof x === "number" && Object.values(ChainType).includes(x);
};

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

type EventHandler<E extends keyof EIP1193EventMap> = (
	payload: Parameters<EIP1193EventMap[E]>[0],
) => void;
type EventListeners = {
	[E in keyof EIP1193EventMap]: Set<EventHandler<E>>;
};

type GianoProviderCustomMethods = [
	{
		Method: "waitForUserOperationReceipt";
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
		Method: "signed_eth_call";
		Parameters: readonly [call: ExactPartial<RpcTransactionRequest>];
		ReturnType: Hex;
	},
	{
		Method: "eth_prepareUserOperation";
		Parameters: [calls: Call[], options?: PrepareUserOperationOptions];
		ReturnType: UserOperation<GianoEntryPointVersion>;
	},
	{
		Method: "eth_signUserOperation";
		Parameters: [userOp: UserOperation<GianoEntryPointVersion>];
		ReturnType: Hex;
	},
	{
		Method: "eth_sendSignedUserOperation";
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
type GianoProviderMethodsMap = Partial<{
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
 * What eth_signUserOperation accepts: the account's own signing parameters. `sender` is optional,
 * and `chainId` is accepted only to be checked against the connected chain.
 */
type SignUserOperationRequest = Parameters<
	SmartAccount<GianoSmartAccountImplementation>["signUserOperation"]
>[0];

export type FeeValues = { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint };

/** Fee precedence: explicit request > bundler-prepared > fallback estimation. */
export function resolveUserOpFees(
	requested: Partial<FeeValues>,
	prepared: Partial<FeeValues>,
	fallback: FeeValues,
): FeeValues {
	return {
		maxFeePerGas:
			requested.maxFeePerGas ?? prepared.maxFeePerGas ?? fallback.maxFeePerGas,
		maxPriorityFeePerGas:
			requested.maxPriorityFeePerGas ??
			prepared.maxPriorityFeePerGas ??
			fallback.maxPriorityFeePerGas,
	};
}

/**
 * The exact bytes that personal_sign and eth_sign sign (EIP-191), and that the consent screen
 * shows. A 0x-prefixed hex message with whole bytes is its raw bytes; any other message, including
 * odd-length hex, is its UTF-8 text. Passing a hex string to signMessage as a plain string would
 * make viem hash the hex characters themselves, so the signature would cover a different payload
 * from the one the dApp sent and the consent screen showed.
 */
export function toPersonalMessageBytes(message: string): Uint8Array {
	if (typeof message !== "string") {
		throw new Error("The message to sign must be a string");
	}
	return isHex(message) && message.length % 2 === 0
		? hexToBytes(message)
		: stringToBytes(message);
}

/**
 * Seconds before the contract's limit at which the provider renews an authenticated-read
 * signature. It covers the time the passkey prompt takes and a latest block that is a few
 * seconds old.
 */
const STATIC_SIGNATURE_RENEW_MARGIN_SECONDS = 60;

/** The `signedStaticCall` errors that mean the wallet rejected the signature itself. */
const STATIC_SIGNATURE_ERRORS = new Set([
	"StaticCallInvalidSignature",
	"StaticCallSignatureExpired",
	"StaticCallSignatureNotYetValid",
]);

/** True when the wallet rejected an authenticated-read signature, not the read itself. */
const isStaticSignatureRejection = (error: unknown): boolean => {
	if (!(error instanceof BaseError)) return false;
	const revert = error.walk(
		(cause) => cause instanceof ContractFunctionRevertedError,
	);
	return (
		revert instanceof ContractFunctionRevertedError &&
		STATIC_SIGNATURE_ERRORS.has(revert.data?.errorName ?? "")
	);
};

type StaticPermission = {
	signature: Hex;
	signedAt: number;
	/**
	 * Local time (ms) after which the provider signs again. It is measured on the local clock
	 * only, from the moment signing started, so a local clock that differs from the chain's
	 * does not move it.
	 */
	renewAtMs: number;
};

export const createGianoProvider = (
	options: CreateGianoProviderParams,
): {
	readonly gianoClient: PublicClient;
	readonly gianoProvider: GianoProvider;
} => {
	const preference = resolvePasskeyDevicePreference(
		options.passkeyDevicePreference,
	);
	const getFn = passkeyCredentialGet(preference);
	const injection = withValidation(options.injection);
	const { transports, chains, initialChainId, bundlers, factoryAddresses } =
		options;
	const logger = options.logger ?? defaultGianoLogger;
	// The default reads fees from the current chain. A fixed figure cannot serve every chain: 200
	// gwei is three orders of magnitude above an L2's fees, so it trips the relay's per-chain fee
	// caps and inflates the paymaster prefund ("AA31 paymaster deposit too low").
	const estimateFeesPerGas =
		options.estimateFeesPerGas ??
		(async (_chainId: number) => {
			const readClient = requireClient();
			try {
				const { maxFeePerGas, maxPriorityFeePerGas } =
					await readClient.estimateFeesPerGas();
				return { maxFeePerGas, maxPriorityFeePerGas };
			} catch (error) {
				// Only a chain without EIP-1559 fees falls back. Any other failure (a rate-limited or
				// failed block read) is rethrown: on an EIP-1559 chain the legacy price as the
				// priority fee would trip the relay's max-priority-fee cap, where a retry would pass.
				if (!(error instanceof Eip1559FeesNotSupportedError)) throw error;
				// A chain without EIP-1559 fees: both fields are the legacy gas price. The bundler sends
				// a legacy transaction at maxFeePerGas, and the EntryPoint pays back maxFeePerGas only
				// when the two are equal (otherwise min(maxFee, basefee + priority), about the gas
				// price): a larger maxFee would cost the bundler the difference, and double the prefund.
				const gasPrice = await readClient.getGasPrice();
				return { maxFeePerGas: gasPrice, maxPriorityFeePerGas: gasPrice };
			}
		});

	// The request's fees, estimated only when one is missing: a request that prices itself must
	// not fail because the chain's fee estimate could not be read. An explicit 0 is a value.
	const feesFor = async (requested: Partial<FeeValues>): Promise<FeeValues> =>
		requested.maxFeePerGas != null && requested.maxPriorityFeePerGas != null
			? {
					maxFeePerGas: requested.maxFeePerGas,
					maxPriorityFeePerGas: requested.maxPriorityFeePerGas,
				}
			: resolveUserOpFees(
					requested,
					{},
					await estimateFeesPerGas(requireChain().id),
				);

	let smartAccount: SmartAccount<GianoSmartAccountImplementation> | null;
	let chain: Chain | undefined;
	let transport: Transport | undefined;
	let client: PublicClient | undefined;
	// Chain-bound state, swapped as one unit by wallet_switchEthereumChain. Leaving any of it
	// behind on a chain change is the latent defect this fixes: with two chains configured it
	// would silently submit user operations to the PREVIOUS chain's bundler.
	let bundler: BundlerClient | undefined;
	let factoryAddress: Address | undefined;
	// Authenticated-read signatures, one per (account, target, calldata). Each signature covers
	// its own target and calldata, so a cached one can only repeat a read the user approved.
	const staticSignatures = new Map<string, StaticPermission>();
	// Signatures in progress, by the same key, so identical concurrent reads share one prompt.
	const pendingStaticSignatures = new Map<string, Promise<StaticPermission>>();
	// The browser allows one passkey prompt at a time, so signings run one after another.
	let staticSigningQueue: Promise<unknown> = Promise.resolve();
	// Bumped on every clear, so a signing that finishes after a disconnect or chain switch
	// does not write into the new session's cache.
	let staticSignatureGeneration = 0;
	let staticSignatureLifetime = 0n;
	const clearStaticSignatures = () => {
		staticSignatures.clear();
		pendingStaticSignatures.clear();
		staticSignatureGeneration += 1;
	};
	const eventListeners: Partial<EventListeners> = {};

	// The chain-bound state is set by the initial selectChain call below and replaced as one unit
	// on every switch. createGianoProvider throws if that call fails, so after construction these
	// accessors only throw if the provider is used while it is being built.
	const requireChain = (): Chain => {
		if (!chain) throw new GianoError("Giano not connected: no chain selected");
		return chain;
	};
	const requireClient = (): PublicClient => {
		if (!client) throw new GianoError("Giano not connected: no chain client");
		return client;
	};
	const requireBundler = (): BundlerClient => {
		if (!bundler) throw new GianoError("Giano not connected: no bundler");
		return bundler;
	};
	const requireFactoryAddress = (): Address => {
		if (!factoryAddress)
			throw new GianoError("Giano not connected: no factory address");
		return factoryAddress;
	};

	const submitUserOperation = async (
		userOpRequest: SendUserOperationParameters<
			SmartAccount<GianoSmartAccountImplementation>,
			undefined,
			TransactionRequest[]
		> & {
			account: SmartAccount<GianoSmartAccountImplementation>;
		},
	) => {
		if (injection.submitUserOperation === undefined) {
			return await requireBundler().sendUserOperation(userOpRequest);
		}
		// Hook provided: prepare complete user operation, sign it, and use backend validation and submission

		/*
		 * Fees are resolved BEFORE estimating and preparing, not after.
		 *
		 * A validating paymaster signs the operation's gas fees, and viem runs the paymaster hooks
		 * inside `prepareUserOperation`. Resolving fees afterwards would issue an authorisation over
		 * one set of fees and submit the operation with another — which the paymaster rejects on chain
		 * as `AA34`, long after anything could explain why. It also let the paymaster be asked to
		 * authorise an operation whose cost was not yet known, which is not a question it can answer.
		 *
		 * Doing it first is also simply more correct for the unsponsored path: the gas estimate is
		 * computed against the fees the operation will actually carry.
		 */
		const fees = await feesFor(userOpRequest);
		const requestWithFees = { ...userOpRequest, ...fees };

		/*
		 * One `prepareUserOperation`, not an `estimateUserOperationGas` followed by a prepare.
		 *
		 * `prepareUserOperation` estimates gas itself, so the separate estimate was always redundant —
		 * but with a paymaster attached it is actively harmful: each call runs the paymaster hooks, and
		 * viem picks a fresh random nonce key each time. Against a validating paymaster that means two
		 * *signed* authorisations and two balance reservations per transaction, only one of which is
		 * ever submitted. The unused one holds the tenant's funds until its TTL expires, so a tenant's
		 * effective available balance is silently halved.
		 */
		const prepared =
			await requireBundler().prepareUserOperation(requestWithFees);
		if (!prepared) {
			throw new Error("Could not prepare user operation");
		}

		const preparedWithGas: UserOperation<GianoEntryPointVersion> = {
			...prepared,
			// Still applied over `prepared`, because `prepareUserOperation` may echo its own fee values
			// and the authorisation was issued against these.
			...fees,
		};

		// Sign the user operation
		const signature =
			await userOpRequest.account.signUserOperation(preparedWithGas);

		// Create the complete signed user operation
		const signedUserOp = {
			...preparedWithGas,
			sender: await userOpRequest.account.getAddress(),
			signature,
			account: {
				entryPoint: {
					address: GianoEntryPointAddress,
				},
			},
		};

		// The chain the operation was hashed and signed for travels with the submission: the
		// injection is chain-agnostic, and the backend refuses to guess (MC-53).
		return await injection.submitUserOperation(signedUserOp, requireChain().id);
	};

	const emit = <E extends keyof EIP1193EventMap>(
		event: E,
		payload: Parameters<EIP1193EventMap[E]>[0],
	) => {
		eventListeners[event]?.forEach((listener) => {
			listener(payload);
		});
	};

	/**
	 * Once a new passkey's wallet is known, asks the browser to show the passkey under the name the
	 * injection gives that wallet: a first passkey was created before its wallet existed. Best effort
	 * and not awaited, so a browser without the Signal API, or a refusal, never holds up or fails the
	 * connect. The handle is the new credential's own, so no other passkey is renamed.
	 */
	const renameNewPasskey = (userHandle: BufferSource, walletAddress: Hex) => {
		const nameFor = injection.getNameForWallet;
		// The relying party the credential was created for: ox's default, as no rp is passed.
		const rpId = (
			globalThis as { window?: { location?: { hostname?: string } } }
		).window?.location?.hostname;
		if (!nameFor || !rpId) return;
		const handle =
			userHandle instanceof ArrayBuffer
				? new Uint8Array(userHandle)
				: new Uint8Array(
						userHandle.buffer,
						userHandle.byteOffset,
						userHandle.byteLength,
					);
		void Promise.resolve()
			.then(() => nameFor.call(injection, walletAddress))
			.then((name) =>
				signalPasskeyName({ rpId, userId: toBase64Url(handle), name }),
			)
			.then(
				(accepted) =>
					logger.debug(
						accepted
							? "Asked the browser to rename the new passkey"
							: "The browser does not rename passkeys (no Signal API)",
					),
				(error) => logger.debug("Could not name the new passkey:", error),
			);
	};

	// Synchronous, so the constructor can select the initial chain directly: a misconfigured
	// initial chain then throws its real error (unknown chain, no bundler, …) from
	// createGianoProvider, instead of an unhandled rejection followed by "no chain client".
	const selectChain = (chainId: number): void => {
		if (chainId === chain?.id) {
			return;
		}
		const newChain = chains.find((chain) => chain.id === chainId);
		if (!newChain) {
			throw new Error(`Unknown chain: ${chainId}`);
		}
		const newTransport = transports?.[newChain.id];
		if (!newTransport) {
			throw new Error("No transport for chain");
		}
		// Throwing rather than falling back is deliberate: a chain configured for reads but
		// not for submission is a misconfiguration, and silently keeping the previous chain's
		// bundler is exactly the defect this closes (MC-113) — a "switched" provider would
		// keep submitting user operations to the OLD chain's bundler and deriving addresses
		// from the OLD chain's factory.
		const newBundler = bundlers[newChain.id];
		if (!newBundler) {
			throw new Error(`No bundler for chain ${chainId}`);
		}
		const newFactory = factoryAddresses[newChain.id];
		if (!newFactory) {
			throw new Error(`No factory address for chain ${chainId}`);
		}
		smartAccount = null;
		// The cached authenticated-read signature was produced against a specific account on a
		// specific chain, with a lifetime read from that account. Carrying it across a chain
		// change would present a signature from one chain to a contract on another.
		clearStaticSignatures();
		staticSignatureLifetime = 0n;
		chain = newChain;
		transport = newTransport;
		client = createPublicClient({ transport, chain });
		bundler = newBundler;
		factoryAddress = newFactory;

		emit("chainChanged", `0x${chainId.toString(16)}`);
	};

	const methods = {
		eth_accounts: async () => {
			return smartAccount ? [await smartAccount.getAddress()] : [];
		},
		giano_clearAccount: async () => {
			smartAccount = null;
			// The cached authenticated-read signature belongs to the dropped account.
			clearStaticSignatures();
			return null;
		},
		giano_restoreAccount: async () => {
			if (smartAccount) {
				return [await smartAccount.getAddress()];
			}
			try {
				const credentialInfo = await injection.getCredentialInfo();
				// Only a single stored credential can be restored silently; anything else
				// (none registered, an explicit user-pick, or an ambiguous list) needs the
				// full sign-in ceremony via eth_requestAccounts.
				const { credentialId } = credentialInfo;
				const rawId = Array.isArray(credentialId)
					? credentialId.length === 1
						? credentialId[0]
						: null
					: credentialId === null || credentialId === "user-pick"
						? null
						: credentialId;
				if (!rawId) {
					return [];
				}

				// Rebuild from the stored public key using the persisted wallet-api session.
				// No `navigator.credentials.get` here — the only passkey prompt happens later,
				// when a user operation or message is actually signed.
				const { x, y } = await injection.getPublicKeyByCredentialId(
					rawId as ArrayBuffer,
				);
				if (x === toHex(0, { size: 32 })) {
					// wallet-api has no public key for this credential (or the session is invalid)
					return [];
				}

				smartAccount = await connectGianoSmartAccount({
					client: requireClient(),
					owner: toWebAuthnAccount({
						getFn,
						credential: {
							id: toBase64Url(rawId as ArrayBuffer),
							publicKey: concatHex([x, y]),
						},
					}),
					factoryAddress: requireFactoryAddress(),
					address: credentialInfo.address,
				});

				const smartAccountAddress = await smartAccount.getAddress();
				emit("connect", { chainId: `0x${requireChain().id.toString(16)}` });
				emit("accountsChanged", [smartAccountAddress]);
				return [smartAccountAddress];
			} catch (error) {
				// A passkey that does not own the requested account is a wrong address from the
				// integrator, not a session that needs a sign-in, so it is reported, not swallowed.
				if (error instanceof GianoAccountOwnerError) {
					throw error;
				}
				// Best-effort: any failure (expired session, network, unknown credential) just
				// means "not restorable silently" — the caller should fall back to a sign-in.
				logger.warn("giano_restoreAccount: silent restore failed", error);
				smartAccount = null;
				return [];
			}
		},
		eth_chainId: async () => {
			return `0x${requireChain().id.toString(16)}`;
		},
		eth_call: async (params) => {
			logger.debug("eth_call", params);

			return requireClient().request({ method: "eth_call", params });
		},
		signed_eth_call: async (params) => {
			// Check if smartAccount is available before proceeding with authenticated calls
			if (!smartAccount) {
				logger.warn(
					"Smart account not available, falling back to regular call",
				);
				return requireClient().request({ method: "eth_call", params });
			}

			// The session this read belongs to. A disconnect, a chain switch or a new account
			// ends it, and the read must not sign, cache or send anything after that.
			const account = smartAccount;
			const readClient = requireClient();
			const generation = staticSignatureGeneration;
			const isCurrent = () =>
				generation === staticSignatureGeneration &&
				smartAccount === account &&
				client === readClient;
			const assertCurrent = () => {
				if (!isCurrent())
					throw new GianoError(
						"signed_eth_call: the session changed during the read; send it again",
					);
			};

			// Check if the account is deployed before attempting authenticated calls
			const isDeployed = await isSmartAccountDeployed(readClient, account);
			// the fallback below sends the read too, so check the session before either path
			assertCurrent();
			if (!isDeployed) {
				logger.warn(
					"Smart account not deployed yet, falling back to regular call",
				);
				return readClient.request({ method: "eth_call", params });
			}

			const [transaction] = params;

			if (!transaction.to) {
				throw new GianoError("signed_eth_call: `transaction.to` is required");
			}
			if (!transaction.data) {
				throw new GianoError("signed_eth_call: `transaction.data` is required");
			}
			const target = transaction.to;
			const data = transaction.data;

			// if the lifetime of the static signature is not known, fetch and cache it
			let lifetime = staticSignatureLifetime;
			if (lifetime === 0n) {
				lifetime = await readClient.readContract({
					address: await account.getAddress(),
					abi: account.abi,
					functionName: "getSignatureLifetime",
				});
				assertCurrent();
				staticSignatureLifetime = lifetime;
			}
			const lifetimeSeconds = Number(lifetime);
			const key = [account.address, target, data]
				.map((part) => part.toLowerCase())
				.join(":");

			const signPermission = (): Promise<StaticPermission> => {
				assertCurrent();
				const pending = pendingStaticSignatures.get(key);
				if (pending) return pending;
				const sign = async (): Promise<StaticPermission> => {
					// a read queued behind another signing must not prompt for an ended session
					assertCurrent();
					const startedAtMs = Date.now();
					// The provider sets signedAt itself, so it can check the session again between
					// the block lookup and the passkey prompt.
					const { timestamp } = await readClient.getBlock();
					assertCurrent();
					const { signature, signedAt } =
						await account.signStaticCallPermission({
							target,
							data,
							signedAt:
								Number(timestamp) - STATIC_CALL_SIGNED_AT_BACKDATE_SECONDS,
						});
					// signedAt is back-dated, so the contract's limit is that much earlier.
					const usableSeconds =
						lifetimeSeconds -
						STATIC_CALL_SIGNED_AT_BACKDATE_SECONDS -
						STATIC_SIGNATURE_RENEW_MARGIN_SECONDS;
					return {
						signature,
						signedAt,
						renewAtMs: startedAtMs + usableSeconds * 1000,
					};
				};
				const signing = staticSigningQueue.then(sign, sign);
				staticSigningQueue = signing.catch(() => undefined);
				const tracked: Promise<StaticPermission> = signing
					.then((permission) => {
						if (isCurrent()) staticSignatures.set(key, permission);
						return permission;
					})
					.finally(() => {
						if (pendingStaticSignatures.get(key) === tracked)
							pendingStaticSignatures.delete(key);
					});
				pendingStaticSignatures.set(key, tracked);
				return tracked;
			};

			const readWith = (permission: StaticPermission) => {
				assertCurrent();
				return readClient.readContract({
					abi: account.abi,
					address: account.address,
					functionName: "signedStaticCall",
					args: [
						{
							target,
							data,
							signedAt: BigInt(permission.signedAt),
							signature: permission.signature,
						},
					],
				});
			};

			// The wallet rejected the signature: for example, the chain's time passed its limit,
			// or the signing owner was removed. Never send it again.
			const removeIfRejected = (
				error: unknown,
				permission: StaticPermission,
			): boolean => {
				if (!isStaticSignatureRejection(error)) return false;
				if (staticSignatures.get(key) === permission)
					staticSignatures.delete(key);
				return true;
			};

			const now = Date.now();
			const cached = staticSignatures.get(key);
			const reused = cached !== undefined && now < cached.renewAtMs;
			if (!reused) {
				for (const [cachedKey, entry] of staticSignatures) {
					if (now >= entry.renewAtMs) staticSignatures.delete(cachedKey);
				}
			}
			const permission = reused ? cached : await signPermission();

			try {
				return await readWith(permission);
			} catch (error) {
				// A new signature that failed would fail the same way if signed again.
				if (!removeIfRejected(error, permission) || !reused) throw error;
			}
			// The cached signature was rejected: sign once more and repeat the read. Another read
			// that used the same signature may have replaced it already; use that one instead.
			const latest = staticSignatures.get(key);
			const replacement =
				latest !== undefined &&
				latest !== permission &&
				Date.now() < latest.renewAtMs
					? latest
					: await signPermission();
			try {
				return await readWith(replacement);
			} catch (error) {
				removeIfRejected(error, replacement);
				throw error;
			}
		},
		wallet_addEthereumChain: async () => {
			// MC-14: an explicit, typed refusal — never a silent no-op that appears to succeed.
			// A chain is a member of the deployment's closed configured list (D8), never a value
			// a caller adds at runtime.
			throw new GianoError(
				"wallet_addEthereumChain is not supported: Giano serves a closed, configured list of chains",
			);
		},
		wallet_revokePermissions: async () => {
			// ignoring permissions, revoking all
			// we only support one connected account per provider instance
			smartAccount = null;
			clearStaticSignatures();
			emit("accountsChanged", []);
			emit("disconnect", {
				code: 4900,
				name: "Disconnected",
				message: "User disconnected",
				details: "User disconnected",
			});

			return null;
		},
		wallet_switchEthereumChain: async ([{ chainId: chainIdHex }]) => {
			selectChain(parseInt(chainIdHex, 16));
			return null;
		},
		eth_requestAccounts: async (params?: unknown, options?: unknown) => {
			// The wallet host passes the user's connect choice with this one call (see
			// connectChoiceOf); a request with none gets the default.
			const connectChoice = connectChoiceOf(params);
			// The user chose another passkey, or a new wallet: the account held now is not the one to
			// connect, but it is replaced only once the new one connects or, for a new wallet, is
			// registered. A cancelled prompt or a failed sign-in leaves the session's account, and the
			// signatures cached for it, as they were.
			let replacing = false;
			if (smartAccount) {
				if (connectChoice !== "other-passkey" && connectChoice !== "new") {
					return [await smartAccount.getAddress()];
				}
				replacing = true;
			}
			const adopt = (
				account: SmartAccount<GianoSmartAccountImplementation>,
			) => {
				// What was cached for the account held before belongs to it alone.
				if (replacing) clearStaticSignatures();
				smartAccount = account;
				return account;
			};

			const credentialInfo = await injection.getCredentialInfo({
				connectChoice,
			});

			if (credentialInfo.credentialId !== null) {
				// The sign-in replaces the session before the account connects. If the connect then
				// fails (a passkey that is not an owner on this chain), the session must go back to
				// the account still held, or it would name a wallet the provider never connected.
				const restoreSession = replacing
					? injection.snapshotSession?.()
					: undefined;
				let connected: SmartAccount<GianoSmartAccountImplementation>;
				try {
					const signedIn = await signInWithWebAuthn(
						credentialInfo,
						injection,
						preference,
					);
					if (!signedIn) {
						throw new Error("Invalid credential");
					}
					connected = adopt(
						await connectGianoSmartAccount({
							client: requireClient(),
							owner: signedIn.account,
							factoryAddress: requireFactoryAddress(),
							// The account the sign-in bound the credential to comes first: when several
							// credentials were offered, only the sign-in knows which one the user chose.
							address: signedIn.address ?? credentialInfo.address,
						}),
					);
				} catch (error) {
					restoreSession?.();
					throw error;
				}
				const smartAccountAddress = await connected.getAddress();

				emit("connect", { chainId: `0x${requireChain().id.toString(16)}` });
				emit("accountsChanged", [smartAccountAddress]);

				return [smartAccountAddress];
			}

			const givenName = passkeyNameOf(options);
			const credentialName =
				givenName ?? (await injection.getNameForCredential());
			const chainId = `0x${requireChain().id.toString(16)}`;
			const residentKey =
				credentialInfo.residentKey ?? DEFAULT_RESIDENT_KEY_REQUIREMENT;
			const userVerification =
				credentialInfo.userVerification ??
				DEFAULT_USER_VERIFICATION_REQUIREMENT;

			// The handle deliberately carries NO chain id (MC-78): the credential it names is valid on
			// every chain the deployment serves, and the handle can never be rewritten.
			const userHandle = await injection.encodeUserId(
				uuidv4().replace(/-/g, ""),
				requireFactoryAddress(),
				ChainType.EVM,
			);
			const credential = await createWebAuthnCredential({
				createFn: passkeyCredentialCreate(preference),
				user: { name: credentialName, id: userHandle },
				challenge: credentialInfo.challenge,
				authenticatorSelection: {
					userVerification,
					residentKey,
					requireResidentKey: residentKey === "required",
				},
			});

			// Validate the key before anything uses the credential: a rejected key must not reach
			// wallet-api (onCredentialCreated) or be cached as the connected account.
			const xyVector = parseP256PublicKey(credential.publicKey);

			const handlerCreatedAddress = await injection.onCredentialCreated(
				credentialName,
				credentialInfo.challenge,
				credential.raw,
			);
			// Registered: the session is now the new account's. The account held before goes first, so
			// that a failure below (its address is read over RPC) never leaves it held under a session
			// that is not its own. The next connect or restore then finds the new account.
			if (replacing) {
				smartAccount = null;
				clearStaticSignatures();
			}

			if (handlerCreatedAddress) {
				adopt(
					await toGianoSmartAccount({
						client: requireClient(),
						owners: [toWebAuthnAccount({ getFn, credential })],
						address: handlerCreatedAddress,
						factoryAddress: requireFactoryAddress(),
					}),
				);

				// A name the wallet gave is the one the user saw: it stays.
				if (givenName === null)
					renameNewPasskey(userHandle, handlerCreatedAddress);
				emit("connect", { chainId });
				emit("accountsChanged", [handlerCreatedAddress]);
				return [handlerCreatedAddress];
			}

			const created = adopt(
				await toGianoSmartAccount({
					client: requireClient(),
					owners: [toWebAuthnAccount({ getFn, credential })],
					factoryAddress: requireFactoryAddress(),
				}),
			);

			// NOTE: it is needed to deploy the smart account if we want to
			// use it for read calls or to receive funds right away, if not,
			// the account will be deployed on the first actual transaction
			try {
				await ensureSmartAccountIsDeployed(
					created,
					requireClient(),
					methods.eth_sendTransaction,
				);
			} catch (error) {
				logger.error("Failed to ensure smart account is deployed:", error);
			}

			// Always call the injection callback regardless of deployment status
			await injection.onCredentialKey(credential.raw.rawId, xyVector);

			const smartAccountAddress = await created.getAddress();
			if (givenName === null) renameNewPasskey(userHandle, smartAccountAddress);

			emit("connect", { chainId: `0x${requireChain().id.toString(16)}` });
			emit("accountsChanged", [smartAccountAddress]);
			return [smartAccountAddress];
		},
		eth_sendTransaction: async ([transaction]) => {
			if (!smartAccount) {
				throw new GianoError("Giano not connected");
			}

			if (!transaction.to) {
				throw new GianoError("eth_sendTransaction: `to` field is required");
			}

			const calls: Call[] = [
				{
					to: transaction.to,
					value:
						transaction.value === undefined ? 0n : BigInt(transaction.value),
					data: transaction.data ?? "0x",
				},
			];

			return await submitUserOperation({ calls, account: smartAccount });
		},
		/**
		 * EIP-5792: every call of the request as ONE user operation (`executeBatch`), so one
		 * signature and one passkey prompt, executed all or nothing. The id is the user
		 * operation's hash: the status is then read from the operation's own receipt.
		 */
		wallet_sendCalls: async (params) => {
			// Check and submit with one account instance: a restore or login can replace
			// `smartAccount` while the operation is being prepared.
			const account = smartAccount;
			if (!account) {
				throw new GianoError("Giano not connected");
			}
			// Checked here too, not only on the wallet origin's host: a wallet origin of its own
			// design can call the provider directly.
			const checked = checkSendCallsRequest(params, {
				chainId: requireChain().id,
				account: account.address,
			});
			const calls: Call[] = checked.map((call) => ({
				to: call.to,
				value: BigInt(call.value),
				data: call.data,
			}));
			// The same path as eth_sendTransaction: fees, the single prepare, the paymaster hooks
			// and the one signature are unchanged. Two or more calls encode as executeBatch.
			const id = await submitUserOperation({ calls, account });
			return { id };
		},
		waitForUserOperationReceipt: async ([hash]: [Hash]) => {
			return requireBundler().waitForUserOperationReceipt({ hash });
		},
		personal_sign: async ([message, address]: [string, Address]) => {
			if (!smartAccount) {
				throw new Error("Giano not connected");
			}
			const accountAddress = await smartAccount.getAddress();
			if (address.toLowerCase() !== accountAddress.toLowerCase()) {
				throw new Error("Address mismatch");
			}

			return smartAccount.signMessage({
				message: { raw: toPersonalMessageBytes(message) },
			});
		},
		eth_sign: async ([address, message]: [Address, string]) => {
			if (!smartAccount) {
				throw new Error("Giano not connected");
			}
			const accountAddress = await smartAccount.getAddress();
			if (address.toLowerCase() !== accountAddress.toLowerCase()) {
				throw new Error("Address mismatch");
			}

			return smartAccount.signMessage({
				message: { raw: toPersonalMessageBytes(message) },
			});
		},
		eth_signTypedData_v4: async ([address, typedData]: [Address, string]) => {
			logger.debug("eth_signTypedData_v4", { address, typedData });
			if (!smartAccount) {
				throw new Error("Giano not connected");
			}
			const accountAddress = await smartAccount.getAddress();
			if (address.toLowerCase() !== accountAddress.toLowerCase()) {
				throw new Error("Address mismatch");
			}

			// Parse the JSON string if it's a string
			const parsedTypedData =
				typeof typedData === "string" ? JSON.parse(typedData) : typedData;
			return smartAccount.signTypedData(parsedTypedData);
		},
		eth_signUserOperation: async ([userOp]: [SignUserOperationRequest]) => {
			logger.debug("eth_signUserOperation", { userOp });
			// Check and sign with one account instance. A restore or login can replace
			// `smartAccount` during the await below, and the new account would sign as itself.
			const account = smartAccount;
			if (!account) {
				throw new Error("Giano not connected");
			}

			// The signature is only valid on the chain whose id is in the hash. Sign for the
			// connected chain only: a dApp-supplied chainId would produce a signature for a chain
			// the user never chose.
			const { chainId, ...operation } = userOp;
			if (chainId !== undefined && Number(chainId) !== chain?.id) {
				throw new Error("Chain mismatch");
			}
			const sender = await account.getAddress();
			if (
				operation.sender !== undefined &&
				String(operation.sender).toLowerCase() !== sender.toLowerCase()
			) {
				throw new Error("Address mismatch");
			}

			// Checked here too, not only on the wallet origin's host: a wallet origin of its own
			// design can call the provider directly. Whoever bundles the operation is paid its fee,
			// so an account-paid operation is signed only with a fee the chain itself would ask for.
			const cost = userOperationCost(operation);
			if (needsUserOperationBounds(cost)) {
				let bounds: { maxFeePerGas: bigint; blockGasLimit: bigint };
				try {
					const [fees, block] = await Promise.all([
						estimateFeesPerGas(requireChain().id),
						requireClient().getBlock(),
					]);
					bounds = {
						maxFeePerGas: fees.maxFeePerGas,
						blockGasLimit: block.gasLimit,
					};
					if (
						typeof bounds.maxFeePerGas !== "bigint" ||
						typeof bounds.blockGasLimit !== "bigint"
					)
						throw new Error("the chain gave no fee or block gas limit");
				} catch (error) {
					// Never signed unchecked: a failed read is an error, not a pass.
					throw userOperationBoundsUnavailable(error);
				}
				checkUserOperationBounds(cost, bounds);
			}

			return account.signUserOperation(operation);
		},
		eth_sendSignedUserOperation: async ([signedUserOp]: [
			UserOperation<GianoEntryPointVersion>,
		]) => {
			logger.debug("eth_sendSignedUserOperation", { signedUserOp });
			if (!smartAccount) {
				throw new Error("Giano not connected");
			}

			// Submit the exact operation the caller already signed. Preparing or signing it
			// again changes its paymaster authorisation and breaks the raw three-step flow.
			const sender = await smartAccount.getAddress();
			if (signedUserOp.sender.toLowerCase() !== sender.toLowerCase())
				throw new Error("Address mismatch");
			if (injection.submitUserOperation) {
				return injection.submitUserOperation(
					{
						...signedUserOp,
						account: { entryPoint: { address: GianoEntryPointAddress } },
					} as Parameters<NonNullable<typeof injection.submitUserOperation>>[0],
					requireChain().id,
				);
			}
			// viem prepares again when either the request or client supplies an account.
			return sendUserOperation(
				{ ...requireBundler(), account: undefined },
				{
					...signedUserOp,
					account: undefined,
					entryPointAddress: GianoEntryPointAddress,
				},
			);
		},
		eth_prepareUserOperation: async ([calls, options = {}]) => {
			logger.debug("eth_prepareUserOperation", { calls, options });
			if (!smartAccount) {
				throw new Error("Giano not connected");
			}

			const op = {
				calls,
				...options,
			};

			const fees = await feesFor(options);
			const prepared = await requireBundler().prepareUserOperation({
				account: smartAccount,
				...op,
				...fees,
			});

			// viem echoes its account object, including signing functions. Only the
			// operation can cross the popup's postMessage boundary.
			const { account: _account, ...operation } = prepared;
			return {
				...operation,
				preVerificationGas: prepared.preVerificationGas,
				...fees,
			};
		},
	} satisfies GianoProviderMethodsMap;

	selectChain(initialChainId);

	const provider: GianoProvider = {
		getSmartAccount: () => smartAccount,
		request: (async (args: EIP1193Parameters, options?: unknown) => {
			const { method, params } = args;

			if (!(method in methods)) {
				return requireClient().request({ ...args } as Parameters<
					PublicClient["request"]
				>[0]);
			}
			try {
				const handler = (
					methods as Record<
						string,
						(params: unknown, options?: unknown) => Promise<unknown>
					>
				)[method];
				const response = await (method === "eth_requestAccounts"
					? handler(params, options)
					: handler(params));
				return response;
			} catch (e) {
				logger.error("provider request failed", e);
				throw e;
			}
		}) as GianoProvider["request"],
		on: <E extends keyof EIP1193EventMap>(
			event: E,
			listener: EventHandler<E>,
		) => {
			let listeners = eventListeners[event];
			if (!listeners) {
				listeners = new Set();
				eventListeners[event] = listeners;
			}
			listeners.add(listener);
			return provider;
		},
		removeListener: <E extends keyof EIP1193EventMap>(
			event: E,
			listener: EventHandler<E>,
		) => {
			eventListeners[event]?.delete(listener);
			return provider;
		},
	};

	return <const>{
		gianoClient: requireClient(),
		gianoProvider: provider,
	};
};

/**
 * The connect choice an `eth_requestAccounts` call carries: params `[{ connectChoice }]`, which the
 * wallet host sets from the user's button on the connect screen and never takes from an
 * application. Anything else is no choice.
 */
function connectChoiceOf(
	params: unknown,
): "existing" | "new" | "other-passkey" | null {
	if (!Array.isArray(params)) return null;
	const [first] = params as unknown[];
	if (typeof first !== "object" || first === null) return null;
	const { connectChoice } = first as { connectChoice?: unknown };
	return connectChoice === "existing" ||
		connectChoice === "new" ||
		connectChoice === "other-passkey"
		? connectChoice
		: null;
}

/**
 * The passkey name of {@link GianoConnectOptions}, or null when the wallet gave none. Read from the
 * second argument of `request` alone: a name in the params is an application's, and is ignored.
 */
function passkeyNameOf(options: unknown): string | null {
	if (typeof options !== "object" || options === null) return null;
	const { passkeyName } = options as { passkeyName?: unknown };
	return typeof passkeyName === "string" && passkeyName !== ""
		? passkeyName
		: null;
}
