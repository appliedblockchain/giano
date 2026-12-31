import type { TransactionDescription } from "@appliedblockchain/giano-tx-describe";
import {
	createErc7677PaymasterClient,
	createGianoProvider,
	createWalletApiInjection,
	type GianoProvider,
	isSessionEndedError,
	type PasskeyDevicePreference,
	type SponsorshipCheck,
	type SponsorshipRefusalReason,
	type SponsorshipRuleResult,
	type WalletApiInjection,
} from "@appliedblockchain/giano-wallet-core";
import {
	type Chain,
	createPublicClient,
	defineChain,
	type HttpTransport,
	http,
	type PublicClient,
} from "viem";
import {
	type BundlerClientConfig,
	createBundlerClient,
} from "viem/account-abstraction";
import type { WalletChainConfig, WalletConfig } from "./config";
import { createDescriber } from "./describe";
import { USER_ID_KEY } from "./grants";
import {
	forgetPasskeyOnDevice,
	hasPasskeyOnDevice,
	markPasskeyOnDevice,
	passkeyName,
} from "./passkey-on-device";

const SESSION_KEY = "giano:session-token";

/**
 * On the dedicated wallet origin the passkey itself is the identity; the wallet-api
 * external user id is a per-browser stable random id (it only namespaces credentials).
 */
function getOrCreateExternalUserId(): string {
	let id = localStorage.getItem(USER_ID_KEY);
	if (!id) {
		id = crypto.randomUUID().replace(/-/g, "");
		localStorage.setItem(USER_ID_KEY, id);
	}
	return id;
}

/**
 * The answer the review screen needs before it decides whether to offer an approve button.
 *
 * `not-applicable` is its own state rather than a synonym for `sponsored`, because a deployment
 * with sponsorship off should behave exactly as the unsponsored path always did — the user pays,
 * and there is nothing to explain.
 */
export type SponsorshipPreflight =
	| { state: "not-applicable" }
	| { state: "sponsored" }
	| {
			state: "refused";
			reason: SponsorshipRefusalReason;
			message: string;
			ruleResults: SponsorshipRuleResult[];
	  }
	| { state: "unavailable"; message: string }
	/**
	 * The transaction cannot be encoded (a `to` that is not an address, `data` that is not hex): the
	 * request is malformed, so retrying it can never help. Distinct from `unavailable`, which is an
	 * outage worth retrying.
	 */
	| { state: "invalid"; message: string }
	/**
	 * wallet-api refused the session (G5): it is idle, expired or revoked, and it has already been
	 * dropped. Nothing can be sponsored or sent until the user signs in again.
	 */
	| { state: "session-ended" };

export type TransactionRequest = {
	to?: `0x${string}`;
	value?: `0x${string}` | bigint;
	data?: `0x${string}`;
};

export type WalletRuntime = {
	/** The EIP-1193 provider for this chain (from giano-wallet-core). */
	provider: GianoProvider;
	/** The shared wallet-api session, held ONCE across all runtimes (MC-76). */
	injection: WalletApiInjection;
	chainId: number;
	/** Human-readable — what consent screens show (MC-81). */
	chainName: string;
	externalUserId: string;
	/** Read client for THIS chain — what the management view enumerates the owner set with (WM-01). */
	publicClient: PublicClient;
	factoryAddress: `0x${string}`;
	/** Whether the account has code on this chain; null when the chain could not be read. */
	isAccountDeployed: (address: `0x${string}`) => Promise<boolean | null>;
	/**
	 * Asks the rules engine whether this transaction would be sponsored — *before* the user is
	 * offered an approve button, and therefore before any passkey prompt (WK-13, WM-68). Evaluated
	 * for THIS chain, by this chain's runtime; the answer is never reused across chains (MC-71).
	 *
	 * Given the calls of a batch, it asks ONCE, about the one user operation those calls make,
	 * encoded as it will be submitted: a batch is sponsored whole or not at all.
	 */
	checkSponsorship: (
		tx: TransactionRequest | readonly TransactionRequest[],
	) => Promise<SponsorshipPreflight>;
	/** What `value` is denominated in on this chain; the review screen names it, never "ETH" by assumption. */
	nativeCurrency: WalletChainConfig["nativeCurrency"];
	/**
	 * A human-readable account of a transaction request, from the tenant's published mappings and
	 * the library's built-ins, with token symbols and decimals read from this chain. Never rejects:
	 * anything that fails degrades to a warning or an explicit `unknown` result.
	 */
	describeTransaction: (
		tx: TransactionRequest,
	) => Promise<TransactionDescription>;
	/**
	 * The batch form: one description per call, in the order given, each as `describeTransaction`
	 * would describe that call alone. The tenant's mappings are fetched at most once for the batch.
	 * Never rejects.
	 */
	describeCalls: (
		calls: readonly TransactionRequest[],
	) => Promise<TransactionDescription[]>;
};

/** A passkey and wallet wallet-api has just registered (a connect that created a wallet). */
export type NewPasskeyRegistration = {
	/** The credential's registry id, what a rename takes. */
	credentialId: string;
	walletAddress: `0x${string}`;
};

export type WalletRuntimes = {
	/** Built on first use, then memoised (WK-02, MC-44): a session that uses one chain costs one chain. */
	runtimeFor: (chainId: number) => WalletRuntime;
	servedChainIds: readonly number[];
	descriptorFor: (chainId: number) => WalletChainConfig;
	/**
	 * Optional. The last passkey wallet-api registered through the shared injection, if any, and
	 * forgets it: the host reads it once after a connect, to offer naming the new passkey.
	 */
	takeRegistration?: () => NewPasskeyRegistration | null;
};

type FeeEstimator = () => Promise<{
	maxFeePerGas: bigint;
	maxPriorityFeePerGas: bigint;
}>;

/** {@link bundlerOptions}' result: the fee hook is not optional, which is the point of WK-04. */
type BundlerOptions = {
	chain: Chain;
	transport: HttpTransport;
	userOperation: { estimateFeesPerGas: FeeEstimator };
} & Pick<BundlerClientConfig, "paymaster">;

/**
 * Chooses how gas is paid for ON ONE CHAIN — sponsorship is configured per chain (MC-65)
 * and a pre-flight answer is never reused across chains (MC-71).
 *
 * `off` returns nothing at all, so the wallet behaves exactly as the unsponsored path does
 * rather than erroring (R-09). `test-paymaster` is the permissive shim, which needs no service
 * because it approves everything — development and tests only (config validation refuses it in
 * production builds, WK-05). `service` speaks ERC-7677 to the sponsorship service, which decides
 * per transaction and bills the tenant.
 */
function paymasterHooks(
	chain: WalletChainConfig,
	sponsorshipClient:
		| ReturnType<typeof createErc7677PaymasterClient>
		| undefined,
): Pick<BundlerClientConfig, "paymaster"> {
	if (chain.sponsorship === "off") return {};

	if (chain.sponsorship === "test-paymaster") {
		if (!chain.testPaymasterAddress) {
			throw new Error(
				`chain ${chain.chainId}: sponsorship is 'test-paymaster' but no testPaymasterAddress is configured`,
			);
		}
		const paymaster = chain.testPaymasterAddress;
		// The permissive paymaster sponsors everything, so the remaining fields are not needed.
		return {
			paymaster: {
				getPaymasterData: async () => ({ paymaster }) as never,
				getPaymasterStubData: async () => ({ paymaster }) as never,
			},
		};
	}

	if (!sponsorshipClient) {
		throw new Error(
			`chain ${chain.chainId}: sponsorship is 'service' but no sponsorship client was created`,
		);
	}
	return {
		paymaster: {
			getPaymasterData: sponsorshipClient.getPaymasterData as never,
			getPaymasterStubData: sponsorshipClient.getPaymasterStubData as never,
		},
	};
}

/**
 * viem's http transport, through the injection's `sessionFetch`.
 *
 * The default bundler URL is wallet-api's relay (`/v1/bundler/:chainId`), which sits behind the
 * session so that estimation and submission are bound to the wallet that signed in — a wallet
 * origin never needs a route to the bundler itself. The token is read per request, not at
 * construction: the runtime is built before the user signs in and the token changes over the
 * session's life.
 *
 * `sessionFetch` sends the token only to wallet-api URLs, and only wallet-api refusing the token
 * that is still current ends the session (G5). A bundler dialled directly gets no token, and its
 * own 401 (a missing API key, say) is its error, not the end of the session. The response goes
 * back to viem unchanged: viem turns a 401 into an HTTP error it does not retry, and the host
 * maps one from wallet-api to EIP-1193 4100.
 */
export function sessionHttp(
	url: string,
	sessionFetch: typeof fetch,
): HttpTransport {
	return http(url, { fetchFn: sessionFetch });
}

/**
 * The bundler-client options for one chain, as a pure function so the load-bearing shape is
 * testable (WK-04, WK-27): the fee estimator is ALWAYS wired into `userOperation`, there is
 * no construction path that attaches paymaster hooks without it, and the transport always
 * carries the session.
 *
 * Fees must be resolved *before* the paymaster hooks run, not after. A validating paymaster
 * signs the operation's gas fees, so an authorisation issued while `maxFeePerGas` is still unset
 * would either be refused or — worse — signed over zero and then fail on chain with `AA34` once
 * the real fee was filled in. viem populates fees during `prepareUserOperation` when given this
 * hook, which puts them in place before it asks the paymaster for anything.
 */
export function bundlerOptions(
	chainConfig: WalletChainConfig,
	chain: Chain,
	estimateFeesPerGas: FeeEstimator,
	sponsorshipClient:
		| ReturnType<typeof createErc7677PaymasterClient>
		| undefined,
	sessionFetch: typeof fetch,
): BundlerOptions {
	return {
		chain,
		transport: sessionHttp(chainConfig.bundlerUrl, sessionFetch),
		userOperation: { estimateFeesPerGas: async () => estimateFeesPerGas() },
		...paymasterHooks(chainConfig, sponsorshipClient),
	};
}

/**
 * One runtime per served chain (WK-01, MC-43): its own viem chain, public client, bundler
 * client, paymaster hooks, fee estimator, GianoProvider and sponsorship pre-flight. Nothing is
 * shared between chains except the injection — which is chain-agnostic, holds the wallet-api
 * session (WK-03, MC-76), and must NOT be duplicated: duplicating it would duplicate the
 * session. The kit offers no way to construct a runtime with its own injection.
 */
export function createWalletRuntimes(config: WalletConfig): WalletRuntimes {
	if (!config || !Array.isArray(config.chains) || config.chains.length === 0) {
		throw new Error("wallet config: `chains` must list at least one chain");
	}
	const externalUserId = getOrCreateExternalUserId();
	let lastRegistration: NewPasskeyRegistration | null = null;

	const injection = createWalletApiInjection({
		apiUrl: config.walletApiUrl,
		passkeyDevicePreference: config.passkeyDevicePreference,
		externalUserId,
		// The name of a passkey whose connect carries none from the application (see the host's
		// `appPasskeyNames`). No `walletName`: a passkey is never renamed after its wallet's address.
		credentialName: () => passkeyName(config.branding.name),
		onCredentialRegistered: (registered) => {
			lastRegistration = registered;
		},
		sessionToken: localStorage.getItem(SESSION_KEY),
		// wallet-api says nothing about an external user id to a wallet with no registration grant,
		// so a connect with no choice and no session signs in or creates by what this device
		// remembers, and a new wallet never reuses an id: ids here are random and name nobody.
		deviceHoldsPasskey: hasPasskeyOnDevice,
		freshUserIdForNewWallet: true,
		// A passkey wallet-api does not know (a joining passkey that was declined or expired) is
		// not this device's passkey after all: stop offering it as the way to connect.
		onUnknownCredential: forgetPasskeyOnDevice,
		onSessionChanged: (token) => {
			if (token) {
				localStorage.setItem(SESSION_KEY, token);
				// A session comes from a sign-in or a registration: this device holds a passkey.
				markPasskeyOnDevice();
			} else localStorage.removeItem(SESSION_KEY);
		},
		// A discoverable sign-in can reveal the credential's canonical external user id (its
		// passkey was added through a cross-device handoff) — persist it so later ceremonies
		// and silent restores on this device list the credential.
		onExternalUserIdChanged: (id) => localStorage.setItem(USER_ID_KEY, id),
	});

	const byId = new Map(config.chains.map((chain) => [chain.chainId, chain]));
	const runtimes = new Map<number, WalletRuntime>();

	const descriptorFor = (chainId: number): WalletChainConfig => {
		const descriptor = byId.get(chainId);
		if (!descriptor) {
			throw new Error(
				`this wallet does not serve chain ${chainId} (served: ${[...byId.keys()].join(", ")})`,
			);
		}
		return descriptor;
	};

	const runtimeFor = (chainId: number): WalletRuntime => {
		const existing = runtimes.get(chainId);
		if (existing) return existing;
		const runtime = buildRuntime(
			descriptorFor(chainId),
			injection,
			externalUserId,
			config.walletApiUrl,
			config.passkeyDevicePreference,
		);
		runtimes.set(chainId, runtime);
		return runtime;
	};

	return {
		runtimeFor,
		servedChainIds: config.chains.map((chain) => chain.chainId),
		descriptorFor,
		takeRegistration: () => {
			const registered = lastRegistration;
			lastRegistration = null;
			return registered;
		},
	};
}

function buildRuntime(
	chainConfig: WalletChainConfig,
	injection: WalletApiInjection,
	externalUserId: string,
	walletApiUrl: string,
	passkeyDevicePreference?: PasskeyDevicePreference,
): WalletRuntime {
	// Older callers built a WalletChainConfig by hand without nativeCurrency; ETH is what they meant.
	const nativeCurrency = chainConfig.nativeCurrency ?? {
		symbol: "ETH",
		decimals: 18,
		name: "Ether",
	};
	const chain = defineChain({
		id: chainConfig.chainId,
		name: chainConfig.name,
		nativeCurrency: {
			name: nativeCurrency.name ?? nativeCurrency.symbol,
			symbol: nativeCurrency.symbol,
			decimals: nativeCurrency.decimals,
		},
		rpcUrls: { default: { http: [chainConfig.rpcUrl] } },
	});

	// Real fee estimation from the chain — without this, giano-wallet-core falls back to a
	// hardcoded 200 gwei maxFeePerGas, which on low-fee chains (e.g. Sepolia ~1 gwei) inflates
	// the required paymaster prefund ~180× and trips "AA31 paymaster deposit too low".
	const publicClient = createPublicClient({
		chain,
		transport: http(chainConfig.rpcUrl),
	});
	const estimateFeesPerGas: FeeEstimator = async () => {
		try {
			const { maxFeePerGas, maxPriorityFeePerGas } =
				await publicClient.estimateFeesPerGas();
			return { maxFeePerGas, maxPriorityFeePerGas };
		} catch {
			// Non-EIP-1559 chain: both fees at the legacy gas price. The bundler sends a legacy
			// transaction at maxFeePerGas, which the EntryPoint reimburses in full only when the two
			// are equal, so it refuses a priority fee below the max fee (as giano-wallet-core prices it).
			const gasPrice = await publicClient.getGasPrice();
			return { maxFeePerGas: gasPrice, maxPriorityFeePerGas: gasPrice };
		}
	};

	const sponsorshipClient =
		chainConfig.sponsorship === "service"
			? createErc7677PaymasterClient({
					url: chainConfig.paymasterServiceUrl,
					chainId: chainConfig.chainId,
					// the injection holds the session (WK-03): one source of truth, and one place it ends.
					// A tenant's own sponsorship service gets no token, and its 401 is a refusal (G5).
					getSessionToken: injection.getSessionToken,
					onUnauthorized: injection.onUnauthorized,
					sessionEndpoint: injection.isWalletApiUrl(
						chainConfig.paymasterServiceUrl,
					),
				})
			: undefined;

	// The injection holds the session (WK-03): one source of truth for the bearer the relay checks.
	const bundler = createBundlerClient(
		bundlerOptions(
			chainConfig,
			chain,
			estimateFeesPerGas,
			sponsorshipClient,
			injection.sessionFetch,
		),
	);

	const { gianoProvider } = createGianoProvider({
		initialChainId: chainConfig.chainId,
		passkeyDevicePreference,
		bundlers: { [chainConfig.chainId]: bundler },
		chains: [chain],
		transports: { [chainConfig.chainId]: http(chainConfig.rpcUrl) },
		injection,
		factoryAddresses: { [chainConfig.chainId]: chainConfig.factoryAddress },
		estimateFeesPerGas,
	});

	const checkSponsorship = async (
		tx: TransactionRequest | readonly TransactionRequest[],
	): Promise<SponsorshipPreflight> => {
		if (!sponsorshipClient) return { state: "not-applicable" };

		const account = gianoProvider.getSmartAccount();
		if (!account) {
			// No account means no session, and the service would refuse anyway — but calling it would
			// surface as "not your wallet", which is not what happened.
			return {
				state: "unavailable",
				message: "the wallet is not connected yet",
			};
		}

		let callData: `0x${string}`;
		try {
			// The account's own encoder, so the calldata the rules engine decodes is byte-identical to
			// what will actually be submitted (WK-14). Re-encoding it here by hand is how the
			// pre-flight and the real decision come to disagree. A batch goes through the same
			// encoder as one list, as the provider submits it: one call encodes as `execute`, two or
			// more as `executeBatch`.
			const requests: readonly TransactionRequest[] = Array.isArray(tx)
				? tx
				: [tx as TransactionRequest];
			callData = await account.encodeCalls(
				requests.map((call) => ({
					to: call.to ?? account.address,
					value: call.value === undefined ? 0n : BigInt(call.value),
					data: call.data ?? "0x",
				})),
			);
		} catch (error) {
			// Nothing was sent anywhere: the request itself cannot be encoded.
			return {
				state: "invalid",
				message:
					error instanceof Error
						? error.message
						: "the transaction is malformed",
			};
		}

		try {
			const [nonce, fees] = await Promise.all([
				account.getNonce(),
				estimateFeesPerGas(),
			]);

			return toPreflight(
				await sponsorshipClient.checkSponsorship({
					userOperation: {
						sender: account.address,
						nonce,
						callData,
						// The fee matters to the answer: the cost cap and the balance check are both denominated
						// in wei, so a wildly wrong fee estimate produces a wildly wrong verdict.
						maxFeePerGas: fees.maxFeePerGas,
						maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
					},
				}),
			);
		} catch (error) {
			if (isSessionEndedError(error)) return { state: "session-ended" };
			return {
				state: "unavailable",
				message:
					error instanceof Error ? error.message : "sponsorship check failed",
			};
		}
	};

	// null, not false, when the chain cannot be read: "not deployed" would let an owner change
	// skip a chain it never reached and report itself complete.
	const isAccountDeployed = async (
		address: `0x${string}`,
	): Promise<boolean | null> => {
		try {
			const code = await publicClient.getCode({ address });
			return !!code && code !== "0x";
		} catch {
			return null;
		}
	};

	// One describer, so a batch and a single transaction share the mapping cache.
	const { describeTransaction, describeCalls } = createDescriber({
		chainId: chainConfig.chainId,
		walletApiUrl,
		publicClient: publicClient as PublicClient,
		nativeCurrency,
	});

	return {
		provider: gianoProvider,
		injection,
		chainId: chainConfig.chainId,
		chainName: chainConfig.name,
		externalUserId,
		publicClient: publicClient as PublicClient,
		factoryAddress: chainConfig.factoryAddress,
		isAccountDeployed,
		checkSponsorship,
		nativeCurrency,
		describeTransaction,
		describeCalls,
	};
}

function toPreflight(check: SponsorshipCheck): SponsorshipPreflight {
	if (check.sponsored) return { state: "sponsored" };
	// R-21. An outage and a rule refusal call for completely different things from the user — one is
	// "try again in a minute", the other is "this will never work". They must not share a state.
	if (check.reason === "temporarily-unavailable")
		return { state: "unavailable", message: check.message };
	return {
		state: "refused",
		reason: check.reason,
		message: check.message,
		ruleResults: check.ruleResults,
	};
}
