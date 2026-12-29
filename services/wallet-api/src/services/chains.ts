import {
	type ChainType,
	resolveChainType,
} from "@appliedblockchain/giano-contracts";
import type { FastifyBaseLogger } from "fastify";
import { createPublicClient, http, type PublicClient } from "viem";
import type { AppConfig, ResolvedChain } from "../config.js";
import type { Db } from "../db/index.js";
import { type BundlerService, createBundlerService } from "./bundler.js";
import { type ChainFees, createChainFees, feeClientOf } from "./chain-fees.js";
import type { ChainPolicyService } from "./chain-policy.js";
import type {
	ChainProbeRecord,
	ChainVerificationRecord,
} from "./chain-probe.js";
import { createNodeRpcService, type NodeRpcService } from "./node-rpc.js";
import {
	createPaymasterReader,
	type PaymasterReader,
} from "./paymaster-contract.js";
import { createSignerSetCheck, type SignerSet } from "./signer-set.js";
import type { LedgerService } from "./sponsorship-ledger.js";
import {
	createSponsorshipService,
	type SponsorshipService,
} from "./sponsorship-service.js";
import type { SignerSource } from "./sponsorship-signer.js";

/**
 * The chain registry: the ONLY way the backend reaches a chain (MC-96). One entry per
 * configured chain, each holding its own read client, bundler, paymaster reader and
 * sponsorship service — nothing chain-bound is ever shared between chains (MC-50), so no
 * operation for one chain can be submitted through another chain's endpoint (MC-58).
 *
 * One process, per-chain isolation inside it (Q3): this registry is the seam — if
 * per-chain process isolation is ever wanted, it is the only thing that changes shape.
 */

export type ChainServices = {
	descriptor: ResolvedChain;
	chainId: number;
	publicClient: PublicClient;
	/**
	 * Whether the chain is OP Stack, decided once (`resolveChainType`, from the configured
	 * `chainType`) and kept: a chain does not change type at run time. A failed read is not kept, so
	 * the next call tries again.
	 */
	chainType: () => Promise<ChainType>;
	/** What the chain charges for gas now, cached for a few seconds (chain-fees.ts). */
	fees: ChainFees;
	bundler: BundlerService;
	/** Verbatim JSON-RPC to the node, for the wallet read relay (`/v1/rpc/:chainId`). */
	nodeRpc: NodeRpcService;
	entryPoint: `0x${string}`;
	factory: `0x${string}`;
	/** Present when sponsorship is enabled for this chain. */
	paymaster?: PaymasterReader;
	sponsorship?: SponsorshipService;
	/**
	 * 'unavailable' = the endpoint could not be reached — a transient condition, retried in
	 * the background, distinct from a structural misconfiguration (which refuses boot, MC-92).
	 */
	status: "ready" | "unavailable";
	/** The last full verification (boot, or recovery); unset until one has run (B3). */
	verification?: ChainVerificationRecord;
	/** The prober's last reachability probe; unset until one has run (B3). */
	lastProbe?: ChainProbeRecord;
	/**
	 * Whether the active sponsorship signer's address is in this chain's paymaster signer set
	 * (`isSigner`), for one signer key (`ActiveSigner.setKey`: the stored signer's version, or the address
	 * where the environment chooses the signer), from the signer-set check (`signer-set.ts`). Unset while
	 * unknown. With an `hsm` signer, sponsorship on the chain is refused unless it is `true` for the
	 * request's signer.
	 */
	signerSet?: { key: string; rank: number; registered: boolean };
};

/**
 * The chain's type, decided on the first call and kept for every later one. A failed read is not
 * kept, so the next call tries again rather than repeating the failure.
 */
export function chainTypeOnce(
	client: Parameters<typeof resolveChainType>[0],
	configured: ChainType | "auto" | undefined,
): () => Promise<ChainType> {
	let decided: Promise<ChainType> | undefined;
	return () => {
		decided ??= resolveChainType(client, configured).catch((err: unknown) => {
			decided = undefined;
			throw err;
		});
		return decided;
	};
}

export class UnknownChainError extends Error {
	constructor(
		public readonly chainId: number,
		public readonly servedChainIds: number[],
	) {
		super(
			`this deployment does not serve chain ${chainId} (served: ${servedChainIds.join(", ")})`,
		);
		this.name = "UnknownChainError";
	}
}

export type ChainRegistry = {
	get: (chainId: number) => ChainServices;
	tryGet: (chainId: number) => ChainServices | undefined;
	/**
	 * The only chain, when exactly one is configured. Throws otherwise — it is the
	 * single-chain affordance behind MC-53, NOT a default chain: nothing resolves to it when
	 * several chains are served.
	 */
	readonly sole: ChainServices;
	readonly all: readonly ChainServices[];
	readonly size: number;
	servedChainIds: () => number[];
	/**
	 * Any ready chain, for work that is chain-INDEPENDENT by construction — deriving a wallet
	 * address from the factory, which MC-16/MC-22 guarantee (and boot verification checked)
	 * answers identically on every served chain.
	 */
	anyReady: () => ChainServices;
	/**
	 * Runs the signer-set check (`signer-set.ts`) on the given chains, or on every chain, and keeps each
	 * answer on its entry. Never throws, and does nothing without a sponsorship signer.
	 */
	checkSignerSet: (chains?: readonly ChainServices[]) => Promise<void>;
	/** The signer-set results themselves; absent without a sponsorship signer. */
	signerSet?: SignerSet;
};

export type BuildChainRegistryOptions = {
	config: AppConfig;
	db: Db;
	ledger: LedgerService;
	fetchImpl?: typeof fetch;
	/**
	 * The active sponsorship signer, resolved for each request (the stored signer, design D3). Shared by
	 * every chain: authorisations are separated per chain and per paymaster (MC-72).
	 */
	signer?: SignerSource;
	/** Test override: how long a chain's fee reading is kept (chain-fees.ts). 0 reads every time. */
	chainFeesTtlMs?: number;
	/** Test override: one reader for every sponsoring chain, or one for each chain. */
	paymasterReader?: PaymasterReader | ((chainId: number) => PaymasterReader);
	onDecision?: (
		chainId: number,
	) => Parameters<typeof createSponsorshipService>[0]["onDecision"];
	/**
	 * Receives the raw errors behind sponsorship outages (see `SponsorshipServiceOptions.log`), and the
	 * signer-set check's findings.
	 */
	log?: Pick<FastifyBaseLogger, "info" | "warn" | "error">;
	/**
	 * Each chain's relay policy, so sponsorship refuses what the relay would refuse under
	 * `chain-policy` before it reserves or signs; see `SponsorshipServiceOptions.chainPolicy`.
	 */
	chainPolicies?: Pick<ChainPolicyService, "resolveFor">;
};

export function buildChainRegistry(
	options: BuildChainRegistryOptions,
): ChainRegistry {
	const {
		config,
		db,
		ledger,
		fetchImpl,
		signer,
		paymasterReader,
		onDecision,
		log,
		chainPolicies,
	} = options;

	const entries = new Map<number, ChainServices>();
	const signerSet =
		signer && log ? createSignerSetCheck({ signer, log }) : undefined;

	// One bound for every call to an upstream we do not control (G37).
	const limits = {
		timeoutMs: config.UPSTREAM_TIMEOUT_MS,
		maxBytes: config.UPSTREAM_MAX_RESPONSE_BYTES,
	};

	for (const descriptor of config.CHAINS) {
		const publicClient = createPublicClient({
			transport: http(descriptor.rpcUrl, { timeout: limits.timeoutMs }),
		});
		const bundler = createBundlerService(
			descriptor.bundlerUrl,
			descriptor.entryPoint,
			{
				limits,
				sendTimeoutMs: config.UPSTREAM_SEND_TIMEOUT_MS,
				fetchImpl,
				// One token for every chain's bundler: the URLs differ per chain, the secret does not.
				authToken: config.BUNDLER_AUTH_TOKEN,
			},
		);
		// Not `fetchImpl`: that override stands in for the bundler in tests; the node is a real endpoint there.
		const nodeRpc = createNodeRpcService(descriptor.rpcUrl, { limits });

		// Both read the entry's client and type at call time, not the ones built here: the entry is
		// what the rest of the service reads, and a test replaces its client.
		const entryOf = () => {
			const entry = entries.get(descriptor.chainId);
			if (!entry)
				throw new Error(`chain ${descriptor.chainId} is not in the registry`);
			return entry;
		};
		const fees = createChainFees({
			client: () => feeClientOf(entryOf().publicClient),
			ttlMs: options.chainFeesTtlMs,
		});

		let paymaster: PaymasterReader | undefined;
		let sponsorship: SponsorshipService | undefined;
		// Sponsorship is available independently per chain (MC-65): enabled deployment-wide by
		// the master switch, and on each chain by that chain resolving a paymaster.
		if (
			config.SPONSORSHIP_ENABLED &&
			descriptor.sponsorshipPaymaster &&
			signer
		) {
			paymaster =
				(typeof paymasterReader === "function"
					? paymasterReader(descriptor.chainId)
					: paymasterReader) ??
				createPaymasterReader({
					client: publicClient,
					address: descriptor.sponsorshipPaymaster,
				});
			sponsorship = createSponsorshipService({
				db,
				chainId: descriptor.chainId,
				paymaster,
				ledger,
				signer,
				entryPoint: descriptor.entryPoint,
				validitySeconds: config.SPONSORSHIP_VALIDITY_SECONDS,
				reservationTtlSeconds: config.SPONSORSHIP_RESERVATION_TTL_SECONDS,
				walletManagementCapWei: config.SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI,
				isEmergencyStopped: () => config.SPONSORSHIP_EMERGENCY_STOP,
				onDecision: onDecision?.(descriptor.chainId),
				log,
				chainPolicy: chainPolicies
					? () => chainPolicies.resolveFor(descriptor)
					: undefined,
				feeSanity: {
					fees: fees.read,
					marginPercent: BigInt(config.SPONSORSHIP_FEE_MARGIN_PERCENT),
					minPriorityFeeCapWei: config.SPONSORSHIP_MIN_PRIORITY_FEE_CAP_WEI,
					preVerificationGasMarginPercent: BigInt(
						config.SPONSORSHIP_PVG_MARGIN_PERCENT,
					),
					chainType: () => entryOf().chainType(),
				},
				// An HSM key's address must be confirmed in the signer set first (design D4); a local key
				// is only warned about, so the dev and e2e stacks keep their start-up order.
				signerRegistered: signerSet
					? async (active) => {
							const entry = entries.get(descriptor.chainId);
							return entry ? signerSet.ensure(entry, active) : undefined;
						}
					: undefined,
			});
		}

		entries.set(descriptor.chainId, {
			descriptor,
			chainId: descriptor.chainId,
			publicClient,
			chainType: chainTypeOnce(publicClient, descriptor.chainType),
			fees,
			bundler,
			nodeRpc,
			entryPoint: descriptor.entryPoint,
			factory: descriptor.factory,
			paymaster,
			sponsorship,
			status: "ready",
		});
	}

	const all = [...entries.values()];
	const servedChainIds = () => all.map((entry) => entry.chainId);

	return {
		get(chainId) {
			const entry = entries.get(chainId);
			if (!entry) throw new UnknownChainError(chainId, servedChainIds());
			return entry;
		},
		tryGet: (chainId) => entries.get(chainId),
		get sole() {
			if (all.length !== 1) {
				throw new Error(
					`registry.sole is a single-chain affordance — ${all.length} chains are configured (MC-53: never guess)`,
				);
			}
			return all[0];
		},
		get all() {
			return all;
		},
		get size() {
			return all.length;
		},
		servedChainIds,
		anyReady() {
			const ready = all.find((entry) => entry.status === "ready");
			if (!ready) throw new Error("no chain is currently available");
			return ready;
		},
		checkSignerSet: async (chains = all) => {
			await signerSet?.check(chains);
		},
		signerSet,
	};
}
