import { and, eq } from "drizzle-orm";
import type { FastifyBaseLogger } from "fastify";
import type { Address, Hex } from "viem";
import type { Db } from "../db/index.js";
import { sponsorshipDecisions, tenantSponsorship } from "../db/schema.js";
import type { ResolvedChainPolicy } from "./chain-policy.js";
import {
	computeUserOpHash,
	encodePaymasterAndData,
	encodePaymasterData,
	encodeStubPaymasterData,
	type PaymasterReader,
	tenantIdToBytes16,
} from "./paymaster-contract.js";
import type { SessionContext } from "./sessions.js";
import {
	DENY_ALL_SPONSORSHIP,
	parseSponsorshipConfig,
	type SponsorshipConfig,
} from "./sponsorship-config.js";
import type { LedgerService } from "./sponsorship-ledger.js";
import { readActiveRules } from "./sponsorship-rule-store.js";
import {
	type CandidateOperation,
	computeMaxCost,
	computeOverheadBound,
	decodeInnerCalls,
	evaluateSponsorship,
	type SponsorshipDecision,
	type SponsorshipRefusalReason,
	type SponsorshipRuleResult,
} from "./sponsorship-rules.js";
import type {
	ActiveSigner,
	SignerResolution,
	SignerSource,
} from "./sponsorship-signer.js";
import { mergePolicy } from "./tenant-policy.js";
import { UNKNOWN_TENANT_LABEL } from "./tenant-slug.js";

/**
 * The sponsorship decision, end to end.
 *
 * Two entry points, and the difference between them is the whole design:
 *
 *   `stub` evaluates the rules and reads the balance, and reserves nothing. It runs during gas
 *   estimation, possibly repeatedly, and it is also what the wallet's review screen calls before
 *   it renders an approve button — so a refusal reaches the user *before* they are asked for a
 *   fingerprint, and estimation noise never fills the reservation ledger.
 *
 *   `data` re-evaluates authoritatively, reserves atomically, and signs. It runs once, immediately
 *   before the user's passkey signature, which puts the reservation strictly before the moment the
 *   user can commit.
 */

export type SponsorshipMethod = "stub" | "data";

export type SponsorshipRequest = {
	method: SponsorshipMethod;
	session: SessionContext;
	/** The slug of the session's tenant, for the decision event's metric label. */
	tenantSlug?: string;
	candidate: CandidateOperation;
	nonce: bigint;
	/** Packed as the EntryPoint packs them, because the authorisation signs them in that form. */
	accountGasLimits: Hex;
	gasFees: Hex;
	/**
	 * The tenant's stored relay policy. Its caps apply over the chain's, as the relay merges them
	 * (`mergePolicy`), so the authorisation is held to the same caps the relay applies to this tenant.
	 */
	tenantPolicy?: unknown;
	/**
	 * The gas and fee fields the client left out, which the route filled with estimation placeholders.
	 * A stub does not hold those to the relay caps: they are not the values the wallet will submit,
	 * and `data` checks the ones it does. `data` checks every field, because it signs them all.
	 */
	estimatedFields?: ReadonlySet<RelayCapField>;
};

export type SponsorshipSuccess = {
	outcome: "allowed";
	paymaster: Address;
	paymasterData: Hex;
	paymasterVerificationGasLimit: bigint;
	paymasterPostOpGasLimit: bigint;
	feeWei: bigint;
	/**
	 * The hash the operation will have on chain. Present only for a real authorisation: a stub's
	 * dummy signature gives a hash the submitted operation will not have, and returning that would
	 * be worse than returning nothing.
	 */
	useropHash?: Hex;
	decisionId: string;
};

export type SponsorshipRefusal = {
	outcome: "refused";
	reason: ServiceRefusalReason;
	message: string;
	ruleResults: SponsorshipRuleResult[];
	decisionId?: string;
};

export type SponsorshipOutcome = SponsorshipSuccess | SponsorshipRefusal;

/**
 * The rules engine's reasons, plus the two the service decides itself: `temporarily-unavailable`
 * (an outage) and `sender-limit` (the wallet holds too many live authorisations; see
 * `MAX_LIVE_RESERVATIONS_PER_SENDER`). The latter is neither the tenant's balance nor an outage, so
 * it is named for what it is, and the wallet can say to wait for its pending transactions.
 */
export type ServiceRefusalReason =
	| SponsorshipRefusalReason
	| "temporarily-unavailable"
	| "sender-limit";

export type SponsorshipServiceOptions = {
	db: Db;
	chainId: number;
	paymaster: PaymasterReader;
	ledger: LedgerService;
	/**
	 * The active signer, resolved once for each request (OpenSpec `hsm-signing-keys`, design D3): its
	 * address goes in `paymasterData.signer` and its key signs, so the two always match.
	 */
	signer: SignerSource;
	/** `validUntil` window. Minutes, not hours: an authorisation is a commitment of real money. */
	validitySeconds: number;
	/** Deliberately longer than the validity window, so a reservation outlives its authorisation. */
	reservationTtlSeconds: number;
	/**
	 * The platform's cap on a single wallet-management operation.
	 *
	 * Platform configuration rather than the tenant's, because wallet management is sponsored
	 * whatever a tenant's allowlist says — so this is the bound on the one spend path a tenant
	 * cannot close.
	 */
	walletManagementCapWei: bigint;
	/** The EntryPoint this service authorises for. Part of the operation's hash. */
	entryPoint: Address;
	/** Flips issuance off immediately, without a restart. The first response to a suspected compromise. */
	isEmergencyStopped: () => boolean;
	/**
	 * The chain's relay policy as the relay applies it (chain-policy.ts), read for each decision. When
	 * it has a problem, the relay refuses every sponsored operation on the chain under `chain-policy`,
	 * so nothing is reserved or signed for one. Its gas and fee caps bound what the authorisation
	 * signs, as they bound what the relay submits. Without it, both checks are skipped.
	 */
	chainPolicy?: () => Promise<
		Pick<ResolvedChainPolicy, "policy" | "problems" | "paymasterProblems">
	>;
	/**
	 * Whether the request's signer is confirmed in this chain's paymaster signer set (`signer-set.ts`),
	 * checking the chain when no result is kept for the signer's key. With an HSM signer, sponsorship is
	 * refused with `temporarily-unavailable` unless it answers `true`: the paymaster would reject every
	 * authorisation from a key it does not know. A local signer is never refused for it (OpenSpec
	 * `hsm-signing-keys`, design D4). Without it, the check is skipped.
	 */
	signerRegistered?: (signer: ActiveSigner) => Promise<boolean | undefined>;
	/**
	 * Receives the raw error behind a "temporarily-unavailable" refusal. The refusal itself carries
	 * only a fixed detail string: an internal error message can name hosts, RPC URLs or signer
	 * internals, and the refusal reaches the API client and the tenant's decision log.
	 */
	log?: Pick<FastifyBaseLogger, "error">;
	onDecision?: (event: {
		tenantId: string;
		/** The tenant's slug, the `tenant` label of the decision metrics; `unknown` when not resolved. */
		tenantSlug: string;
		method: SponsorshipMethod;
		outcome: "allowed" | "refused";
		reason?: string;
		/** The rules the decision failed, so that an outage can be told apart by its cause. */
		failedRules?: string[];
		keyId?: string;
	}) => void;
	now?: () => number;
};

export type SponsorshipService = {
	decide: (request: SponsorshipRequest) => Promise<SponsorshipOutcome>;
	getConfig: (
		tenantId: string,
	) => Promise<{ config: SponsorshipConfig; unparseable: boolean }>;
	health: () => Promise<"ok" | "unavailable">;
};

/**
 * The rule refusals that are about this chain's ledger, not the tenant: the `paymaster-tenant`
 * refusal takes their place for a tenant the chain's paymaster cannot sponsor. Every other reason is
 * about the tenant's own settings for this chain, which the app's team can fix, and wins over it.
 */
const CHAIN_SCOPED_REASONS: ReadonlySet<SponsorshipRefusalReason> = new Set([
	"insufficient-balance",
	"tenant-in-deficit",
]);

/** The refusal detail for each reason no signer can sign; fixed text, since it reaches the client. */
const SIGNER_UNAVAILABLE_DETAIL: Record<
	Extract<SignerResolution, { ok: false }>["reason"],
	string
> = {
	"not-configured": "no sponsorship signer is configured",
	"no-local-key": "the sponsorship signer is unavailable",
	"address-mismatch": "the sponsorship signer is unavailable",
	"key-unavailable": "the sponsorship signer is unavailable",
	"store-unavailable": "the sponsorship signer is unavailable",
};

/** How often a chain's relay-policy problem is logged at error level, as the relay does. */
const CHAIN_POLICY_LOG_INTERVAL_MS = 5 * 60_000;

export function createSponsorshipService(
	options: SponsorshipServiceOptions,
): SponsorshipService {
	const { db, chainId, paymaster, ledger, signer } = options;
	const now = options.now ?? (() => Date.now());
	/** When a chain-policy refusal was last logged at error level (once per interval). */
	let chainPolicyLoggedAt: number | undefined;
	/**
	 * The tenant slug of each request being decided, by its session: every decision of a request is
	 * recorded from that session, so the event finds the slug without each gate passing it on.
	 */
	const slugOf = new WeakMap<SessionContext, string>();
	const tenantSlugOf = (session: SessionContext) =>
		slugOf.get(session) ?? UNKNOWN_TENANT_LABEL;

	async function getConfig(
		tenantId: string,
	): Promise<{ config: SponsorshipConfig; unparseable: boolean }> {
		const [row] = await db
			.select({ config: tenantSponsorship.config })
			.from(tenantSponsorship)
			.where(
				and(
					eq(tenantSponsorship.tenantId, tenantId),
					eq(tenantSponsorship.chainId, chainId),
				),
			);

		// No row at all is not a broken configuration — it is a tenant that has not configured
		// sponsorship, which is the correct default and gets the "switched off" reason rather than
		// the "your configuration is broken" one.
		if (!row) return { config: DENY_ALL_SPONSORSHIP, unparseable: false };

		const parsed = parseSponsorshipConfig(row.config);
		return { config: parsed.config, unparseable: !parsed.ok };
	}

	async function recordDecision(args: {
		session: SessionContext;
		method: SponsorshipMethod;
		sender: string;
		outcome: "allowed" | "refused";
		reason?: string;
		ruleResults: SponsorshipRuleResult[];
		feeWei?: bigint;
		reservationId?: string;
		useropHash?: string;
		/** The rules that allowed the operation's application calls. */
		ruleIds?: string[];
	}): Promise<string> {
		const [row] = await db
			.insert(sponsorshipDecisions)
			.values({
				tenantId: args.session.tenantId,
				chainId,
				userId: args.session.userId,
				sessionId: args.session.sessionId,
				method: args.method,
				sender: args.sender.toLowerCase(),
				outcome: args.outcome,
				reason: args.reason,
				ruleResults: args.ruleResults,
				ruleIds: args.ruleIds ?? [],
				feeWei: args.feeWei?.toString(),
				reservationId: args.reservationId,
				useropHash: args.useropHash,
			})
			.returning({ id: sponsorshipDecisions.id });

		options.onDecision?.({
			tenantId: args.session.tenantId,
			tenantSlug: tenantSlugOf(args.session),
			method: args.method,
			outcome: args.outcome,
			reason: args.reason,
			failedRules: args.ruleResults.filter((r) => !r.passed).map((r) => r.rule),
		});
		return row.id;
	}

	async function refuse(args: {
		session: SessionContext;
		method: SponsorshipMethod;
		sender: string;
		reason: ServiceRefusalReason;
		message: string;
		ruleResults: SponsorshipRuleResult[];
		feeWei?: bigint;
		ruleIds?: string[];
	}): Promise<SponsorshipRefusal> {
		const decisionId = await recordDecision({ ...args, outcome: "refused" });
		return {
			outcome: "refused",
			reason: args.reason,
			message: args.message,
			ruleResults: args.ruleResults,
			decisionId,
		};
	}

	/** What an allowed request carries from the gates to its answer. */
	type AllowedStep = {
		decision: Extract<SponsorshipDecision, { allowed: true }>;
		feeWei: bigint;
		onChain: { postOpGasAllowance: bigint; penaltyBps: bigint };
		tenantId: ReturnType<typeof tenantIdToBytes16>;
		validUntil: number;
		validAfter: number;
		active: ActiveSigner;
	};

	// ── The decision's steps, in the order `decide` runs them ─────────────────────────────────
	//
	// Each gate returns its refusal, or nothing to let the request on. The order is part of the
	// design: a later gate must never run for a request an earlier one refuses.

	/** Gate 1: the deployment-wide stop. */
	async function emergencyStopGate(
		request: SponsorshipRequest,
	): Promise<SponsorshipRefusal | undefined> {
		const { session, candidate, method } = request;
		// The deployment-wide stop comes first: when it is on, nothing about a particular tenant or
		// operation should be able to produce a signature.
		if (options.isEmergencyStopped()) {
			return refuse({
				session,
				method,
				sender: candidate.sender,
				reason: "temporarily-unavailable",
				message: "sponsorship is temporarily unavailable",
				ruleResults: [
					{
						rule: "emergency-stop",
						passed: false,
						detail: "issuance is stopped deployment-wide",
					},
				],
			});
		}
		return undefined;
	}

	/** Gate 2: the chain's relay policy is usable, and the operation is within the relay's caps. */
	async function chainPolicyGate(
		request: SponsorshipRequest,
	): Promise<SponsorshipRefusal | undefined> {
		const { session, candidate, method } = request;
		// The chain's relay policy next: when it is broken, or undecided in production, the relay
		// refuses every sponsored operation on the chain under `chain-policy`. Signing one would hold
		// a reservation against the tenant's balance until its TTL ran out, for an operation that can
		// never be relayed. Every sponsored operation carries a paymaster, so the problems that
		// refuse only those count too. The platform fixes this, not the tenant: an outage to it.
		// The problems name env vars, GIANO_CHAINS paths and validation errors, so they go to the
		// server log, at error level at most once per interval, and the refusal carries a fixed
		// detail, as the relay's does.
		if (options.chainPolicy) {
			const { problems, paymasterProblems, policy } =
				await options.chainPolicy();
			const chainProblems = [...problems, ...paymasterProblems];
			if (chainProblems.length > 0) {
				const at = Date.now();
				if (
					chainPolicyLoggedAt === undefined ||
					at - chainPolicyLoggedAt >= CHAIN_POLICY_LOG_INTERVAL_MS
				) {
					chainPolicyLoggedAt = at;
					options.log?.error(
						{ chainId, problems: chainProblems.join("; ") },
						"sponsorship refused: the chain's relay policy has a problem",
					);
				}
				return refuse({
					session,
					method,
					sender: candidate.sender,
					reason: "temporarily-unavailable",
					message:
						"sponsorship is temporarily unavailable: this chain's relay policy is not usable",
					ruleResults: [
						{
							rule: "chain-policy",
							passed: false,
							detail:
								"this chain's relay policy is not usable, so its sponsored operations are refused. The operator has been told",
						},
					],
				});
			}
			// The relay's gas and fee caps next. A sponsored operation need not pass through the relay:
			// anyone may hand it to the EntryPoint and name themselves beneficiary, and the EntryPoint
			// pays the beneficiary preVerificationGas and the unused-gas penalty at the signed fee. With
			// only the cost cap as a bound, a session holder could sign those up to the whole cap and
			// collect it, so the authorisation signs nothing the relay would refuse. The caps are the
			// ones the relay applies to this tenant: the chain's, with the tenant's own over them. A
			// stored tenant policy that does not parse leaves the chain's caps (the relay refuses that
			// tenant's operations under `tenant-policy` anyway).
			const caps = mergePolicy(policy, request.tenantPolicy, chainId);
			const overCaps = relayCapFailures(
				request,
				caps,
				method === "stub" ? request.estimatedFields : undefined,
			);
			if (overCaps.length > 0) {
				return refuse({
					session,
					method,
					sender: candidate.sender,
					reason: "cost-exceeds-cap",
					message: `the operation exceeds this chain's relay caps: ${overCaps.join("; ")}`,
					ruleResults: [
						{
							rule: "relay-gas-caps",
							passed: false,
							detail: overCaps.join("; "),
						},
					],
				});
			}
		}
		return undefined;
	}

	/** Gate 3: a signer can sign. Refuses with the fixed detail for why none can. */
	function signerGate(
		request: SponsorshipRequest,
		active: Extract<SignerResolution, { ok: false }>,
	): Promise<SponsorshipRefusal> {
		const { session, candidate, method } = request;
		return refuse({
			session,
			method,
			sender: candidate.sender,
			reason: "temporarily-unavailable",
			message: "the sponsorship signer is unavailable",
			ruleResults: [
				{
					rule: "signer",
					passed: false,
					detail: SIGNER_UNAVAILABLE_DETAIL[active.reason],
				},
			],
		});
	}

	/** Gate 4: an HSM signer is confirmed in this chain's paymaster signer set. */
	async function signerRegisteredGate(
		request: SponsorshipRequest,
		active: ActiveSigner,
	): Promise<SponsorshipRefusal | undefined> {
		const { session, candidate, method } = request;
		// A key the paymaster does not have in its signer set would buy only an on-chain rejection, and a
		// reservation held until its TTL. The signer-set check logged the cause; the refusal carries a
		// fixed detail, and counts as a signer outage. A local key is only warned about (design D4).
		if (
			active.kind === "hsm" &&
			options.signerRegistered &&
			(await options.signerRegistered(active)) !== true
		) {
			return refuse({
				session,
				method,
				sender: candidate.sender,
				reason: "temporarily-unavailable",
				message: "sponsorship is temporarily unavailable on this chain",
				ruleResults: [
					{
						rule: "signer-registered",
						passed: false,
						detail:
							"the sponsorship signer is not confirmed in this chain's paymaster signer set",
					},
				],
			});
		}
		return undefined;
	}

	/** Gate 5: the paymaster's parameters and the tenant's record, read live. A failed read is an outage. */
	async function readPaymasterGate(
		request: SponsorshipRequest,
		tenantId: ReturnType<typeof tenantIdToBytes16>,
	): Promise<
		| { refusal: SponsorshipRefusal }
		| {
				refusal?: undefined;
				onChain: { postOpGasAllowance: bigint; penaltyBps: bigint };
				feeWei: bigint;
				tenantOnChain: { registered: boolean; enabled: boolean };
		  }
	> {
		const { session, candidate, method } = request;
		// Anything read from the chain can fail, and a chain read failing is an outage — never a
		// rule refusal. Conflating the two would have the wallet tell a user their app does not
		// support this contract when in fact the RPC is down.
		// The tenant's record carries its fee, and whether the paymaster will sponsor it at all
		// (openspec tenant-chain-readiness D1): read live, because a disable must hold on the next
		// decision, not after the watcher catches up.
		let onChain: { postOpGasAllowance: bigint; penaltyBps: bigint };
		let feeWei: bigint;
		let tenantOnChain: { registered: boolean; enabled: boolean };
		try {
			const [params, record] = await Promise.all([
				paymaster.params(),
				paymaster.tenant(tenantId),
			]);
			onChain = params;
			feeWei = record.feeWei;
			tenantOnChain = record;
		} catch (error) {
			options.log?.error(
				{ err: error, tenantId: session.tenantId, chainId },
				"sponsorship refused: the paymaster could not be read",
			);
			return {
				refusal: await refuse({
					session,
					method,
					sender: candidate.sender,
					reason: "temporarily-unavailable",
					message: "the paymaster could not be read",
					ruleResults: [
						{
							rule: "paymaster-reachable",
							passed: false,
							detail: "paymaster read failed",
						},
					],
				}),
			};
		}
		return { onChain, feeWei, tenantOnChain };
	}

	/** The tenant's rules, settings and balance, evaluated for the operation. Refuses nothing itself. */
	async function evaluateRules(
		request: SponsorshipRequest,
		feeWei: bigint,
		onChain: { postOpGasAllowance: bigint; penaltyBps: bigint },
	): Promise<SponsorshipDecision> {
		const { session, candidate } = request;
		// Only the rules for the operation's own targets: evaluation must not depend on how many
		// rules a tenant has. An undecodable operation has no targets, and the engine refuses it.
		const targets = (decodeInnerCalls(candidate.callData) ?? []).map(
			(call) => call.target,
		);
		const [{ config, unparseable }, balance, { rules, hasActiveRules }] =
			await Promise.all([
				getConfig(session.tenantId),
				ledger.getBalanceView(session.tenantId, chainId),
				readActiveRules(db, {
					tenantId: session.tenantId,
					chainId,
					contracts: targets,
					now: new Date(now()),
				}),
			]);

		return evaluateSponsorship({
			candidate,
			config,
			rules,
			hasActiveRules,
			balance,
			feeWei,
			overhead: onChain,
			walletManagementCapWei: options.walletManagementCapWei,
			sessionWalletAddress: session.walletAddress as Address,
			configUnparseable: unparseable,
		});
	}

	/** Gate 6: the paymaster would sponsor this tenant. Gives way to a tenant-wide rule refusal. */
	async function paymasterTenantGate(
		request: SponsorshipRequest,
		decision: SponsorshipDecision,
		tenantOnChain: { registered: boolean; enabled: boolean },
		feeWei: bigint,
	): Promise<SponsorshipRefusal | undefined> {
		const { session, candidate, method } = request;
		// A tenant the paymaster would refuse is told so here (D2, D3). Signing would only buy an
		// on-chain revert (UnknownTenant or TenantDisabled) and hold a reservation until it expired.
		// The rules ran first: a refusal they give for a tenant-wide reason (the tenant's switch, its
		// config, its allowlist, the platform rules) holds on every chain, so it is the reason the
		// wallet and an owner change are told, not "not set up on this network". Only a balance
		// refusal gives way: this chain's balance of an unregistered tenant says nothing useful, and
		// "out of credit" would send its team to fund a tenant the paymaster cannot sponsor.
		if (
			!(tenantOnChain.registered && tenantOnChain.enabled) &&
			(decision.allowed || CHAIN_SCOPED_REASONS.has(decision.reason))
		) {
			const detail = tenantOnChain.registered
				? "disabled on the paymaster"
				: "not registered on the paymaster";
			return refuse({
				session,
				method,
				sender: candidate.sender,
				reason: "sponsorship-disabled",
				message: `sponsorship is unavailable: this tenant is ${detail}`,
				ruleResults: [
					{ rule: "paymaster-tenant", passed: false, detail },
					...decision.results,
				],
				feeWei,
			});
		}
		return undefined;
	}

	/** The stub answer: reserves nothing and signs nothing. */
	async function answerStub(
		request: SponsorshipRequest,
		step: AllowedStep,
	): Promise<SponsorshipSuccess> {
		const { session, candidate, method } = request;
		const { decision, feeWei, tenantId, validUntil, validAfter, active } = step;
		const decisionId = await recordDecision({
			session,
			method,
			sender: candidate.sender,
			outcome: "allowed",
			ruleResults: decision.results,
			feeWei,
			ruleIds: decision.ruleIds,
		});
		return {
			outcome: "allowed",
			paymaster: paymaster.address,
			paymasterData: encodeStubPaymasterData({
				tenantId,
				validUntil,
				validAfter,
				feeWei,
				// A plausible-looking dummy: the real signer's address is not a secret, but the stub
				// must not be mistaken for an authorisation, and a zero signature never verifies.
				signer: active.address,
			}),
			paymasterVerificationGasLimit: candidate.paymasterVerificationGasLimit,
			paymasterPostOpGasLimit: candidate.paymasterPostOpGasLimit,
			feeWei,
			decisionId,
		};
	}

	/** The authorisation: reserve, then sign, then record. Real money is at stake from here on. */
	async function authorise(
		request: SponsorshipRequest,
		step: AllowedStep,
	): Promise<SponsorshipOutcome> {
		const { session, candidate, method } = request;
		const {
			decision,
			feeWei,
			onChain,
			tenantId,
			validUntil,
			validAfter,
			active,
		} = step;
		// From here on real money is at stake, so the order is: reserve, then sign. Signing first
		// would leave an authorisation in the wild that no reservation covers.
		const reservation = await ledger.reserve({
			tenantId: session.tenantId,
			chainId,
			sender: candidate.sender,
			nonce: request.nonce,
			maxCostWei: computeMaxCost(candidate),
			feeWei,
			overheadWei: computeOverheadBound(candidate, onChain),
			ttlSeconds: options.reservationTtlSeconds,
		});

		if (!reservation.reserved) {
			// The rules engine said the balance was sufficient a moment ago and the ledger disagrees,
			// which means a concurrent request took the room in between. That is exactly the case the
			// reservation ledger exists to catch, and refusing here is what stops the collective
			// overdraw the chain could not undo.
			const cause =
				reservation.cause === "duplicate-in-flight"
					? "an authorisation for this operation is already in flight"
					: reservation.cause === "sender-limit"
						? "this wallet has too many authorisations in flight"
						: "another operation reserved the remaining balance first";
			return refuse({
				session,
				method,
				sender: candidate.sender,
				reason:
					reservation.cause === "sender-limit"
						? "sender-limit"
						: "insufficient-balance",
				message: cause,
				ruleResults: [
					...decision.results,
					{ rule: "reserve", passed: false, detail: cause },
				],
				feeWei,
				ruleIds: decision.ruleIds,
			});
		}

		const initCode: Hex = candidate.factory
			? `${candidate.factory}${(candidate.factoryData ?? "0x").slice(2)}`
			: "0x";

		let signature: Hex;
		try {
			signature = await active.signer.signAuthorisation({
				chainId,
				paymaster: paymaster.address,
				sender: candidate.sender,
				nonce: request.nonce,
				initCode,
				callData: candidate.callData,
				accountGasLimits: request.accountGasLimits,
				preVerificationGas: candidate.preVerificationGas,
				gasFees: request.gasFees,
				paymasterVerificationGasLimit: candidate.paymasterVerificationGasLimit,
				paymasterPostOpGasLimit: candidate.paymasterPostOpGasLimit,
				tenantId,
				validUntil,
				validAfter,
				feeWei,
			});
		} catch (error) {
			// Release immediately rather than letting the TTL run: a signing failure that held the
			// tenant's funds for minutes would be indistinguishable from having spent them.
			await ledger.release(reservation.id);
			options.log?.error(
				{ err: error, tenantId: session.tenantId, chainId },
				"sponsorship refused: the sponsorship signer is unavailable",
			);
			return refuse({
				session,
				method,
				sender: candidate.sender,
				reason: "temporarily-unavailable",
				message: "the sponsorship signer is unavailable",
				ruleResults: [
					...decision.results,
					{ rule: "sign", passed: false, detail: "signer unavailable" },
				],
				feeWei,
				ruleIds: decision.ruleIds,
			});
		}

		const paymasterData = encodePaymasterData({
			tenantId,
			validUntil,
			validAfter,
			feeWei,
			signer: active.address,
			signature,
		});

		/*
		 * The operation's hash, recorded against the reservation.
		 *
		 * It is computable here — the hash covers `paymasterAndData` but not the account signature,
		 * so it is fixed the moment the authorisation is signed. Recording it is what lets the
		 * watcher settle this reservation when it sees the matching `Sponsored` event: that event
		 * carries the hash and not the nonce, so without this every reservation would sit untouched
		 * until its TTL expired, with the tenant's balance looking spent the whole time.
		 */
		const useropHash = computeUserOpHash({
			sender: candidate.sender,
			nonce: request.nonce,
			initCode,
			callData: candidate.callData,
			accountGasLimits: request.accountGasLimits,
			preVerificationGas: candidate.preVerificationGas,
			gasFees: request.gasFees,
			paymasterAndData: encodePaymasterAndData({
				paymaster: paymaster.address,
				paymasterVerificationGasLimit: candidate.paymasterVerificationGasLimit,
				paymasterPostOpGasLimit: candidate.paymasterPostOpGasLimit,
				paymasterData,
			}),
			entryPoint: options.entryPoint,
			chainId,
		});
		await ledger.attachUseropHash(reservation.id, useropHash);

		const decisionId = await recordDecision({
			session,
			method,
			sender: candidate.sender,
			outcome: "allowed",
			ruleResults: decision.results,
			feeWei,
			reservationId: reservation.id,
			useropHash,
			ruleIds: decision.ruleIds,
		});

		options.onDecision?.({
			tenantId: session.tenantId,
			tenantSlug: tenantSlugOf(session),
			method,
			outcome: "allowed",
			keyId: active.signer.keyId,
		});

		return {
			outcome: "allowed",
			paymaster: paymaster.address,
			paymasterData,
			paymasterVerificationGasLimit: candidate.paymasterVerificationGasLimit,
			paymasterPostOpGasLimit: candidate.paymasterPostOpGasLimit,
			feeWei,
			useropHash,
			decisionId,
		};
	}

	return {
		getConfig,

		health: async () => {
			const active = await signer();
			return active.ok ? active.signer.health() : "unavailable";
		},

		async decide(request) {
			const { session, candidate, method } = request;
			if (request.tenantSlug !== undefined)
				slugOf.set(session, request.tenantSlug);
			const tenantId = tenantIdToBytes16(session.tenantId);

			const stopped = await emergencyStopGate(request);
			if (stopped) return stopped;

			const policyRefusal = await chainPolicyGate(request);
			if (policyRefusal) return policyRefusal;

			// The signer next, resolved once: this request names and signs with this key only (design D3).
			// With no usable signer (none stored, no local key, an address that does not match, or the key
			// service down), the store logged the cause; the refusal carries a fixed detail.
			// `validUntil` counts from now, before the signer is read: a request that read the old signer
			// just before a switch then gives an authorisation that ends by the switch time plus the
			// validity, however long its later reads take, so within the previous signer's `removableAfter`
			// (design D5).
			const resolvedAt = now();
			const active = await signer();
			if (!active.ok) return signerGate(request, active);

			const unregistered = await signerRegisteredGate(request, active);
			if (unregistered) return unregistered;

			const chain = await readPaymasterGate(request, tenantId);
			if (chain.refusal) return chain.refusal;
			const { onChain, feeWei, tenantOnChain } = chain;

			const decision = await evaluateRules(request, feeWei, onChain);

			const tenantRefusal = await paymasterTenantGate(
				request,
				decision,
				tenantOnChain,
				feeWei,
			);
			if (tenantRefusal) return tenantRefusal;

			if (!decision.allowed) {
				return refuse({
					session,
					method,
					sender: candidate.sender,
					reason: decision.reason,
					message: decision.detail ?? "sponsorship refused",
					ruleResults: decision.results,
					feeWei,
					ruleIds: decision.ruleIds,
				});
			}

			const validAfter = 0;
			const validUntil =
				Math.floor(resolvedAt / 1000) + options.validitySeconds;

			const step: AllowedStep = {
				decision,
				feeWei,
				onChain,
				tenantId,
				validUntil,
				validAfter,
				active,
			};
			// The stub call reserves nothing and signs nothing. It runs during estimation, possibly
			// several times per transaction, and reserving there would fill the ledger with claims for
			// operations the user never approved.
			if (method === "stub") return answerStub(request, step);
			return authorise(request, step);
		},
	};
}

/** Packs two 128-bit values the way the EntryPoint does, because the signature covers that form. */
export function packUints(high: bigint, low: bigint): Hex {
	return `0x${((high << 128n) | low).toString(16).padStart(64, "0")}`;
}

/** The operation's fields the relay caps (userop-policy.ts). */
export type RelayCapField =
	| "callGasLimit"
	| "verificationGasLimit"
	| "preVerificationGas"
	| "paymasterVerificationGasLimit"
	| "paymasterPostOpGasLimit"
	| "maxFeePerGas"
	| "maxPriorityFeePerGas";

/**
 * The relay's gas and fee caps (userop-policy.ts) that the operation's signed fields exceed, leaving
 * out the fields in `skip`. The priority fee is read back from `gasFees`, the packed form the
 * authorisation signs.
 */
function relayCapFailures(
	request: SponsorshipRequest,
	policy: Pick<
		ResolvedChainPolicy["policy"],
		| "maxCallGas"
		| "maxVerificationGas"
		| "maxPreVerificationGas"
		| "maxPaymasterVerificationGas"
		| "maxPaymasterPostOpGas"
		| "maxFeePerGas"
		| "maxPriorityFeePerGas"
	>,
	skip: ReadonlySet<RelayCapField> = new Set(),
): string[] {
	const { candidate } = request;
	const maxPriorityFeePerGas = BigInt(request.gasFees) >> 128n;
	const checks: [RelayCapField, bigint, bigint][] = [
		["callGasLimit", candidate.callGasLimit, policy.maxCallGas],
		[
			"verificationGasLimit",
			candidate.verificationGasLimit,
			policy.maxVerificationGas,
		],
		[
			"preVerificationGas",
			candidate.preVerificationGas,
			policy.maxPreVerificationGas,
		],
		[
			"paymasterVerificationGasLimit",
			candidate.paymasterVerificationGasLimit,
			policy.maxPaymasterVerificationGas,
		],
		[
			"paymasterPostOpGasLimit",
			candidate.paymasterPostOpGasLimit,
			policy.maxPaymasterPostOpGas,
		],
		["maxFeePerGas", candidate.maxFeePerGas, policy.maxFeePerGas],
		["maxPriorityFeePerGas", maxPriorityFeePerGas, policy.maxPriorityFeePerGas],
	];
	return checks
		.filter(([field, value, cap]) => !skip.has(field) && value > cap)
		.map(([field, value, cap]) => `${field} ${value} > cap ${cap}`);
}
