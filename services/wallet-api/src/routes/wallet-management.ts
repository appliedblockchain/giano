import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import type { Db } from "../db/index.js";
import { ceremonyRateLimit } from "../http/rate-limit.js";
import { errorBodySchema } from "../http/schemas.js";
import { requireSessionOf } from "../plugins/auth.js";
import { requireTenantOf } from "../plugins/tenant.js";
import type { ChainRegistry } from "../services/chains.js";
import type { ChallengeService } from "../services/challenges.js";
import { registrationResponseSchema } from "../services/passkey-keys.js";
import { passkeyProviderName } from "../services/passkey-providers.js";
import {
	createPendingAdditions,
	type PendingRow,
} from "../services/pending-additions.js";
import { createWalletAudit } from "../services/wallet-audit.js";

/** A P-256 public key coordinate, as 32 bytes of hex. */
const hex32Schema = z.string().regex(/^0x[0-9a-fA-F]{64}$/);

/**
 * The HTTP surface of the pending-addition lifecycle (D8, WM-18…WM-23) and of the wallet-management
 * audit trail (WM-50, WM-51, WM-52). Each route is a schema and a call: the state machine is
 * services/pending-additions.ts, and the audit writer services/wallet-audit.ts.
 */

/** How a new device reaches its slot: a level-0 claim code, or an invite token. Exactly one. */
const slotRouteSchema = z
	.object({
		claimCode: z.string().min(4).max(32).optional(),
		inviteToken: z.string().min(20).max(100).optional(),
	})
	.refine(
		(route) =>
			(route.claimCode === undefined) !== (route.inviteToken === undefined),
		"give exactly one of claimCode and inviteToken",
	);

const errorResponseSchema = errorBodySchema;

const pendingStatusSchema = z.object({
	id: z.string(),
	kind: z.enum(["device", "invite"]),
	/** An invite's label; null for a device slot. */
	label: z.string().nullable(),
	status: z.enum(["open", "filled", "consumed", "declined", "expired"]),
	expiresAt: z.string(),
	/** Present once a second device deposited a key — what device A derives the fingerprint from. */
	publicKey: z.object({ x: z.string(), y: z.string() }).nullable(),
	/**
	 * The device and browser the key was deposited from, once deposited: shown on device A's consent
	 * screen and used as the default name. Self-reported by that browser, display only (PS-1).
	 */
	addedFrom: z
		.object({ device: z.string().nullable(), browser: z.string().nullable() })
		.nullable(),
});

export default async function walletManagementRoutes(
	instance: FastifyInstance,
	opts: {
		db: Db;
		config: AppConfig;
		challenges: ChallengeService;
		registry: ChainRegistry;
	},
) {
	const app = instance.withTypeProvider<ZodTypeProvider>();
	const { db, config, challenges, registry } = opts;

	const audit = createWalletAudit(db, app);
	const pending = createPendingAdditions({
		db,
		config,
		challenges,
		registry,
		audit,
	});

	/** A slot as its authorising device sees it. */
	const statusView = (
		slot: PendingRow,
	): z.infer<typeof pendingStatusSchema> => ({
		id: slot.id,
		kind: slot.kind,
		label: slot.label,
		status: slot.status,
		expiresAt: slot.expiresAt.toISOString(),
		publicKey:
			slot.publicKeyX && slot.publicKeyY
				? { x: slot.publicKeyX, y: slot.publicKeyY }
				: null,
		addedFrom: slot.publicKeyX
			? { device: slot.addedDevice, browser: slot.addedBrowser }
			: null,
	});

	const ceremonyLimit = ceremonyRateLimit(config);

	/**
	 * The claim route has its own bucket. The new device polls it for the other device's decision
	 * for as long as the slot lives, plus a grace period after it expires, and both devices are
	 * often behind one IP: sharing the ceremony bucket would let the poll starve the approving
	 * device's own ceremonies with 429s. Its ceiling is the same as any ceremony route's.
	 */
	const claimRateLimit = ceremonyRateLimit(config, "claim");

	// ── The authorising device's side ─────────────────────────────────────────────

	app.post(
		"/v1/wallet/pending-additions",
		{
			preHandler: app.requireSession,
			schema: {
				tags: ["wallet-management"],
				security: [{ session: [] }],
				description:
					"Opens a pending addition bound to the session's tenant, user and wallet (WM-19). Without a body, or " +
					'with kind "device", it is today\'s real-time slot, reached by a short claim code. With kind "invite" ' +
					"and a label, it is a member invite (security level 1, openspec member-invites): refused unless a " +
					"platform admin turned member invites on for the tenant, reached by a token returned only here, and " +
					"open for the tenant's memberInvites.ttlSeconds.",
				// Optional, so a client from before invites (which sends no body) still opens a device slot.
				body: z
					.object({
						kind: z.enum(["device", "invite"]).default("device"),
						label: z.string().optional(),
					})
					.nullish(),
				response: {
					200: z.object({
						id: z.string(),
						kind: z.enum(["device", "invite"]),
						/** A device slot's code; null for an invite. */
						claimCode: z.string().nullable(),
						/** An invite's token, returned only here and stored only as a hash. */
						inviteToken: z.string().optional(),
						expiresAt: z.string(),
					}),
					400: errorResponseSchema,
					403: errorResponseSchema,
					429: errorResponseSchema,
				},
			},
		},
		async (request) =>
			pending.open(
				requireSessionOf(request),
				requireTenantOf(request),
				request.body,
			),
	);

	/**
	 * Of the keys named, the ones this session's wallet deposited but never bound: the owner change
	 * may have reached the chain while saving it failed, and the user left the screen that offered
	 * the retry. The owner list names its on-chain passkey owners that have no registry row, and
	 * offers to save the ones listed here; `/complete` binds them, an expired slot included, once
	 * the chain confirms the key. Asking by key keeps abandoned attempts, which never reached the
	 * chain, from crowding out the ones that did. Listing grants nothing: a key the chain does not
	 * list is never bound.
	 */
	app.post(
		"/v1/wallet/pending-additions/unsaved",
		{
			preHandler: app.requireSession,
			schema: {
				tags: ["wallet-management"],
				security: [{ session: [] }],
				body: z.object({
					publicKeys: z
						.array(z.object({ x: hex32Schema, y: hex32Schema }))
						.max(50),
				}),
				response: {
					200: z.object({
						additions: z.array(
							z.object({
								id: z.string(),
								publicKey: z.object({ x: z.string(), y: z.string() }),
								addedFrom: z.object({
									device: z.string().nullable(),
									browser: z.string().nullable(),
								}),
							}),
						),
					}),
				},
			},
		},
		async (request) =>
			pending.unsaved(requireSessionOf(request), request.body.publicKeys),
	);

	/**
	 * The session user's member invites that are open or waiting for approval, newest first: what the
	 * admin's wallet lists as pending members (openspec member-invites). A filled invite carries the
	 * passkey's public key, from which the wallet derives the fingerprint, and where it was set up.
	 */
	app.get(
		"/v1/wallet/pending-additions",
		{
			preHandler: app.requireSession,
			schema: {
				tags: ["wallet-management"],
				security: [{ session: [] }],
				querystring: z.object({ kind: z.literal("invite") }),
				response: {
					200: z.object({
						invites: z.array(
							pendingStatusSchema.extend({
								createdAt: z.string(),
								filledAt: z.string().nullable(),
								/** The passkey provider, from the authenticator's AAGUID; null when unknown. */
								provider: z.string().nullable(),
							}),
						),
					}),
				},
			},
		},
		async (request) => {
			const live = await pending.listInvites(
				requireSessionOf(request),
				requireTenantOf(request),
			);
			return {
				invites: live.map((slot) => ({
					...statusView(slot),
					createdAt: slot.createdAt.toISOString(),
					filledAt: slot.filledAt?.toISOString() ?? null,
					provider: passkeyProviderName(slot.aaguid),
				})),
			};
		},
	);

	app.get(
		"/v1/wallet/pending-additions/:id",
		{
			preHandler: app.requireSession,
			schema: {
				tags: ["wallet-management"],
				security: [{ session: [] }],
				params: z.object({ id: z.string().uuid() }),
				response: {
					200: pendingStatusSchema,
					403: errorResponseSchema,
					404: errorResponseSchema,
				},
			},
		},
		async (request) =>
			statusView(
				await pending.get(
					requireSessionOf(request),
					requireTenantOf(request),
					request.params.id,
				),
			),
	);

	/**
	 * The user looked at the two fingerprints and they did NOT match — or declined for any
	 * reason. Counted and alertable (WM-52): a declined fingerprint is either a bug or an
	 * attempt at exactly the substitution D8 exists to prevent.
	 */
	app.post(
		"/v1/wallet/pending-additions/:id/decline",
		{
			preHandler: app.requireSession,
			schema: {
				tags: ["wallet-management"],
				security: [{ session: [] }],
				params: z.object({ id: z.string().uuid() }),
				/**
				 * Why the slot is declined. Only "fingerprint-mismatch" is the alertable event (WM-52): a
				 * key the user refused to confirm is a bug or an attempted substitution. "cancelled" is
				 * the user leaving the flow, or dismissing a failed one, and is recorded apart. Omitted,
				 * it is a mismatch, as before this field existed.
				 */
				body: z
					.object({
						reason: z
							.enum(["fingerprint-mismatch", "cancelled"])
							.default("fingerprint-mismatch"),
					})
					.nullish(),
				response: {
					200: z.object({ ok: z.literal(true) }),
					404: errorResponseSchema,
					409: errorResponseSchema,
					410: errorResponseSchema,
				},
			},
		},
		async (request) =>
			pending.decline(
				requireSessionOf(request),
				request.params.id,
				request.body?.reason ?? "fingerprint-mismatch",
			),
	);

	/**
	 * Binds the deposited credential to the session's wallet — the LAST step, after the
	 * chain already carries the owner (WM-15). The chain is not taken on trust: this reads
	 * `isOwnerPublicKey(x, y)` from the account contract on the chains the caller says the
	 * change was applied to, and refuses to bind unless at least one confirms it. A failure
	 * between chain write and this call leaves an owner with no registry row, which the
	 * interface renders honestly (WM-04) — never a registry row the chain does not back.
	 */
	app.post(
		"/v1/wallet/pending-additions/:id/complete",
		{
			preHandler: app.requireSession,
			schema: {
				tags: ["wallet-management"],
				security: [{ session: [] }],
				params: z.object({ id: z.string().uuid() }),
				body: z.object({
					/** The served chains the owner change was submitted to and confirmed on. */
					chainIds: z.array(z.number().int().positive()).min(1),
					/** Initial name for the new credential (WM-07); the user can rename later. */
					name: z.string().max(256).optional(),
				}),
				response: {
					200: z.object({ ok: z.literal(true), credentialId: z.string() }),
					400: z.object({
						error: z.string(),
						message: z.string(),
						servedChainIds: z.array(z.number()).optional(),
					}),
					404: errorResponseSchema,
					409: errorResponseSchema,
					410: errorResponseSchema,
				},
			},
		},
		async (request) =>
			pending.complete(
				requireSessionOf(request),
				requireTenantOf(request),
				request.params.id,
				request.body,
			),
	);

	// ── The new device's side (no session — the claim code only ROUTES, WM-19) ────

	/**
	 * Resolves a claim code to a registration challenge for the new device. Deliberately
	 * issues NO session. It returns what the ceremony needs, plus the address of the wallet
	 * being joined, so the new device can show it and name its passkey after it: an address is
	 * public on-chain and grants nothing. The challenge is bound to the slot's tenant and user,
	 * which the fill step enforces.
	 */
	app.post(
		"/v1/wallet/pending-additions/claim",
		{
			...claimRateLimit,
			preHandler: app.requireTenant,
			schema: {
				tags: ["wallet-management"],
				body: slotRouteSchema,
				response: {
					200: z.object({
						rpId: z.string(),
						challenge: z.string(),
						pendingAdditionId: z.string(),
						/** An invite's label, so the join screen can say who it is for; null for a device slot. */
						label: z.string().nullable(),
						/**
						 * The wallet the new device is joining, so it can show it and name its passkey
						 * after it. A wallet address is public on-chain, and it grants nothing: adding an
						 * owner still needs the authorising device's signature and the fingerprint check.
						 */
						walletAddress: z.string(),
					}),
					403: errorResponseSchema,
					404: errorResponseSchema,
					409: errorResponseSchema,
					410: errorResponseSchema,
				},
			},
		},
		async (request) => pending.claim(requireTenantOf(request), request.body),
	);

	/**
	 * Deposits the newly created credential into the slot. The credential stays INERT: no
	 * owner is added, no session granted — the slot now merely carries a public key for the
	 * authorising device to display, compare and (only if the user confirms the fingerprint)
	 * sign for (WM-20, WM-21).
	 */
	app.post(
		"/v1/wallet/pending-additions/claim/fill",
		{
			...ceremonyLimit,
			preHandler: app.requireTenant,
			schema: {
				tags: ["wallet-management"],
				body: z
					.object({
						claimCode: z.string().min(4).max(32).optional(),
						inviteToken: z.string().min(20).max(100).optional(),
						response: registrationResponseSchema,
					})
					.refine(
						(body) =>
							(body.claimCode === undefined) !==
							(body.inviteToken === undefined),
						"give exactly one of claimCode and inviteToken",
					),
				response: {
					200: z.object({
						ok: z.literal(true),
						publicKey: z.object({ x: z.string(), y: z.string() }),
					}),
					400: errorResponseSchema,
					403: errorResponseSchema,
					404: errorResponseSchema,
					409: errorResponseSchema,
					410: errorResponseSchema,
				},
			},
		},
		async (request) =>
			pending.fillSlot(
				requireTenantOf(request),
				request.body,
				request.headers["user-agent"],
			),
	);

	/**
	 * Where a member's invite stands, for their join screen (openspec member-invites). The token is
	 * the only credential, so this says nothing but the state, and whether the tenant has the member
	 * read their fingerprint to the admin: no owners, no label, no other key.
	 * A POST, so the token travels in the body and never in a URL a log could keep.
	 */
	app.post(
		"/v1/wallet/pending-additions/invite/status",
		{
			...ceremonyLimit,
			preHandler: app.requireTenant,
			schema: {
				tags: ["wallet-management"],
				body: z.object({ inviteToken: z.string().min(20).max(100) }),
				response: {
					200: z.object({
						status: z.enum([
							"open",
							"waiting",
							"approved",
							"declined",
							"expired",
						]),
						/** False: the join screen shows no fingerprint (openspec invite-fingerprint-option). */
						fingerprintCheck: z.boolean(),
					}),
					403: errorResponseSchema,
					404: errorResponseSchema,
				},
			},
		},
		async (request) =>
			pending.inviteStatus(requireTenantOf(request), request.body.inviteToken),
	);

	// ── Audit of owner changes made without registry involvement ──────────────────

	/**
	 * Records owner-set changes the registry has no row for — an externally-owned account
	 * added or removed (WM-24), or an owner added outside this deployment being removed. The
	 * transactions themselves are audited by userop_log; this keeps the management trail
	 * complete (WM-50). Nothing here grants anything: it is an audit write, scoped to the
	 * session's own wallet.
	 */
	app.post(
		"/v1/wallet/owner-events",
		{
			preHandler: app.requireSession,
			schema: {
				tags: ["wallet-management"],
				security: [{ session: [] }],
				body: z.object({
					action: z.enum([
						"owner-added",
						"owner-removed",
						"owner-change-refused",
					]),
					ownerKind: z.enum(["address", "passkey"]),
					/** The owner bytes or address the change concerned. */
					owner: z.string().max(200),
					chainIds: z.array(z.number().int().positive()).max(32).default([]),
					detail: z.string().max(1000).optional(),
				}),
				response: { 200: z.object({ ok: z.literal(true) }) },
			},
		},
		async (request) => {
			const session = requireSessionOf(request);
			const { action, ownerKind, owner, chainIds, detail } = request.body;
			await audit(
				session,
				session.walletAddress,
				action,
				action === "owner-change-refused" ? "refused" : "ok",
				{
					ownerKind,
					owner,
					chainIds,
					detail,
					authorisedByCredential: session.credentialId,
				},
			);
			return { ok: true as const };
		},
	);
}
