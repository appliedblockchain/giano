import { randomBytes } from "node:crypto";
import type { RegistrationResponseJSON } from "@simplewebauthn/server";
import { verifyRegistrationResponse } from "@simplewebauthn/server";
import { decodeClientDataJSON } from "@simplewebauthn/server/helpers";
import {
	and,
	count,
	desc,
	eq,
	gt,
	inArray,
	isNotNull,
	or,
	sql,
} from "drizzle-orm";
import type { FastifyInstance, FastifyRequest } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import { sha256hex } from "../crypto.js";
import type { Db } from "../db/index.js";
import {
	credentials,
	pendingAdditions,
	walletManagementLog,
} from "../db/schema.js";
import { errorBodySchema } from "../http/schemas.js";
import { requireSessionOf } from "../plugins/auth.js";
import { ApiError } from "../plugins/error-handler.js";
import { requireTenantOf } from "../plugins/tenant.js";
import type { ChainRegistry } from "../services/chains.js";
import type { ChallengeService } from "../services/challenges.js";
import { memberInvitesOf } from "../services/member-invite-settings.js";
import { isOwnerPublicKeyOnChain } from "../services/owner-check.js";
import { passkeyProviderName } from "../services/passkey-providers.js";
import type { SessionContext } from "../services/sessions.js";
import { addedFromColumns } from "../services/user-agent.js";
import {
	coseToXY,
	lockTenantKey,
	tenantDepositedKey,
	tenantRegisteredKey,
} from "./webauthn.js";

/** A P-256 public key coordinate, as 32 bytes of hex. */
const hex32Schema = z.string().regex(/^0x[0-9a-fA-F]{64}$/);

/**
 * The pending-addition lifecycle (D8, WM-18…WM-23) and the wallet-management audit trail
 * (WM-50, WM-51, WM-52).
 *
 * Nothing in this file changes an owner set. The slot is opened by the AUTHORISING device,
 * so its binding to tenant, user and wallet comes from an authenticated session (WM-19);
 * the claim code only routes a second device's ceremony to the right slot; a deposited
 * credential is inert; and the registry binds a credential to the wallet only at
 * consumption, AFTER the chain has confirmed the owner (WM-15) — verified here by reading
 * the account contract, never taken from the caller's word.
 */

/** Crockford base32 — no I, L, O, U, so a code survives being read aloud. */
const CLAIM_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function generateClaimCode(length = 8): string {
	const bytes = randomBytes(length);
	let code = "";
	for (let i = 0; i < length; i++) code += CLAIM_ALPHABET[bytes[i] % 32];
	return code;
}

/** Uppercases, strips separators and maps the confusable characters onto the alphabet. */
export function normaliseClaimCode(input: string): string {
	return input
		.toUpperCase()
		.replace(/[^0-9A-Z]/g, "")
		.replace(/O/g, "0")
		.replace(/[IL]/g, "1")
		.replace(/U/g, "V");
}

/**
 * A member invite's token (openspec member-invites): 32 random bytes, base64url. Clicked in a link,
 * never typed, and open for days, so it carries 256 bits rather than a claim code's 40.
 */
export function generateInviteToken(): string {
	return randomBytes(32).toString("base64url");
}

/** What is stored for an invite token: its sha256. The token itself is returned once. */
export function hashInviteToken(token: string): string {
	return sha256hex(token);
}

/**
 * What an invite's label may not contain: control characters (C0, DEL and C1), format characters
 * such as the bidi overrides that would reorder the text on the approval screen, and the line and
 * paragraph separators.
 */
const LABEL_FORBIDDEN = /[\p{Cc}\p{Cf}\u2028\u2029]/u;

/** An invite's label: display text only, 1 to 120 characters, none of LABEL_FORBIDDEN. */
const inviteLabelSchema = z
	.string()
	.transform((value) => value.trim())
	.pipe(
		z
			.string()
			.min(1)
			.max(120)
			.refine(
				(value) => !LABEL_FORBIDDEN.test(value),
				"must not contain control or formatting characters",
			),
	);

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

type PendingRow = typeof pendingAdditions.$inferSelect;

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

	const audit = async (
		session:
			| Pick<SessionContext, "tenantId" | "userId" | "sessionId">
			| { tenantId: string; userId: string | null; sessionId: null },
		walletAddress: string,
		action: string,
		outcome: "ok" | "refused",
		detail: Record<string, unknown> = {},
	) => {
		await db.insert(walletManagementLog).values({
			tenantId: session.tenantId,
			userId: session.userId,
			sessionId: session.sessionId,
			walletAddress,
			action,
			outcome,
			detail,
		});
		app.metrics.walletManagement.inc({
			action,
			outcome,
			tenant: session.tenantId,
		});
	};

	/**
	 * Lazily expires a slot whose deadline passed (WM-22): expiry is recorded when observed,
	 * so a key offered and never signed for stays visible after the fact (WM-51).
	 */
	const withExpiry = async (slot: PendingRow): Promise<PendingRow> => {
		if (
			(slot.status === "open" || slot.status === "filled") &&
			slot.expiresAt.getTime() <= Date.now()
		) {
			// Guarded: a request that consumed or declined the slot meanwhile keeps its status, and
			// then this one reports that status, with no expiry recorded.
			const expired = await db
				.update(pendingAdditions)
				.set({ status: "expired" })
				.where(
					and(
						eq(pendingAdditions.id, slot.id),
						inArray(pendingAdditions.status, ["open", "filled"]),
					),
				)
				.returning({ id: pendingAdditions.id });
			if (expired.length === 0) return reread(slot);
			await audit(
				{ tenantId: slot.tenantId, userId: slot.userId, sessionId: null },
				slot.walletAddress,
				"pending-expired",
				"ok",
				{ pendingAdditionId: slot.id, hadCredential: !!slot.credentialId },
			);
			return { ...slot, status: "expired" };
		}
		return slot;
	};

	/** The slot as it is now, after a guarded update found another request changed it first. */
	const reread = async (slot: PendingRow): Promise<PendingRow> => {
		const current = await db.query.pendingAdditions.findFirst({
			where: eq(pendingAdditions.id, slot.id),
		});
		if (!current) {
			throw new ApiError(404, "pending-unknown", "no such pending addition");
		}
		return current;
	};

	/**
	 * Every invite request but the bind is refused while a platform admin has invites off for the
	 * tenant (openspec member-invites): an invite opened before stays unusable, and its deadline
	 * cannot be restarted, until invites are on again. The bind stays open: it follows an approval
	 * already signed on-chain, and refusing it would leave an owner that can never sign in.
	 */
	const refuseInviteWhenOff = (
		slot: PendingRow,
		tenant: { memberInvites: unknown },
	) => {
		if (
			slot.kind === "invite" &&
			!memberInvitesOf(tenant.memberInvites).enabled
		) {
			throw new ApiError(
				403,
				"invites-not-enabled",
				"member invites are not enabled for this wallet",
			);
		}
	};

	/**
	 * WM-23: an expired, unknown or consumed slot is refused with a reason the user can act on. An
	 * invite's member cannot start again, so its reasons point to the wallet's admin.
	 */
	const refuseDead = (slot: PendingRow): never => {
		if (slot.kind === "invite") refuseDeadInvite(slot);
		if (slot.status === "expired") {
			throw new ApiError(
				410,
				"pending-expired",
				"this pending addition has expired — start again and create a fresh passkey on the new device",
			);
		}
		if (slot.status === "consumed") {
			throw new ApiError(
				409,
				"pending-consumed",
				"this pending addition was already used",
			);
		}
		if (slot.status === "filled") {
			throw new ApiError(
				409,
				"pending-already-filled",
				"a credential was already deposited into this pending addition",
			);
		}
		throw new ApiError(
			409,
			"pending-declined",
			"this pending addition was declined",
		);
	};

	const refuseDeadInvite = (slot: PendingRow): never => {
		if (slot.status === "expired") {
			throw new ApiError(
				410,
				"pending-expired",
				"this invite has expired — ask the wallet's admin for a new one",
			);
		}
		if (slot.status === "consumed") {
			throw new ApiError(
				409,
				"pending-consumed",
				"this invite was already used",
			);
		}
		if (slot.status === "filled") {
			throw new ApiError(
				409,
				"pending-already-filled",
				"a passkey was already set up with this invite — if that was not you, tell the wallet's admin not to approve it",
			);
		}
		throw new ApiError(
			409,
			"pending-declined",
			"this invite was cancelled or declined — ask the wallet's admin for a new one",
		);
	};

	/**
	 * The key deposited into a filled slot. The fill step writes all four fields with the "filled"
	 * status in one update, so a filled slot without them is a broken row, never a client error.
	 */
	const depositedKeyOf = (slot: PendingRow) => {
		const { credentialId, cosePublicKey, publicKeyX, publicKeyY } = slot;
		if (
			credentialId === null ||
			cosePublicKey === null ||
			publicKeyX === null ||
			publicKeyY === null
		) {
			throw new Error(
				`pending addition ${slot.id} is filled but holds no deposited key`,
			);
		}
		return { credentialId, cosePublicKey, publicKeyX, publicKeyY };
	};

	/** Resolves a slot owned by the calling session; unknown and foreign are indistinguishable (no oracle). */
	const ownSlot = async (
		request: FastifyRequest,
		id: string,
	): Promise<PendingRow> => {
		const session = requireSessionOf(request);
		const slot = await db.query.pendingAdditions.findFirst({
			where: eq(pendingAdditions.id, id),
		});
		if (
			!slot ||
			slot.userId !== session.userId ||
			slot.tenantId !== session.tenantId ||
			slot.walletAddress !== session.walletAddress
		) {
			throw new ApiError(404, "pending-unknown", "no such pending addition");
		}
		return withExpiry(slot);
	};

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

	/**
	 * The slot a new device names, by its claim code or its invite token, on the tenant whose origin
	 * presents it. A token from another tenant is unknown here, like a wrong code.
	 */
	const slotByRoute = async (
		tenantId: string,
		route: { claimCode?: string; inviteToken?: string },
	): Promise<PendingRow> => {
		const where =
			route.inviteToken !== undefined
				? eq(
						pendingAdditions.inviteTokenHash,
						hashInviteToken(route.inviteToken),
					)
				: eq(
						pendingAdditions.claimCode,
						normaliseClaimCode(route.claimCode ?? ""),
					);
		const slot = await db.query.pendingAdditions.findFirst({
			where: and(where, eq(pendingAdditions.tenantId, tenantId)),
		});
		if (!slot)
			throw new ApiError(
				404,
				route.inviteToken !== undefined ? "invite-unknown" : "pending-unknown",
				route.inviteToken !== undefined
					? "no invite matches this link — ask for a new one"
					: "no pending addition matches this code — check it and try again",
			);
		return withExpiry(slot);
	};

	const ceremonyRateLimit = {
		config: {
			rateLimit: {
				max: config.CEREMONY_RATE_LIMIT_PER_MINUTE,
				timeWindow: "1 minute",
				keyGenerator: (request: FastifyRequest) =>
					`${request.tenant?.id ?? "none"}:${request.ip}`,
			},
		},
	};

	/**
	 * The claim route has its own bucket. The new device polls it for the other device's decision
	 * for as long as the slot lives, plus a grace period after it expires, and both devices are
	 * often behind one IP: sharing the ceremony bucket would let the poll starve the approving
	 * device's own ceremonies with 429s. Its ceiling is the same as any ceremony route's.
	 */
	const claimRateLimit = {
		config: {
			rateLimit: {
				max: config.CEREMONY_RATE_LIMIT_PER_MINUTE,
				timeWindow: "1 minute",
				keyGenerator: (request: FastifyRequest) =>
					`${request.tenant?.id ?? "none"}:${request.ip}:claim`,
			},
		},
	};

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
		async (request, reply) => {
			const session = requireSessionOf(request);
			const kind = request.body?.kind ?? "device";

			if (kind === "invite") {
				const invites = memberInvitesOf(requireTenantOf(request).memberInvites);
				if (!invites.enabled) {
					return reply.code(403).send({
						error: "invites-not-enabled",
						message: "member invites are not enabled for this wallet",
					});
				}
				const label = inviteLabelSchema.safeParse(request.body?.label ?? "");
				if (!label.success) {
					return reply.code(400).send({
						error: "invalid-label",
						message:
							"label must be 1 to 120 characters with no control characters",
					});
				}
				const token = generateInviteToken();
				const expiresAt = new Date(Date.now() + invites.ttlSeconds * 1000);
				// Counted and inserted under one lock per user, so parallel requests cannot pass the
				// cap. Counted apart from device slots: an invite waits days, a device slot minutes.
				const slot = await db.transaction(async (tx) => {
					await tx.execute(
						sql`SELECT pg_advisory_xact_lock(hashtext(${`member-invites:${session.userId}`}))`,
					);
					const [{ value: waiting }] = await tx
						.select({ value: count() })
						.from(pendingAdditions)
						.where(
							and(
								eq(pendingAdditions.userId, session.userId),
								eq(pendingAdditions.kind, "invite"),
								inArray(pendingAdditions.status, ["open", "filled"]),
								gt(pendingAdditions.expiresAt, sql`now()`),
							),
						);
					if (waiting >= config.PENDING_INVITE_MAX_OPEN_PER_USER) return null;
					const [inserted] = await tx
						.insert(pendingAdditions)
						.values({
							tenantId: session.tenantId,
							userId: session.userId,
							walletAddress: session.walletAddress,
							kind: "invite",
							label: label.data,
							claimCode: null,
							inviteTokenHash: hashInviteToken(token),
							expiresAt,
						})
						.returning();
					return inserted;
				});
				if (!slot) {
					return reply.code(429).send({
						error: "too-many-pending",
						message: `at most ${config.PENDING_INVITE_MAX_OPEN_PER_USER} member invites may be open or waiting at once`,
					});
				}
				// The label is recorded; the token never is.
				await audit(session, session.walletAddress, "pending-opened", "ok", {
					pendingAdditionId: slot.id,
					kind: "invite",
					label: label.data,
				});
				return {
					id: slot.id,
					kind: "invite" as const,
					claimCode: null,
					inviteToken: token,
					expiresAt: expiresAt.toISOString(),
				};
			}

			// WM-19's per-user rate limit, as a cap on concurrently open slots: a claim code is
			// guessable in proportion to how many are outstanding, so the bound is on that.
			const [{ value: openCount }] = await db
				.select({ value: count() })
				.from(pendingAdditions)
				.where(
					and(
						eq(pendingAdditions.userId, session.userId),
						eq(pendingAdditions.kind, "device"),
						eq(pendingAdditions.status, "open"),
						gt(pendingAdditions.expiresAt, sql`now()`),
					),
				);
			if (openCount >= config.PENDING_ADDITION_MAX_OPEN_PER_USER) {
				return reply.code(429).send({
					error: "too-many-pending",
					message: `at most ${config.PENDING_ADDITION_MAX_OPEN_PER_USER} pending additions may be open at once`,
				});
			}

			const expiresAt = new Date(
				Date.now() + config.PENDING_ADDITION_TTL_SECONDS * 1000,
			);
			const claimCode = generateClaimCode();
			const [slot] = await db
				.insert(pendingAdditions)
				.values({
					tenantId: session.tenantId,
					userId: session.userId,
					walletAddress: session.walletAddress,
					claimCode,
					expiresAt,
				})
				.returning();
			await audit(session, session.walletAddress, "pending-opened", "ok", {
				pendingAdditionId: slot.id,
			});
			return {
				id: slot.id,
				kind: "device" as const,
				claimCode,
				expiresAt: expiresAt.toISOString(),
			};
		},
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
		async (request) => {
			const session = requireSessionOf(request);
			const { publicKeys } = request.body;
			if (publicKeys.length === 0) return { additions: [] };
			const rows = await db.query.pendingAdditions.findMany({
				where: and(
					eq(pendingAdditions.tenantId, session.tenantId),
					eq(pendingAdditions.userId, session.userId),
					eq(pendingAdditions.walletAddress, session.walletAddress),
					inArray(pendingAdditions.status, ["filled", "expired"]),
					isNotNull(pendingAdditions.credentialId),
					or(
						...publicKeys.map(
							(key) =>
								sql`(lower(${pendingAdditions.publicKeyX}) = ${key.x.toLowerCase()} AND lower(${pendingAdditions.publicKeyY}) = ${key.y.toLowerCase()})`,
						),
					),
				),
				orderBy: (table, { desc }) => [desc(table.createdAt)],
			});
			// The newest slot per key: an older attempt at the same key is the same passkey.
			const seen = new Set<string>();
			const additions = [];
			for (const row of rows) {
				if (!row.publicKeyX || !row.publicKeyY) continue;
				const key = `${row.publicKeyX.toLowerCase()}:${row.publicKeyY.toLowerCase()}`;
				if (seen.has(key)) continue;
				seen.add(key);
				additions.push({
					id: row.id,
					publicKey: { x: row.publicKeyX, y: row.publicKeyY },
					addedFrom: { device: row.addedDevice, browser: row.addedBrowser },
				});
			}
			return { additions };
		},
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
			const session = requireSessionOf(request);
			// Invites off: none is listed, so none can be approved (refuseInviteWhenOff).
			if (!memberInvitesOf(requireTenantOf(request).memberInvites).enabled)
				return { invites: [] };
			const rows = await db
				.select()
				.from(pendingAdditions)
				.where(
					and(
						eq(pendingAdditions.userId, session.userId),
						eq(pendingAdditions.tenantId, session.tenantId),
						eq(pendingAdditions.walletAddress, session.walletAddress),
						eq(pendingAdditions.kind, "invite"),
						inArray(pendingAdditions.status, ["open", "filled"]),
					),
				)
				.orderBy(desc(pendingAdditions.createdAt));
			const live = (await Promise.all(rows.map(withExpiry))).filter(
				(slot) => slot.status === "open" || slot.status === "filled",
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
		async (request) => {
			const slot = await ownSlot(request, request.params.id);
			refuseInviteWhenOff(slot, requireTenantOf(request));
			return statusView(slot);
		},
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
		async (request) => {
			const slot = await ownSlot(request, request.params.id);
			if (slot.status !== "open" && slot.status !== "filled") refuseDead(slot);
			const declined = await db
				.update(pendingAdditions)
				.set({ status: "declined" })
				.where(
					and(
						eq(pendingAdditions.id, slot.id),
						inArray(pendingAdditions.status, ["open", "filled"]),
					),
				)
				.returning({ id: pendingAdditions.id });
			// Another request bound, declined or expired the slot since it was read: refuse with
			// what it is now, and record nothing.
			if (declined.length === 0) refuseDead(await reread(slot));
			const reason = request.body?.reason ?? "fingerprint-mismatch";
			const cancelled = reason === "cancelled";
			await audit(
				requireSessionOf(request),
				slot.walletAddress,
				cancelled ? "pending-cancelled" : "pending-declined",
				"ok",
				{
					pendingAdditionId: slot.id,
					hadCredential: !!slot.credentialId,
					reason,
				},
			);
			return { ok: true as const };
		},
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
		async (request, reply) => {
			const session = requireSessionOf(request);
			const slot = await ownSlot(request, request.params.id);
			if (slot.status === "open") {
				throw new ApiError(
					409,
					"pending-not-filled",
					"no credential has been deposited into this pending addition yet",
				);
			}
			// A filled slot that expired while the owner change was being signed and confirmed can
			// still be bound: the expiry stops a NEW authorisation (WM-22), and this one already
			// happened on-chain, which the owner check below requires. Refusing it would leave an
			// owner the registry never knows, so the new device could not sign in.
			const filledThenExpired =
				slot.status === "expired" && slot.credentialId !== null;
			if (slot.status !== "filled" && !filledThenExpired) refuseDead(slot);
			const deposited = depositedKeyOf(slot);

			const served = registry.servedChainIds();
			const unknown = request.body.chainIds.filter(
				(chainId) => !served.includes(chainId),
			);
			if (unknown.length > 0) {
				return reply.code(400).send({
					error: "unknown-chain",
					message: `not served: ${unknown.join(", ")}`,
					servedChainIds: served,
				});
			}

			// Chain governs (D1/WM-36): the registry asserts ownership only after the chain does.
			let confirmed = false;
			for (const chainId of request.body.chainIds) {
				const chain = registry.get(chainId);
				const isOwner = await isOwnerPublicKeyOnChain(
					chain.publicClient,
					session.walletAddress as `0x${string}`,
					deposited.publicKeyX as `0x${string}`,
					deposited.publicKeyY as `0x${string}`,
				);
				if (isOwner === true) {
					confirmed = true;
					break;
				}
			}
			if (!confirmed) {
				await audit(
					session,
					session.walletAddress,
					"binding-refused",
					"refused",
					{
						pendingAdditionId: slot.id,
						reason: "not-an-owner-on-chain",
						chainIds: request.body.chainIds,
					},
				);
				throw new ApiError(
					409,
					"not-an-owner-on-chain",
					"the deposited key is not an owner of this wallet on any named chain — the registry binds only after the chain confirms",
				);
			}

			const bound = await db.transaction(async (tx) => {
				await lockTenantKey(
					tx,
					session.tenantId,
					deposited.publicKeyX,
					deposited.publicKeyY,
				);
				// The slot first, locked and guarded: a decline or a second bind that landed since the
				// status check above wins, and this bind is refused with no credential written.
				const live = await tx
					.select({ id: pendingAdditions.id })
					.from(pendingAdditions)
					.where(
						and(
							eq(pendingAdditions.id, slot.id),
							inArray(pendingAdditions.status, ["filled", "expired"]),
						),
					)
					.for("update");
				if (live.length === 0) refuseDead(await reread(slot));
				// Then the key, again, under the key lock: a registration of the same key since the
				// deposit already wrote its row, and binding would write a second one for it.
				if (
					await tenantRegisteredKey(
						tx,
						session.tenantId,
						deposited.publicKeyX,
						deposited.publicKeyY,
					)
				)
					return null;
				const consumed = await tx
					.update(pendingAdditions)
					.set({ status: "consumed", consumedAt: sql`now()` })
					.where(
						and(
							eq(pendingAdditions.id, slot.id),
							inArray(pendingAdditions.status, ["filled", "expired"]),
						),
					)
					.returning({ id: pendingAdditions.id });
				if (consumed.length === 0) refuseDead(await reread(slot));
				return tx
					.insert(credentials)
					.values({
						tenantId: session.tenantId,
						userId: session.userId,
						rpId: requireTenantOf(request).rpId,
						credentialId: deposited.credentialId,
						cosePublicKey: deposited.cosePublicKey,
						publicKeyX: deposited.publicKeyX,
						publicKeyY: deposited.publicKeyY,
						transports: slot.transports ?? [],
						aaguid: slot.aaguid,
						deviceType: slot.deviceType,
						backedUp: slot.backedUp,
						addedDevice: slot.addedDevice,
						addedBrowser: slot.addedBrowser,
						// WM-15: BOUND to the wallet the session already controls — never derived from
						// the new key, which would name a different wallet.
						walletAddress: session.walletAddress,
						// An invite's passkey is named after its label, so a wallet's members can be told apart.
						name:
							request.body.name ?? (slot.kind === "invite" ? slot.label : null),
					})
					.returning();
			});
			if (!bound) {
				await audit(
					session,
					session.walletAddress,
					"binding-refused",
					"refused",
					{ pendingAdditionId: slot.id, reason: "key-already-registered" },
				);
				throw new ApiError(
					409,
					"credential-already-registered",
					"the deposited passkey's key is already registered in this tenant, so it cannot be bound a second time",
				);
			}
			const [credential] = bound;

			await audit(session, session.walletAddress, "pending-consumed", "ok", {
				pendingAdditionId: slot.id,
			});
			await audit(session, session.walletAddress, "owner-added", "ok", {
				ownerKind: "passkey",
				publicKeyX: slot.publicKeyX,
				publicKeyY: slot.publicKeyY,
				chainIds: request.body.chainIds,
				authorisedByCredential: session.credentialId,
			});
			return { ok: true as const, credentialId: credential.credentialId };
		},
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
		async (request) => {
			const tenant = requireTenantOf(request);
			const slot = await slotByRoute(tenant.id, request.body);
			refuseInviteWhenOff(slot, tenant);
			if (slot.status !== "open") refuseDead(slot);

			// Its own kind, so /v1/webauthn/registration/verify can never redeem it: that endpoint
			// attaches an active credential and grants a session, which a claim must never do.
			const challenge = await challenges.issue(
				"pending-addition",
				slot.userId,
				tenant.id,
			);
			return {
				rpId: tenant.rpId,
				challenge,
				pendingAdditionId: slot.id,
				walletAddress: slot.walletAddress,
				label: slot.label,
			};
		},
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
			...ceremonyRateLimit,
			preHandler: app.requireTenant,
			schema: {
				tags: ["wallet-management"],
				body: z
					.object({
						claimCode: z.string().min(4).max(32).optional(),
						inviteToken: z.string().min(20).max(100).optional(),
						response: z
							.object({
								id: z.string(),
								rawId: z.string(),
								type: z.literal("public-key"),
								response: z
									.object({
										clientDataJSON: z.string(),
										attestationObject: z.string(),
										transports: z.array(z.string()).optional(),
									})
									.passthrough(),
								clientExtensionResults: z
									.record(z.string(), z.unknown())
									.default({}),
								authenticatorAttachment: z.string().optional(),
							})
							.passthrough(),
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
		async (request) => {
			const tenant = requireTenantOf(request);
			const slot = await slotByRoute(tenant.id, request.body);
			refuseInviteWhenOff(slot, tenant);
			if (slot.status !== "open") refuseDead(slot);

			const { response } = request.body;
			let challenge: string;
			try {
				challenge = decodeClientDataJSON(
					response.response.clientDataJSON,
				).challenge;
			} catch {
				throw new ApiError(
					400,
					"bad-client-data",
					"clientDataJSON could not be decoded",
				);
			}
			const consumed = await challenges.consume(challenge, "pending-addition");
			// The challenge was issued by the claim step, bound to the slot's tenant and user —
			// its kind and those bindings are what stop a challenge minted elsewhere filling a slot.
			if (
				!consumed ||
				consumed.tenantId !== tenant.id ||
				consumed.userId !== slot.userId
			) {
				throw new ApiError(
					400,
					"bad-challenge",
					"challenge is unknown, expired or already used",
				);
			}

			let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
			try {
				verification = await verifyRegistrationResponse({
					response: response as unknown as RegistrationResponseJSON,
					expectedChallenge: challenge,
					expectedOrigin: tenant.expectedOrigins,
					expectedRPID: tenant.rpId,
					// G4: the client always asks for 'required', so a response without the UV flag came
					// from something other than a genuine Giano client. See docs/G4-WEBAUTHN-USER-VERIFICATION.md.
					requireUserVerification: true,
				});
			} catch (error) {
				throw new ApiError(
					400,
					"verification-failed",
					(error as Error).message,
				);
			}
			if (!verification.verified || !verification.registrationInfo) {
				throw new ApiError(
					400,
					"verification-failed",
					"registration response could not be verified",
				);
			}

			const info = verification.registrationInfo;
			// A credential this tenant already registered cannot be deposited again: binding it would
			// fail on the unique key, after the authorising device has signed for it.
			const existing = await db.query.credentials.findFirst({
				columns: { id: true },
				where: and(
					eq(credentials.tenantId, tenant.id),
					eq(credentials.credentialId, info.credential.id),
				),
			});
			if (existing) {
				throw new ApiError(
					409,
					"credential-already-registered",
					"this passkey is already registered — create a new passkey on this device and try again",
				);
			}
			const { x, y } = coseToXY(info.credential.publicKey);
			// A passkey made in this ceremony has a fresh key pair, and the attestation may be unsigned:
			// a key the tenant already holds, registered or deposited, under a new credential id is a
			// claim nothing backs, and saving it would shadow the genuine passkey's row. The check and
			// the deposit run in one transaction under the key lock that registration and bind take
			// too, so two fills (or a fill and a registration) of one key cannot both pass.
			const updated = await db.transaction(async (tx) => {
				await lockTenantKey(tx, tenant.id, x, y);
				if (
					(await tenantRegisteredKey(tx, tenant.id, x, y)) ||
					(await tenantDepositedKey(tx, tenant.id, x, y))
				) {
					throw new ApiError(
						409,
						"credential-already-registered",
						"this passkey is already registered — create a new passkey on this device and try again",
					);
				}
				return (
					tx
						.update(pendingAdditions)
						.set({
							status: "filled",
							filledAt: sql`now()`,
							credentialId: info.credential.id,
							cosePublicKey: Buffer.from(info.credential.publicKey),
							publicKeyX: x,
							publicKeyY: y,
							transports:
								info.credential.transports ??
								response.response.transports ??
								[],
							aaguid: info.aaguid,
							deviceType: info.credentialDeviceType,
							backedUp: info.credentialBackedUp,
							// The NEW device's request: what device A shows it as, and the default name.
							...addedFromColumns(request.headers["user-agent"]),
							// An invite's admin may be away for days: the deadline restarts when the member's
							// passkey arrives, so the admin has a full period to approve (member-invites D3).
							...(slot.kind === "invite"
								? {
										expiresAt: new Date(
											Date.now() +
												memberInvitesOf(tenant.memberInvites).ttlSeconds * 1000,
										),
									}
								: {}),
						})
						// Guarded re-check of status: two concurrent fills of one slot must not both win.
						.where(
							and(
								eq(pendingAdditions.id, slot.id),
								eq(pendingAdditions.status, "open"),
							),
						)
						.returning({ id: pendingAdditions.id })
				);
			});
			if (updated.length === 0) {
				throw new ApiError(
					409,
					"pending-consumed",
					"this pending addition was already filled",
				);
			}

			await audit(
				{ tenantId: slot.tenantId, userId: slot.userId, sessionId: null },
				slot.walletAddress,
				"pending-filled",
				"ok",
				{
					pendingAdditionId: slot.id,
					kind: slot.kind,
					...addedFromColumns(request.headers["user-agent"]),
					provider: passkeyProviderName(info.aaguid),
				},
			);
			return { ok: true as const, publicKey: { x, y } };
		},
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
			...ceremonyRateLimit,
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
		async (request) => {
			const tenant = requireTenantOf(request);
			const slot = await slotByRoute(tenant.id, {
				inviteToken: request.body.inviteToken,
			});
			refuseInviteWhenOff(slot, tenant);
			const status = (
				{
					open: "open",
					filled: "waiting",
					consumed: "approved",
					declined: "declined",
					expired: "expired",
				} as const
			)[slot.status];
			return {
				status,
				fingerprintCheck: memberInvitesOf(tenant.memberInvites)
					.fingerprintCheck,
			};
		},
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
