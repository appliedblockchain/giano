import { randomBytes } from "node:crypto";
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
import { z } from "zod";
import type { AppConfig } from "../config.js";
import { sha256hex } from "../crypto.js";
import type { Db } from "../db/index.js";
import { credentials, pendingAdditions } from "../db/schema.js";
import { ApiError } from "../errors.js";
import type { ChainRegistry } from "./chains.js";
import type { ChallengeService } from "./challenges.js";
import { memberInvitesOf } from "./member-invite-settings.js";
import { isOwnerPublicKeyOnChain } from "./owner-check.js";
import {
	coseToXY,
	extractChallenge,
	lockTenantKey,
	type RegistrationResponse,
	tenantDepositedKey,
	tenantRegisteredKey,
	verifyRegistration,
} from "./passkey-keys.js";
import { passkeyProviderName } from "./passkey-providers.js";
import type { SessionContext } from "./sessions.js";
import type { Tenant } from "./tenant-schema.js";
import { addedFromColumns } from "./user-agent.js";
import type { WalletAudit } from "./wallet-audit.js";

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

export type PendingRow = typeof pendingAdditions.$inferSelect;

/** What a pending-addition call needs of the authorising device's session. */
type PendingSession = Pick<
	SessionContext,
	"tenantId" | "userId" | "sessionId" | "walletAddress" | "credentialId"
>;

/** How a new device names its slot: a level-0 claim code, or an invite token. */
type SlotRoute = { claimCode?: string; inviteToken?: string };

export type PendingAdditions = ReturnType<typeof createPendingAdditions>;

/**
 * The pending-addition state machine, behind the routes in routes/wallet-management.ts: open, list,
 * decline, claim, fill and complete. A refusal is an ApiError, which the error handler answers.
 */
export function createPendingAdditions({
	db,
	config,
	challenges,
	registry,
	audit,
}: {
	db: Db;
	config: AppConfig;
	challenges: ChallengeService;
	registry: ChainRegistry;
	audit: WalletAudit;
}) {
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
		session: PendingSession,
		id: string,
	): Promise<PendingRow> => {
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

	// ── The authorising device's side ─────────────────────────────────────────────

	/** Opens a device slot or, with kind "invite", a member invite (WM-19, openspec member-invites). */
	const open = async (
		session: PendingSession,
		tenant: Pick<Tenant, "memberInvites">,
		body: { kind?: "device" | "invite"; label?: string } | null | undefined,
	) => {
		const kind = body?.kind ?? "device";

		if (kind === "invite") {
			const invites = memberInvitesOf(tenant.memberInvites);
			if (!invites.enabled) {
				throw new ApiError(
					403,
					"invites-not-enabled",
					"member invites are not enabled for this wallet",
				);
			}
			const label = inviteLabelSchema.safeParse(body?.label ?? "");
			if (!label.success) {
				throw new ApiError(
					400,
					"invalid-label",
					"label must be 1 to 120 characters with no control characters",
				);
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
				throw new ApiError(
					429,
					"too-many-pending",
					`at most ${config.PENDING_INVITE_MAX_OPEN_PER_USER} member invites may be open or waiting at once`,
				);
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
			throw new ApiError(
				429,
				"too-many-pending",
				`at most ${config.PENDING_ADDITION_MAX_OPEN_PER_USER} pending additions may be open at once`,
			);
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
	};

	/** Of the keys named, the ones the session's wallet deposited but never bound; the newest slot per key. */
	const unsaved = async (
		session: PendingSession,
		publicKeys: { x: string; y: string }[],
	) => {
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
	};

	/** The session user's member invites that are open or waiting for approval, newest first. */
	const listInvites = async (
		session: PendingSession,
		tenant: Pick<Tenant, "memberInvites">,
	): Promise<PendingRow[]> => {
		// Invites off: none is listed, so none can be approved (refuseInviteWhenOff).
		if (!memberInvitesOf(tenant.memberInvites).enabled) return [];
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
		return (await Promise.all(rows.map(withExpiry))).filter(
			(slot) => slot.status === "open" || slot.status === "filled",
		);
	};

	/** A slot of the session's own, as it is now. */
	const get = async (
		session: PendingSession,
		tenant: Pick<Tenant, "memberInvites">,
		id: string,
	): Promise<PendingRow> => {
		const slot = await ownSlot(session, id);
		refuseInviteWhenOff(slot, tenant);
		return slot;
	};

	/** Declines an open or filled slot of the session's own (WM-52). */
	const decline = async (
		session: PendingSession,
		id: string,
		reason: "fingerprint-mismatch" | "cancelled",
	) => {
		const slot = await ownSlot(session, id);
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
		const cancelled = reason === "cancelled";
		await audit(
			session,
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
	};

	/**
	 * Binds the deposited credential to the session's wallet, after at least one of the named chains
	 * confirms the key is an owner (WM-15).
	 */
	const complete = async (
		session: PendingSession,
		tenant: Pick<Tenant, "rpId">,
		id: string,
		{ chainIds, name }: { chainIds: number[]; name?: string },
	) => {
		const slot = await ownSlot(session, id);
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
		const unknown = chainIds.filter((chainId) => !served.includes(chainId));
		if (unknown.length > 0) {
			throw new ApiError(
				400,
				"unknown-chain",
				`not served: ${unknown.join(", ")}`,
				{ servedChainIds: served },
			);
		}

		// Chain governs (D1/WM-36): the registry asserts ownership only after the chain does.
		let confirmed = false;
		for (const chainId of chainIds) {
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
					chainIds,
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
					rpId: tenant.rpId,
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
					name: name ?? (slot.kind === "invite" ? slot.label : null),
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
			chainIds,
			authorisedByCredential: session.credentialId,
		});
		return { ok: true as const, credentialId: credential.credentialId };
	};

	// ── The new device's side (no session — the claim code only ROUTES, WM-19) ────

	/** Resolves a claim code or invite token to a registration challenge. Issues no session. */
	const claim = async (
		tenant: Pick<Tenant, "id" | "rpId" | "memberInvites">,
		route: SlotRoute,
	) => {
		const slot = await slotByRoute(tenant.id, route);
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
	};

	/**
	 * Deposits the newly created credential into the slot. The credential stays inert (WM-20, WM-21).
	 * Not named `fill`: CodeQL reads any `.fill(…)` call as Array.prototype.fill, whose result carries
	 * its arguments, and so reported the route's reply as reflecting the request body.
	 */
	const fillSlot = async (
		tenant: Pick<Tenant, "id" | "rpId" | "expectedOrigins" | "memberInvites">,
		body: SlotRoute & { response: RegistrationResponse },
		userAgent: string | undefined,
	) => {
		const slot = await slotByRoute(tenant.id, body);
		refuseInviteWhenOff(slot, tenant);
		if (slot.status !== "open") refuseDead(slot);

		const { response } = body;
		const challenge = extractChallenge(response.response.clientDataJSON);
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

		// No onUnverified: this ceremony has never counted a ceremony failure (kept as it is).
		const info = await verifyRegistration({
			response,
			expectedChallenge: challenge,
			tenant,
		});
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
							info.credential.transports ?? response.response.transports ?? [],
						aaguid: info.aaguid,
						deviceType: info.credentialDeviceType,
						backedUp: info.credentialBackedUp,
						// The NEW device's request: what device A shows it as, and the default name.
						...addedFromColumns(userAgent),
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
				...addedFromColumns(userAgent),
				provider: passkeyProviderName(info.aaguid),
			},
		);
		return { ok: true as const, publicKey: { x, y } };
	};

	/** Where a member's invite stands, for their join screen. */
	const inviteStatus = async (
		tenant: Pick<Tenant, "id" | "memberInvites">,
		inviteToken: string,
	) => {
		const slot = await slotByRoute(tenant.id, { inviteToken });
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
			fingerprintCheck: memberInvitesOf(tenant.memberInvites).fingerprintCheck,
		};
	};

	return {
		open,
		unsaved,
		listInvites,
		get,
		decline,
		complete,
		claim,
		fillSlot,
		inviteStatus,
	};
}
