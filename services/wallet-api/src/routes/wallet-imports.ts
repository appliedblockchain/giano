import type { RegistrationResponseJSON } from "@simplewebauthn/server";
import { verifyRegistrationResponse } from "@simplewebauthn/server";
import { decodeClientDataJSON } from "@simplewebauthn/server/helpers";
import { and, eq, inArray, isNull, sql } from "drizzle-orm";
import type { FastifyInstance, FastifyRequest } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import {
	type Address,
	encodeAbiParameters,
	getAddress,
	type Hex,
	hexToBytes,
	isAddress,
	keccak256,
} from "viem";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import type { Db } from "../db/index.js";
import {
	credentials,
	users,
	walletImports,
	walletManagementLog,
} from "../db/schema.js";
import { requireAdminTenantOf } from "../plugins/auth.js";
import { ApiError } from "../plugins/error-handler.js";
import { requireTenantOf } from "../plugins/tenant.js";
import type { ChainRegistry } from "../services/chains.js";
import type { ChallengeService } from "../services/challenges.js";
import {
	checkImportable,
	checkImportComplete,
	type ImportCheck,
} from "../services/import-check.js";
import type { Tx } from "../services/tenants.js";
import { addedFromColumns } from "../services/user-agent.js";
import { generateClaimCode, normaliseClaimCode } from "./wallet-management.js";
import { coseToXY } from "./webauthn.js";

/**
 * Wallet imports: bringing an existing, deployed account under a tenant's management with a new
 * wallet-origin passkey. The case it exists for is a first-generation Giano account (EntryPoint v0.7) upgraded in place to
 * Next Gen (migration option B2), which keeps its address, funds and escrows.
 *
 * Who decides what:
 * - The TENANT'S BACKEND opens the slot with its admin key, naming its user, the address, the
 *   chain and the dApp origin the key may be returned to. Only the tenant can say that this address
 *   belongs to this user and that it will sponsor it.
 * - The WALLET ORIGIN claims the slot with the single-use code and deposits a new passkey, with
 *   user verification. The deposit is inert: no credential, no session, no owner.
 * - The CHAIN decides the binding. Completion binds the credential to the imported address only if
 *   the account is a Giano proxy running this chain's Next Gen implementation, on this chain's
 *   EntryPoint, with the deposited key as an owner. The owner change itself is signed by the
 *   account's existing owner, outside Giano.
 *
 * Completion issues no session: the user then signs in through the ordinary ceremony, which scopes
 * the session to the credential's wallet, and everything downstream (relay sender binding, paymaster,
 * sponsorship) works from that address unchanged.
 */

type ImportRow = typeof walletImports.$inferSelect;

const errorResponseSchema = z.object({
	error: z.string(),
	message: z.string(),
});

const addressSchema = z
	.string()
	.refine((value) => isAddress(value, { strict: false }), "must be an address");

const registrationResponseSchema = z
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
		clientExtensionResults: z.record(z.string(), z.unknown()).default({}),
		authenticatorAttachment: z.string().optional(),
	})
	.passthrough();

const publicKeySchema = z.object({
	x: z.string(),
	y: z.string(),
	fingerprint: z.string(),
});

const importStatusSchema = z.object({
	id: z.string(),
	status: z.enum(["open", "filled", "consumed", "expired"]),
	externalUserId: z.string(),
	walletAddress: z.string(),
	chainId: z.number(),
	returnOrigin: z.string(),
	expiresAt: z.string(),
	completableUntil: z.string().nullable(),
	/** Present once the wallet origin deposited a key. */
	publicKey: publicKeySchema.nullable(),
});

/**
 * The owner fingerprint both sides of a hand-off display: the first 80 bits of keccak256 of the
 * owner bytes (`abi.encode(x, y)` for a passkey), as 16 Crockford base32 characters in groups of
 * four. The same function as wallet-core's `ownerFingerprint`, which the wallet origin and the
 * tenant's page use; test/wallet-import.test.ts pins a vector both must produce.
 */
const FINGERPRINT_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function passkeyFingerprint(x: Hex, y: Hex): string {
	const ownerBytes = encodeAbiParameters(
		[{ type: "bytes32" }, { type: "bytes32" }],
		[x, y],
	);
	const digest = hexToBytes(keccak256(ownerBytes));
	let bits = 0n;
	for (let i = 0; i < 10; i++) bits = (bits << 8n) | BigInt(digest[i]);
	let code = "";
	for (let i = 0; i < 16; i++) {
		code = FINGERPRINT_ALPHABET[Number(bits & 31n)] + code;
		bits >>= 5n;
	}
	return code.match(/.{4}/g)?.join("-") ?? code;
}

const publicKeyOf = (slot: ImportRow) =>
	slot.publicKeyX && slot.publicKeyY
		? {
				x: slot.publicKeyX,
				y: slot.publicKeyY,
				fingerprint: passkeyFingerprint(
					slot.publicKeyX as Hex,
					slot.publicKeyY as Hex,
				),
			}
		: null;

const statusOf = (slot: ImportRow) => ({
	id: slot.id,
	status: slot.status,
	externalUserId: slot.externalId,
	walletAddress: slot.walletAddress,
	chainId: slot.chainId,
	returnOrigin: slot.returnOrigin,
	expiresAt: slot.expiresAt.toISOString(),
	completableUntil: slot.completableUntil?.toISOString() ?? null,
	publicKey: publicKeyOf(slot),
});

/** The refusal each failed chain check answers with. */
const CHECK_REFUSALS: Record<
	Exclude<ImportCheck, { ok: true }>["reason"],
	{ status: number; message: string }
> = {
	"chain-unavailable": {
		status: 503,
		message:
			"the chain could not be read — nothing was changed; try again shortly",
	},
	"import-not-deployed": {
		status: 409,
		message: "there is no account at this address on this chain",
	},
	"import-not-giano-proxy": {
		status: 409,
		message: "the account at this address is not a Giano wallet",
	},
	"import-not-upgraded": {
		status: 409,
		message:
			"the account does not run this chain's Giano implementation yet — complete the import after the upgrade lands",
	},
	"import-wrong-entry-point": {
		status: 409,
		message: "the account does not use this chain's EntryPoint",
	},
	"import-key-not-owner": {
		status: 409,
		message:
			"the deposited passkey is not an owner of the account — complete the import after the owner change lands",
	},
};

/**
 * Expires a slot whose deadline passed, recording it when observed (as pending additions do).
 * Expiry stops claim and fill. A filled slot that expires keeps its key and can still be completed
 * (see the completion route), so a slow or late upgrade never strands the user.
 */
export async function expireIfDue(
	db: Db,
	slot: ImportRow,
	now = new Date(),
): Promise<ImportRow> {
	const due =
		(slot.status === "open" && slot.expiresAt <= now) ||
		(slot.status === "filled" &&
			slot.completableUntil !== null &&
			slot.completableUntil <= now);
	if (!due) return slot;
	const updated = await db
		.update(walletImports)
		.set({ status: "expired" })
		.where(
			and(eq(walletImports.id, slot.id), eq(walletImports.status, slot.status)),
		)
		.returning({ id: walletImports.id });
	if (updated.length > 0)
		await auditImport(db, slot, "import-expired", "ok", {
			hadCredential: !!slot.credentialId,
		});
	return { ...slot, status: "expired" };
}

/**
 * Every import transition lands in the wallet-management log, keyed by the imported address. The
 * log outlives the feature: wallet imports are temporary and `wallet_imports` is dropped when they
 * are removed, so each entry carries what a reader needs without that table.
 */
async function auditImport(
	db: Db | Tx,
	slot: Pick<
		ImportRow,
		"id" | "tenantId" | "externalId" | "walletAddress" | "chainId"
	>,
	action: string,
	outcome: "ok" | "refused",
	detail: Record<string, unknown> = {},
) {
	const user = await db.query.users.findFirst({
		where: and(
			eq(users.tenantId, slot.tenantId),
			eq(users.externalId, slot.externalId),
		),
	});
	await db.insert(walletManagementLog).values({
		tenantId: slot.tenantId,
		userId: user?.id ?? null,
		sessionId: null,
		walletAddress: slot.walletAddress,
		action,
		outcome,
		detail: {
			walletImportId: slot.id,
			externalUserId: slot.externalId,
			chainId: slot.chainId,
			...detail,
		},
	});
}

export default async function walletImportRoutes(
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
		slot: Parameters<typeof auditImport>[1],
		action: string,
		outcome: "ok" | "refused",
		detail: Record<string, unknown> = {},
	) => {
		await auditImport(db, slot, action, outcome, detail);
		app.metrics.walletManagement.inc({
			action,
			outcome,
			tenant: slot.tenantId,
		});
	};

	/** Throws the API error for a failed chain check. */
	const refuseCheck = (check: Exclude<ImportCheck, { ok: true }>): never => {
		const refusal = CHECK_REFUSALS[check.reason];
		throw new ApiError(refusal.status, check.reason, refusal.message);
	};

	/** The user's credentials that can still authenticate. */
	const activeCredentialOf = async (tenantId: string, externalId: string) => {
		const [row] = await db
			.select({ id: credentials.id })
			.from(credentials)
			.innerJoin(users, eq(users.id, credentials.userId))
			.where(
				and(
					eq(users.tenantId, tenantId),
					eq(users.externalId, externalId),
					isNull(credentials.removedAt),
				),
			)
			.limit(1);
		return row ?? null;
	};

	/** A credential in the tenant, not removed, already bound to this address. */
	const boundCredentialOf = async (tenantId: string, address: string) => {
		const [row] = await db
			.select({ id: credentials.id })
			.from(credentials)
			.where(
				and(
					eq(credentials.tenantId, tenantId),
					sql`lower(${credentials.walletAddress}) = ${address.toLowerCase()}`,
					isNull(credentials.removedAt),
				),
			)
			.limit(1);
		return row ?? null;
	};

	/** A slot of the admin's tenant; another tenant's slot is indistinguishable from none. */
	const tenantSlot = async (
		request: FastifyRequest,
		id: string,
	): Promise<ImportRow> => {
		const tenant = requireAdminTenantOf(request);
		const slot = await db.query.walletImports.findFirst({
			where: and(
				eq(walletImports.id, id),
				eq(walletImports.tenantId, tenant.id),
			),
		});
		if (!slot)
			throw new ApiError(404, "import-unknown", "no such wallet import");
		return expireIfDue(db, slot);
	};

	/** A slot of the request's tenant, found by claim code from the wallet origin. */
	const claimedSlot = async (
		request: FastifyRequest,
		claimCode: string,
	): Promise<ImportRow> => {
		const tenant = requireTenantOf(request);
		const slot = await db.query.walletImports.findFirst({
			where: and(
				eq(walletImports.claimCode, normaliseClaimCode(claimCode)),
				eq(walletImports.tenantId, tenant.id),
			),
		});
		if (!slot)
			throw new ApiError(
				404,
				"import-unknown",
				"no wallet import matches this code — check it and try again",
			);
		return expireIfDue(db, slot);
	};

	/** An expired, filled or consumed slot refused with a reason the user can act on. */
	const refuseNotOpen = (slot: ImportRow): never => {
		if (slot.status === "expired")
			throw new ApiError(
				410,
				"import-expired",
				"this wallet import has expired — start the move again",
			);
		if (slot.status === "consumed")
			throw new ApiError(
				409,
				"import-consumed",
				"this wallet import was already completed",
			);
		throw new ApiError(
			409,
			"import-already-filled",
			"a passkey was already created for this wallet import",
		);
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

	// ── The tenant's backend (admin key) ──────────────────────────────────────────

	app.post(
		"/v1/admin/wallet-imports",
		{
			preHandler: app.requireAdmin,
			schema: {
				tags: ["admin", "wallet-import"],
				security: [{ adminKey: [] }],
				body: z.object({
					externalUserId: z.string().min(1).max(256),
					walletAddress: addressSchema,
					chainId: z.number().int().positive(),
					/** The dApp origin the wallet origin may post the new key to. */
					returnOrigin: z.string().url(),
				}),
				response: {
					201: z.object({
						id: z.string(),
						claimCode: z.string(),
						expiresAt: z.string(),
						walletAddress: z.string(),
						chainId: z.number(),
					}),
					401: errorResponseSchema,
					409: errorResponseSchema,
					422: errorResponseSchema,
					503: errorResponseSchema,
				},
			},
		},
		async (request, reply) => {
			const tenant = requireAdminTenantOf(request);
			const { externalUserId, chainId, returnOrigin } = request.body;
			const walletAddress = getAddress(request.body.walletAddress);

			const chain = registry.tryGet(chainId);
			if (!chain)
				throw new ApiError(
					422,
					"unknown-chain",
					`chain ${chainId} is not served here (served: ${registry.servedChainIds().join(", ")})`,
				);
			if (!tenant.allowedDappOrigins.includes(returnOrigin))
				throw new ApiError(
					422,
					"return-origin-not-allowed",
					`${returnOrigin} is not one of this tenant's allowed dApp origins`,
				);
			if (await activeCredentialOf(tenant.id, externalUserId))
				throw new ApiError(
					409,
					"import-user-has-credential",
					"this user already has a Giano passkey — add a device to their wallet instead",
				);
			if (await boundCredentialOf(tenant.id, walletAddress))
				throw new ApiError(
					409,
					"import-already-bound",
					"this address is already a wallet of this tenant",
				);
			const importable = await checkImportable(
				chain.publicClient,
				walletAddress,
			);
			if (!importable.ok) refuseCheck(importable);

			const expiresAt = new Date(
				Date.now() + config.WALLET_IMPORT_TTL_SECONDS * 1000,
			);
			const [slot] = await db
				.insert(walletImports)
				.values({
					tenantId: tenant.id,
					externalId: externalUserId,
					walletAddress,
					chainId,
					returnOrigin,
					claimCode: generateClaimCode(),
					expiresAt,
				})
				.returning();
			await audit(slot, "import-opened", "ok", { returnOrigin });
			return reply.code(201).send({
				id: slot.id,
				claimCode: slot.claimCode,
				expiresAt: expiresAt.toISOString(),
				walletAddress,
				chainId,
			});
		},
	);

	app.get(
		"/v1/admin/wallet-imports/:id",
		{
			preHandler: app.requireAdmin,
			schema: {
				tags: ["admin", "wallet-import"],
				security: [{ adminKey: [] }],
				params: z.object({ id: z.string().uuid() }),
				response: { 200: importStatusSchema, 404: errorResponseSchema },
			},
		},
		async (request) => statusOf(await tenantSlot(request, request.params.id)),
	);

	/**
	 * Binds the deposited passkey to the imported address: the LAST step, after the account's own
	 * owner signed the upgrade and the owner addition. Nothing is taken on trust: the chain is read
	 * here, and the binding happens only if it shows a Next Gen Giano wallet the key owns. That
	 * check, not the completion window, authorises it: a filled slot that has since expired still
	 * completes.
	 */
	app.post(
		"/v1/admin/wallet-imports/:id/complete",
		{
			preHandler: app.requireAdmin,
			schema: {
				tags: ["admin", "wallet-import"],
				security: [{ adminKey: [] }],
				params: z.object({ id: z.string().uuid() }),
				body: z
					.object({
						/** Initial name for the new credential; the user can rename it later. */
						credentialName: z.string().max(256).optional(),
					})
					.default({}),
				response: {
					200: z.object({
						ok: z.literal(true),
						credentialId: z.string(),
						walletAddress: z.string(),
					}),
					404: errorResponseSchema,
					409: errorResponseSchema,
					410: errorResponseSchema,
					503: errorResponseSchema,
				},
			},
		},
		async (request) => {
			const tenant = requireAdminTenantOf(request);
			const slot = await tenantSlot(request, request.params.id);

			if (slot.status === "consumed" && slot.boundCredentialId) {
				// A retried completion: answer with what the first one bound.
				const bound = await db.query.credentials.findFirst({
					where: eq(credentials.id, slot.boundCredentialId),
				});
				if (bound)
					return {
						ok: true as const,
						credentialId: bound.credentialId,
						walletAddress: bound.walletAddress,
					};
			}
			if (slot.status === "open")
				throw new ApiError(
					409,
					"import-not-filled",
					"no passkey has been created for this wallet import yet",
				);
			// A filled slot past its completion window still completes: the owner may already have
			// signed the irreversible upgrade, and the deposited key is then the user's only way back
			// into Giano. The chain check below is what authorises the binding; expiry only stops
			// claim and fill. A slot that expired unfilled holds no key and stays refused.
			const afterWindow = slot.status === "expired" && !!slot.credentialId;
			if (slot.status !== "filled" && !afterWindow) refuseNotOpen(slot);
			const { credentialId, cosePublicKey, publicKeyX, publicKeyY } = slot;
			if (!credentialId || !cosePublicKey || !publicKeyX || !publicKeyY)
				throw new Error(`wallet import ${slot.id} is filled but holds no key`);

			const refuse = async (
				code: string,
				message: string,
				status = 409,
			): Promise<never> => {
				await audit(slot, "import-refused", "refused", { reason: code });
				throw new ApiError(status, code, message);
			};
			if (await boundCredentialOf(tenant.id, slot.walletAddress))
				return refuse(
					"import-already-bound",
					"this address became a wallet of this tenant after the import was opened",
				);
			if (await activeCredentialOf(tenant.id, slot.externalId))
				return refuse(
					"import-user-has-credential",
					"this user registered a Giano passkey after the import was opened",
				);

			const chain = registry.tryGet(slot.chainId);
			if (!chain)
				return refuse(
					"chain-unavailable",
					`chain ${slot.chainId} is no longer served`,
					503,
				);
			const check = await checkImportComplete(chain.publicClient, {
				address: slot.walletAddress as Address,
				factory: chain.factory,
				entryPoint: chain.entryPoint,
				publicKeyX: publicKeyX as Hex,
				publicKeyY: publicKeyY as Hex,
			});
			if (!check.ok) {
				await audit(slot, "import-refused", "refused", {
					reason: check.reason,
				});
				refuseCheck(check);
			}

			const credential = await db.transaction(async (tx) => {
				await tx
					.insert(users)
					.values({ tenantId: tenant.id, externalId: slot.externalId })
					.onConflictDoNothing({ target: [users.tenantId, users.externalId] });
				// Locked, so a registration racing this completion for the same user runs after it
				// and sees this credential.
				const [user] = await tx
					.select()
					.from(users)
					.where(
						and(
							eq(users.tenantId, tenant.id),
							eq(users.externalId, slot.externalId),
						),
					)
					.for("update");
				const active = await tx
					.select({ id: credentials.id })
					.from(credentials)
					.where(
						and(eq(credentials.userId, user.id), isNull(credentials.removedAt)),
					)
					.limit(1);
				if (active.length > 0)
					throw new ApiError(
						409,
						"import-user-has-credential",
						"this user registered a Giano passkey after the import was opened",
					);
				const [inserted] = await tx
					.insert(credentials)
					.values({
						tenantId: tenant.id,
						userId: user.id,
						rpId: tenant.rpId,
						credentialId,
						cosePublicKey,
						publicKeyX,
						publicKeyY,
						transports: slot.transports ?? [],
						aaguid: slot.aaguid,
						deviceType: slot.deviceType,
						backedUp: slot.backedUp,
						addedDevice: slot.addedDevice,
						addedBrowser: slot.addedBrowser,
						// BOUND to the imported address, which the chain just confirmed this key owns.
						// Never derived from the key: that would name a different, empty account.
						walletAddress: slot.walletAddress,
						name: request.body.credentialName ?? null,
					})
					.returning();
				const consumed = await tx
					.update(walletImports)
					.set({
						status: "consumed",
						consumedAt: sql`now()`,
						boundCredentialId: inserted.id,
					})
					.where(
						and(
							eq(walletImports.id, slot.id),
							// "expired" too: a filled slot may pass its window during this request.
							inArray(walletImports.status, ["filled", "expired"]),
						),
					)
					.returning({ id: walletImports.id });
				if (consumed.length === 0)
					throw new ApiError(
						409,
						"import-consumed",
						"this wallet import was completed concurrently",
					);
				// In the same transaction as the binding: an imported credential never exists without
				// the record of its import. The entry names the address (its column), the user, the
				// chain, the credential and the key with its fingerprint, so it stands on its own after
				// `wallet_imports` is dropped.
				await auditImport(tx, slot, "import-completed", "ok", {
					...(afterWindow ? { afterCompletionWindow: true } : {}),
					credentialId: inserted.credentialId,
					publicKeyX,
					publicKeyY,
					fingerprint: passkeyFingerprint(publicKeyX as Hex, publicKeyY as Hex),
				});
				await auditImport(tx, slot, "owner-added", "ok", {
					ownerKind: "passkey",
					publicKeyX,
					publicKeyY,
					chainIds: [slot.chainId],
					via: "wallet-import",
				});
				return inserted;
			});

			for (const action of ["import-completed", "owner-added"])
				app.metrics.walletManagement.inc({
					action,
					outcome: "ok",
					tenant: slot.tenantId,
				});
			return {
				ok: true as const,
				credentialId: credential.credentialId,
				walletAddress: credential.walletAddress,
			};
		},
	);

	// ── The wallet origin (no session: the claim code only routes) ────────────────

	/**
	 * Exchanges a claim code for a registration challenge of the `wallet-import` kind, which only
	 * the import fill redeems. Issues no session. Discloses what the ceremony and the hand-off need:
	 * the RP ID, the user handle, the account and chain being imported, and the origin the key may be
	 * returned to.
	 */
	app.post(
		"/v1/wallet-imports/claim",
		{
			...ceremonyRateLimit,
			preHandler: app.requireTenant,
			schema: {
				tags: ["wallet-import"],
				body: z.object({ claimCode: z.string().min(4).max(32) }),
				response: {
					200: z.object({
						importId: z.string(),
						rpId: z.string(),
						challenge: z.string(),
						externalUserId: z.string(),
						walletAddress: z.string(),
						chainId: z.number(),
						returnOrigin: z.string(),
					}),
					404: errorResponseSchema,
					409: errorResponseSchema,
					410: errorResponseSchema,
				},
			},
		},
		async (request) => {
			const tenant = requireTenantOf(request);
			const slot = await claimedSlot(request, request.body.claimCode);
			if (slot.status !== "open") refuseNotOpen(slot);
			const user = await db.query.users.findFirst({
				where: and(
					eq(users.tenantId, tenant.id),
					eq(users.externalId, slot.externalId),
				),
			});
			const challenge = await challenges.issue(
				"wallet-import",
				user?.id ?? null,
				tenant.id,
				slot.externalId,
			);
			return {
				importId: slot.id,
				rpId: tenant.rpId,
				challenge,
				externalUserId: slot.externalId,
				walletAddress: slot.walletAddress,
				chainId: slot.chainId,
				returnOrigin: slot.returnOrigin,
			};
		},
	);

	/**
	 * Deposits the new passkey into the slot. INERT: no credential, no session and no owner come
	 * from this. The tenant's page then has the account's owner sign the owner addition and the
	 * upgrade, and the tenant's backend completes the import.
	 */
	app.post(
		"/v1/wallet-imports/claim/fill",
		{
			...ceremonyRateLimit,
			preHandler: app.requireTenant,
			schema: {
				tags: ["wallet-import"],
				body: z.object({
					claimCode: z.string().min(4).max(32),
					response: registrationResponseSchema,
				}),
				response: {
					200: z.object({ ok: z.literal(true), publicKey: publicKeySchema }),
					400: errorResponseSchema,
					404: errorResponseSchema,
					409: errorResponseSchema,
					410: errorResponseSchema,
				},
			},
		},
		async (request) => {
			const tenant = requireTenantOf(request);
			const slot = await claimedSlot(request, request.body.claimCode);
			if (slot.status !== "open") refuseNotOpen(slot);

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
			const consumed = await challenges.consume(challenge, "wallet-import");
			// Issued by the claim step, bound to the slot's tenant and user: its kind and those
			// bindings stop a challenge minted elsewhere filling this slot.
			if (
				!consumed ||
				consumed.tenantId !== tenant.id ||
				consumed.externalId !== slot.externalId
			)
				throw new ApiError(
					400,
					"bad-challenge",
					"challenge is unknown, expired or already used",
				);

			let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
			try {
				verification = await verifyRegistrationResponse({
					response: response as unknown as RegistrationResponseJSON,
					expectedChallenge: challenge,
					expectedOrigin: tenant.expectedOrigins,
					expectedRPID: tenant.rpId,
					// Next Gen Giano requires the UV flag on every signature, so a key that cannot
					// verify the user must never become the wallet's Giano passkey.
					requireUserVerification: true,
				});
			} catch (error) {
				throw new ApiError(
					400,
					"verification-failed",
					(error as Error).message,
				);
			}
			if (!verification.verified || !verification.registrationInfo)
				throw new ApiError(
					400,
					"verification-failed",
					"registration response could not be verified",
				);

			const info = verification.registrationInfo;
			const { x, y } = coseToXY(info.credential.publicKey);
			const updated = await db
				.update(walletImports)
				.set({
					status: "filled",
					filledAt: sql`now()`,
					completableUntil: new Date(
						Date.now() + config.WALLET_IMPORT_COMPLETE_WINDOW_SECONDS * 1000,
					),
					credentialId: info.credential.id,
					cosePublicKey: Buffer.from(info.credential.publicKey),
					publicKeyX: x,
					publicKeyY: y,
					transports:
						info.credential.transports ?? response.response.transports ?? [],
					// Where the passkey is stored (PS-1), for the credential completion creates.
					aaguid: info.aaguid,
					deviceType: info.credentialDeviceType,
					backedUp: info.credentialBackedUp,
					...addedFromColumns(request.headers["user-agent"]),
				})
				// Guarded re-check: two concurrent fills of one slot must not both win.
				.where(
					and(eq(walletImports.id, slot.id), eq(walletImports.status, "open")),
				)
				.returning({ id: walletImports.id });
			if (updated.length === 0)
				throw new ApiError(
					409,
					"import-already-filled",
					"a passkey was already created for this wallet import",
				);

			await audit(slot, "import-filled", "ok");
			return {
				ok: true as const,
				publicKey: { x, y, fingerprint: passkeyFingerprint(x, y) },
			};
		},
	);
}
