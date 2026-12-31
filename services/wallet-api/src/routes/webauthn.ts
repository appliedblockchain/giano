import type {
	AuthenticationResponseJSON,
	RegistrationResponseJSON,
} from "@simplewebauthn/server";
import {
	verifyAuthenticationResponse,
	verifyRegistrationResponse,
} from "@simplewebauthn/server";
import {
	cose,
	decodeClientDataJSON,
	decodeCredentialPublicKey,
} from "@simplewebauthn/server/helpers";
import { and, asc, eq, isNotNull, isNull, ne, or, sql } from "drizzle-orm";
import type { FastifyInstance, FastifyRequest } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import type { Hex } from "viem";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import type { Db } from "../db/index.js";
import { credentials, pendingAdditions, users } from "../db/schema.js";
import { ApiError } from "../plugins/error-handler.js";
import { requireTenantOf } from "../plugins/tenant.js";
import type { ChainRegistry } from "../services/chains.js";
import type { ChallengeService } from "../services/challenges.js";
import type { SessionService } from "../services/sessions.js";
import type { Tx } from "../services/tenants.js";
import { addedFromColumns } from "../services/user-agent.js";
import { computeWalletAddress } from "../services/wallet-address.js";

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

const authenticationResponseSchema = z
	.object({
		id: z.string(),
		rawId: z.string(),
		type: z.literal("public-key"),
		response: z
			.object({
				clientDataJSON: z.string(),
				authenticatorData: z.string(),
				signature: z.string(),
				userHandle: z.string().optional(),
			})
			.passthrough(),
		clientExtensionResults: z.record(z.string(), z.unknown()).default({}),
		authenticatorAttachment: z.string().optional(),
	})
	.passthrough();

const sessionResponseSchema = z.object({
	token: z.string(),
	expiresAt: z.string(),
});

const errorResponseSchema = z.object({
	error: z.string(),
	message: z.string(),
});

function extractChallenge(clientDataJSONb64: string): string {
	try {
		return decodeClientDataJSON(clientDataJSONb64).challenge;
	} catch {
		throw new ApiError(
			400,
			"bad-client-data",
			"clientDataJSON could not be decoded",
		);
	}
}

export function coseToXY(cosePublicKey: Uint8Array<ArrayBuffer>): {
	x: Hex;
	y: Hex;
} {
	const decoded = decodeCredentialPublicKey(cosePublicKey);
	if (!cose.isCOSEPublicKeyEC2(decoded)) {
		throw new ApiError(
			400,
			"unsupported-key",
			"only EC2 (P-256) credentials are supported",
		);
	}
	const x = decoded.get(cose.COSEKEYS.x);
	const y = decoded.get(cose.COSEKEYS.y);
	if (!x || !y || x.length !== 32 || y.length !== 32) {
		throw new ApiError(
			400,
			"unsupported-key",
			"credential public key is missing P-256 coordinates",
		);
	}
	const hex = (bytes: Uint8Array): Hex =>
		`0x${Buffer.from(bytes).toString("hex")}` as Hex;
	return { x: hex(x), y: hex(y) };
}

/**
 * Serialises, per tenant and public key, every write that gives a passkey key a row: a registration, a
 * pending-addition deposit and the bind of that deposit. Each one checks, under this lock and in the same
 * transaction as its write, that the tenant does not already hold the key, so two of them cannot both pass.
 */
export async function lockTenantKey(
	tx: Tx,
	tenantId: string,
	x: string,
	y: string,
): Promise<void> {
	await tx.execute(
		sql`SELECT pg_advisory_xact_lock(hashtext(${`passkey-key:${tenantId}:${x.toLowerCase()}:${y.toLowerCase()}`}))`,
	);
}

/** Whether a credential of the tenant, active or removed, has this public key. */
export async function tenantRegisteredKey(
	executor: Db | Tx,
	tenantId: string,
	x: string,
	y: string,
): Promise<boolean> {
	const rows = await executor
		.select({ id: credentials.id })
		.from(credentials)
		.where(
			and(
				eq(credentials.tenantId, tenantId),
				sql`lower(${credentials.publicKeyX}) = ${x.toLowerCase()} AND lower(${credentials.publicKeyY}) = ${y.toLowerCase()}`,
			),
		)
		.limit(1);
	return rows.length > 0;
}

/** Whether a pending addition of the tenant holds this public key as a deposited passkey. */
export async function tenantDepositedKey(
	executor: Db | Tx,
	tenantId: string,
	x: string,
	y: string,
): Promise<boolean> {
	const rows = await executor
		.select({ id: pendingAdditions.id })
		.from(pendingAdditions)
		.where(
			and(
				eq(pendingAdditions.tenantId, tenantId),
				isNotNull(pendingAdditions.credentialId),
				sql`lower(${pendingAdditions.publicKeyX}) = ${x.toLowerCase()} AND lower(${pendingAdditions.publicKeyY}) = ${y.toLowerCase()}`,
			),
		)
		.limit(1);
	return rows.length > 0;
}

/**
 * Why a registration for a user who already exists is refused, or null when it may go ahead.
 * Registration must never let a caller who cannot prove they are that user add a passkey to
 * them: the new passkey would give the caller a session as that user. A device is added through
 * a pending addition, which an existing owner approves.
 * - Open registration: the request carries only the tenant Origin, so every existing user is
 *   refused, including one whose passkeys were all removed.
 * - Closed registration: the tenant's backend vouches for the request with its admin key, so a
 *   user whose passkeys were all removed may register again. One who holds an active passkey may not.
 */
function registrationRefusal(
	tenant: { openRegistration: boolean },
	hasActivePasskey: boolean,
): ApiError | null {
	if (hasActivePasskey) {
		return new ApiError(
			409,
			"already-registered",
			"this user already has a passkey — sign in with it, or add a device through a pending addition",
		);
	}
	if (tenant.openRegistration) {
		return new ApiError(
			409,
			"already-registered",
			"this user already exists — with open registration, a passkey is added to an existing user only through a pending addition",
		);
	}
	return null;
}

/**
 * The options answer for a caller the tenant's backend does not vouch for (open registration, no
 * admin key). It must not say whether `externalUserId` has a user, nor name a credential, so it
 * reads nothing about the user: the status, the body and the database work are the same for every id.
 * - `authentication`: a challenge bound to no user, as for a discoverable sign-in. The passkey that
 *   answers names its own user, which is all possession proves.
 * - `registration` and `auto`: a registration challenge bound to the external id and to no user row.
 *   `auto` cannot mean "sign in when the user has passkeys" here, since the kind it resolved to would
 *   say whether the user has some; the client decides from what the device knows, and asks for
 *   `authentication` to sign in. A registration for an id that already has a user is refused by
 *   registration/verify (`409 already-registered`), not here.
 */
async function unvouchedOptions(
	challenges: ChallengeService,
	tenant: { id: string; rpId: string },
	externalUserId: string,
	kind: "auto" | "registration" | "authentication",
) {
	const resolvedKind =
		kind === "authentication"
			? ("authentication" as const)
			: ("registration" as const);
	const challenge =
		resolvedKind === "authentication"
			? await challenges.issue("authentication", null, tenant.id)
			: await challenges.issue("registration", null, tenant.id, externalUserId);
	return {
		kind: resolvedKind,
		challenge,
		rpId: tenant.rpId,
		userExists: false,
		credentialIds: [] as string[],
	};
}

export default async function webauthnRoutes(
	instance: FastifyInstance,
	opts: {
		db: Db;
		config: AppConfig;
		challenges: ChallengeService;
		sessions: SessionService;
		registry: ChainRegistry;
	},
) {
	const app = instance.withTypeProvider<ZodTypeProvider>();
	const { db, config, challenges, sessions } = opts;

	// Every ceremony route resolves its tenant from the Origin header (fail closed) —
	// WebAuthn corroborates it: clientDataJSON.origin must match the resolved tenant's
	// expected_origins or verification fails.
	const rateLimit = {
		config: {
			rateLimit: {
				max: config.CEREMONY_RATE_LIMIT_PER_MINUTE,
				timeWindow: "1 minute",
				// per tenant + IP, so one tenant's traffic cannot starve another's ceremonies
				keyGenerator: (request: FastifyRequest) =>
					`${request.tenant?.id ?? "none"}:${request.ip}`,
			},
		},
	};

	/**
	 * Issues a ceremony challenge. Guarded: when the tenant has open_registration=false this
	 * requires the TENANT'S OWN admin API key, so the client project's backend binds registration
	 * to its own authentication; identity never comes from the browser unauthenticated.
	 *
	 * What the answer says about `externalUserId` depends on who asks:
	 * - A caller with the tenant's admin key is vouched for by the tenant's backend. It gets the
	 *   user's active credential ids, whether the user exists, `auto` resolved by them, and a
	 *   refusal for a registration the user may not make.
	 * - A caller without it (possible only with open registration) is known by nothing but an
	 *   Origin header, which any non-browser client can set. Its answer is the same for a known and
	 *   an unknown id, in status, body and database work: no user is looked up at all. See
	 *   {@link unvouchedOptions}.
	 */
	app.post(
		"/v1/webauthn/options",
		{
			...rateLimit,
			preHandler: app.requireTenant,
			schema: {
				tags: ["webauthn"],
				description:
					"Issues a WebAuthn ceremony challenge for the tenant the Origin header resolves to. With the tenant's admin key as bearer (required when the tenant's registration is closed), the answer also says whether `externalUserId` has a user (`userExists`), lists that user's active passkeys (`credentialIds`), resolves `kind: auto` by them (`authentication` when the user has a passkey, else `registration`), and refuses a registration the user may not make (`409 already-registered`). Without the key (open registration only), the answer is the same for a known and an unknown `externalUserId`: `userExists` is `false`, `credentialIds` is empty, `auto` and `registration` both give a registration challenge, `authentication` gives a challenge bound to no user, and there is no `409`; a registration for an id that already has a user is refused by `POST /v1/webauthn/registration/verify`.",
				body: z.object({
					externalUserId: z.string().min(1).max(256),
					kind: z
						.enum(["auto", "registration", "authentication"])
						.default("auto"),
					/**
					 * A sign-in with whichever passkey the device holds for this RP. The challenge is
					 * bound to no user, so any credential of the tenant can answer it, and the server
					 * finds the user from the credential. Only with kind 'authentication'. The response
					 * lists no credential ids and says nothing about externalUserId.
					 */
					discoverable: z.boolean().default(false),
				}),
				response: {
					200: z.object({
						kind: z.enum(["registration", "authentication"]),
						challenge: z.string(),
						rpId: z.string(),
						userExists: z.boolean(),
						credentialIds: z.array(z.string()),
					}),
					/** `discoverable-needs-authentication`: a discoverable challenge is for sign-in only. */
					400: errorResponseSchema,
					401: errorResponseSchema,
					403: errorResponseSchema,
					409: errorResponseSchema,
				},
			},
		},
		async (request, reply) => {
			const tenant = requireTenantOf(request);
			const admin = await app.resolveAdminTenant(request);
			const vouched = admin?.id === tenant.id;
			if (!tenant.openRegistration && !vouched) {
				return reply.code(401).send({
					error: "unauthorized",
					message:
						"registration options require the tenant's admin API key (open_registration is false)",
				});
			}
			const { externalUserId, kind, discoverable } = request.body;
			if (discoverable) {
				if (kind !== "authentication") {
					throw new ApiError(
						400,
						"discoverable-needs-authentication",
						"a discoverable challenge is for sign-in only: send kind 'authentication'",
					);
				}
				// A device can hold a passkey for a user other than the one it last knew: a passkey
				// added from another device (WM-18), or a returning user on a fresh browser. A
				// challenge bound to the device's user would refuse that passkey (C3). An unbound one
				// lets the passkey identify its own user, which is all possession proves anyway.
				const challenge = await challenges.issue(
					"authentication",
					null,
					tenant.id,
				);
				return {
					kind: "authentication" as const,
					challenge,
					rpId: tenant.rpId,
					userExists: false,
					credentialIds: [],
				};
			}
			if (!vouched) {
				return unvouchedOptions(challenges, tenant, externalUserId, kind);
			}
			const user = await db.query.users.findFirst({
				where: and(
					eq(users.tenantId, tenant.id),
					eq(users.externalId, externalUserId),
				),
			});
			// Removed credentials are excluded: offering one for sign-in would raise a passkey
			// prompt that can only end in a WM-31 refusal.
			const creds = user
				? await db
						.select({ credentialId: credentials.credentialId })
						.from(credentials)
						.where(
							and(
								eq(credentials.userId, user.id),
								isNull(credentials.removedAt),
							),
						)
						// A fixed order, oldest first. Without it, Postgres returns rows in storage
						// order, which changes as rows are updated.
						.orderBy(asc(credentials.createdAt), asc(credentials.id))
				: [];
			const resolvedKind =
				kind === "auto"
					? creds.length > 0
						? "authentication"
						: "registration"
					: kind;
			// Refuse here, before the client creates a passkey that registration/verify would
			// refuse anyway (see registrationRefusal).
			if (resolvedKind === "registration" && user) {
				const refusal = registrationRefusal(tenant, creds.length > 0);
				if (refusal) throw refusal;
			}
			const challenge = await challenges.issue(
				resolvedKind,
				user?.id ?? null,
				tenant.id,
				externalUserId,
			);
			return {
				kind: resolvedKind,
				challenge,
				rpId: tenant.rpId,
				userExists: !!user,
				credentialIds: creds.map((c) => c.credentialId),
			};
		},
	);

	app.post(
		"/v1/webauthn/registration/verify",
		{
			...rateLimit,
			preHandler: app.requireTenant,
			schema: {
				tags: ["webauthn"],
				body: z.object({
					externalUserId: z.string().min(1).max(256),
					credentialName: z.string().max(256).optional(),
					response: registrationResponseSchema,
				}),
				response: {
					200: z.object({
						verified: z.literal(true),
						walletAddress: z.string(),
						credentialId: z.string(),
						session: sessionResponseSchema,
					}),
					403: errorResponseSchema,
					409: errorResponseSchema,
				},
			},
		},
		async (request) => {
			const tenant = requireTenantOf(request);
			const { externalUserId, credentialName, response } = request.body;

			const challenge = extractChallenge(response.response.clientDataJSON);
			const consumed = await challenges.consume(challenge, "registration");
			if (!consumed) {
				throw new ApiError(
					400,
					"bad-challenge",
					"challenge is unknown, expired or already used",
				);
			}
			// C3: enforce the consumed challenge's bindings instead of trusting the body.
			// Cross-tenant redemption is indistinguishable from an unknown challenge (no oracle).
			if (consumed.tenantId !== tenant.id) {
				request.log.warn(
					{
						alert: "cross-tenant-challenge",
						challengeTenant: consumed.tenantId,
					},
					"challenge redeemed on a foreign tenant origin",
				);
				app.metrics.crossTenantRejections.inc({
					tenant: tenant.slug,
					kind: "challenge",
				});
				throw new ApiError(
					400,
					"bad-challenge",
					"challenge is unknown, expired or already used",
				);
			}
			// The challenge is bound to the external user id it was requested for, even when that
			// user did not exist yet. Without this, a challenge issued for a new id could register a
			// credential onto any existing user named in the body.
			if (consumed.externalId !== externalUserId) {
				throw new ApiError(
					400,
					"challenge-user-mismatch",
					"challenge was issued for a different user",
				);
			}
			if (consumed.userId) {
				const boundUser = await db.query.users.findFirst({
					where: eq(users.id, consumed.userId),
				});
				if (
					!boundUser ||
					boundUser.tenantId !== tenant.id ||
					boundUser.externalId !== externalUserId
				) {
					throw new ApiError(
						400,
						"challenge-user-mismatch",
						"challenge was issued for a different user",
					);
				}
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
				app.metrics.ceremonyFailures.inc({
					kind: "registration",
					tenant: tenant.slug,
				});
				throw new ApiError(
					400,
					"verification-failed",
					"registration response could not be verified",
				);
			}

			const info = verification.registrationInfo;
			const { x, y } = coseToXY(info.credential.publicKey);
			// The wallet address is obtained from a served chain's own factory (MC-22). ANY ready
			// chain answers identically: the derivation has no chain-dependent term (MC-18), the
			// factory sits at its Deterministic Address on every Served Chain (MC-19, verified at
			// boot), and exactly ONE address is stored per credential (MC-24) — the schema cannot
			// even represent a per-chain answer.
			const derivation = opts.registry.anyReady();
			const walletAddress = await computeWalletAddress(
				derivation.publicClient,
				derivation.factory,
				x,
				y,
			);

			const result = await db.transaction(async (tx) => {
				// C1: users are scoped by (tenant_id, external_id) — two tenants using the same
				// external id are two distinct users with two distinct wallets.
				// A challenge bound to a user registers onto that user. A challenge issued while the
				// user did not exist only creates it: if the user appeared since (a concurrent
				// registration), refuse rather than attach this credential to a user the challenge
				// was never bound to.
				// The bound user's row is locked, so two registrations for the same user run one
				// after the other and the second sees the first one's credential.
				const user = consumed.userId
					? (
							await tx
								.select()
								.from(users)
								.where(eq(users.id, consumed.userId))
								.for("update")
						)[0]
					: (
							await tx
								.insert(users)
								.values({ tenantId: tenant.id, externalId: externalUserId })
								.onConflictDoNothing({
									target: [users.tenantId, users.externalId],
								})
								.returning()
						)[0];
				if (!user) {
					// The challenge was issued for no user row, and the external id has one now. With
					// open registration that is the ordinary refusal of a registration for an existing
					// user: /options tells a caller without the admin key nothing about the id, so it
					// is refused here (see registrationRefusal). With closed registration the backend's
					// own /options call saw no user, so one appeared since: a concurrent registration.
					if (tenant.openRegistration) {
						throw new ApiError(
							409,
							"already-registered",
							"this user already exists — with open registration, a passkey is added to an existing user only through a pending addition",
						);
					}
					throw new ApiError(
						400,
						"challenge-user-mismatch",
						"challenge no longer matches this user — request new options",
					);
				}
				// See registrationRefusal. The tenant's registration mode is read on this request, so
				// a tenant that opened registration after /options was called is checked as open.
				if (consumed.userId) {
					const active = await tx
						.select({ id: credentials.id })
						.from(credentials)
						.where(
							and(
								eq(credentials.userId, user.id),
								isNull(credentials.removedAt),
							),
						)
						.limit(1);
					const refusal = registrationRefusal(tenant, active.length > 0);
					if (refusal) throw refusal;
				}
				// Registration proves no possession of the key: with "none" attestation the client
				// chooses the public key. A key whose wallet already belongs to another user of this
				// tenant is that user's, and registering it would issue a session scoped to their
				// wallet. Across tenants the same wallet is legitimate (wallet addresses are
				// tenant-agnostic), so only the registering tenant is checked. The lock serialises
				// registrations that derive the same wallet.
				await tx.execute(
					sql`SELECT pg_advisory_xact_lock(hashtext(${`wallet-registration:${walletAddress.toLowerCase()}`}))`,
				);
				const claimed = await tx
					.select({ id: credentials.id })
					.from(credentials)
					.where(
						and(
							eq(credentials.tenantId, tenant.id),
							eq(credentials.walletAddress, walletAddress),
							ne(credentials.userId, user.id),
						),
					)
					.limit(1);
				if (claimed.length > 0) {
					throw new ApiError(
						409,
						"key-already-registered",
						"this passkey's wallet already belongs to another user",
					);
				}
				// A key is registered once. Re-registering an existing owner key as a new user would
				// derive the same wallet and issue a session for it, so a removed owner (WM-31) could
				// sign back in through registration. Within the tenant any earlier row refuses, and so
				// does a key deposited into a pending addition (its bind would write a second row for
				// it); across tenants only a removed one does (the same key on two tenants is
				// legitimate, V9). The key lock serialises this check with deposits and binds.
				await lockTenantKey(tx, tenant.id, x, y);
				if (
					(await tenantRegisteredKey(tx, tenant.id, x, y)) ||
					(await tenantDepositedKey(tx, tenant.id, x, y))
				) {
					throw new ApiError(
						409,
						"key-already-registered",
						"this passkey's key is already registered — sign in with it, or add a device through a pending addition",
					);
				}
				// The same key on other tenants: one read, whatever this tenant's registration mode, so
				// the two refusals below and a registration that goes ahead take the same queries.
				const elsewhere = await tx
					.select({ removedAt: credentials.removedAt })
					.from(credentials)
					.where(
						and(
							ne(credentials.tenantId, tenant.id),
							or(
								and(
									eq(credentials.publicKeyX, x),
									eq(credentials.publicKeyY, y),
								),
								eq(credentials.walletAddress, walletAddress),
							),
						),
					);
				// A removed owner key on another tenant is refused on every tenant (WM-31).
				const removedElsewhere = elsewhere.some(
					(row) => row.removedAt !== null,
				);
				// With open registration nobody vouches for the request, and registration proves no
				// possession of the key ("none" attestation: the client chooses the public key). So
				// anyone could register another tenant's wallet key here and get a session whose
				// walletAddress is that wallet: it cannot sign, but it passes every check that compares
				// the session's wallet, on a tenant its owner never used. A genuine WebAuthn create()
				// mints a new key each time, so no honest client presents a key that is bound elsewhere.
				// With closed registration the tenant's backend vouched for the request with its admin
				// key when it asked for the options, and the same key on two tenants stays legitimate (V9).
				const boundElsewhere = tenant.openRegistration && elsewhere.length > 0;
				if (removedElsewhere || boundElsewhere) {
					// Another tenant's state: refused with the generic verification failure, so the
					// response says nothing about that tenant (no oracle, as for challenges above).
					if (removedElsewhere) {
						request.log.warn(
							{ alert: "cross-tenant-removed-key" },
							"registration refused: the key is a removed owner on another tenant",
						);
					} else {
						request.log.warn(
							{ alert: "cross-tenant-registration" },
							"open registration refused: the key or its wallet is bound on another tenant",
						);
						app.metrics.crossTenantRejections.inc({
							tenant: tenant.slug,
							kind: "registration",
						});
					}
					throw new ApiError(
						400,
						"verification-failed",
						"registration response could not be verified",
					);
				}
				const [credential] = await tx
					.insert(credentials)
					.values({
						tenantId: tenant.id,
						rpId: tenant.rpId,
						userId: user.id,
						credentialId: info.credential.id,
						cosePublicKey: Buffer.from(info.credential.publicKey),
						publicKeyX: x,
						publicKeyY: y,
						counter: BigInt(info.credential.counter),
						transports:
							info.credential.transports ?? response.response.transports ?? [],
						// Where the passkey is stored (PS-1). Display only, never authority.
						aaguid: info.aaguid,
						deviceType: info.credentialDeviceType,
						backedUp: info.credentialBackedUp,
						...addedFromColumns(request.headers["user-agent"]),
						walletAddress,
						// WM-08: persisted as the credential's initial name rather than dropped. A name is
						// a local label only — never an input to any decision (WM-11).
						name: credentialName ?? null,
					})
					.returning();
				return { user, credential };
			});

			const session = await sessions.create(
				result.user.id,
				result.credential.id,
			);
			return {
				verified: true as const,
				walletAddress,
				credentialId: result.credential.credentialId,
				session: {
					token: session.token,
					expiresAt: session.expiresAt.toISOString(),
				},
			};
		},
	);

	app.post(
		"/v1/webauthn/authentication/verify",
		{
			...rateLimit,
			preHandler: app.requireTenant,
			schema: {
				tags: ["webauthn"],
				body: z.object({ response: authenticationResponseSchema }),
				response: {
					200: z.object({
						verified: z.literal(true),
						walletAddress: z.string(),
						credentialId: z.string(),
						externalUserId: z.string(),
						session: sessionResponseSchema,
					}),
					403: errorResponseSchema,
				},
			},
		},
		async (request) => {
			const tenant = requireTenantOf(request);
			const { response } = request.body;

			const challenge = extractChallenge(response.response.clientDataJSON);
			const consumed = await challenges.consume(challenge, "authentication");
			if (!consumed) {
				throw new ApiError(
					400,
					"bad-challenge",
					"challenge is unknown, expired or already used",
				);
			}
			if (consumed.tenantId !== tenant.id) {
				request.log.warn(
					{
						alert: "cross-tenant-challenge",
						challengeTenant: consumed.tenantId,
					},
					"challenge redeemed on a foreign tenant origin",
				);
				app.metrics.crossTenantRejections.inc({
					tenant: tenant.slug,
					kind: "challenge",
				});
				throw new ApiError(
					400,
					"bad-challenge",
					"challenge is unknown, expired or already used",
				);
			}

			// C2: resolve the credential within this tenant only. Credential ids are unique
			// per tenant, not globally, and with "none" attestation the client chooses the id,
			// so another tenant can hold a row with the same id. A global lookup could return
			// that row and refuse this tenant's legitimate sign-in.
			const credential = await db.query.credentials.findFirst({
				where: and(
					eq(credentials.tenantId, tenant.id),
					eq(credentials.credentialId, response.id),
				),
			});
			if (!credential) {
				// Only on a miss: look the id up globally to keep the rejection ALERTABLE.
				// Distinct RP IDs mean a browser never sends another tenant's credential here,
				// so a hit means RP resolution is broken or someone is probing. This lookup
				// feeds logs and metrics only, never the authentication decision.
				const foreign = await db.query.credentials.findFirst({
					columns: { tenantId: true },
					where: eq(credentials.credentialId, response.id),
				});
				if (foreign) {
					request.log.error(
						{
							alert: "cross-tenant-credential",
							credentialTenant: foreign.tenantId,
						},
						"credential replayed across tenants — RP resolution broken or a probe",
					);
					app.metrics.crossTenantRejections.inc({
						tenant: tenant.slug,
						kind: "credential",
					});
				}
				throw new ApiError(
					400,
					"unknown-credential",
					"credential is not registered",
				);
			}
			// WM-31: a removed owner still exists on the user's device — it can only be refused,
			// and it must be refused with a reason that says WHY, distinguishable from a generic
			// failure. The refusal happens BEFORE issuing anything, not at on-chain signature
			// verification, which is the least legible place for it to fail.
			if (credential.removedAt) {
				throw new ApiError(
					403,
					"credential-removed",
					"this passkey is no longer an owner of the wallet — sign in with a different passkey",
				);
			}
			// C3: an options call for a known user binds the challenge to that user
			if (consumed.userId && consumed.userId !== credential.userId) {
				throw new ApiError(
					400,
					"challenge-user-mismatch",
					"challenge was issued for a different user",
				);
			}

			let verification: Awaited<
				ReturnType<typeof verifyAuthenticationResponse>
			>;
			try {
				verification = await verifyAuthenticationResponse({
					response: response as unknown as AuthenticationResponseJSON,
					expectedChallenge: challenge,
					expectedOrigin: tenant.expectedOrigins,
					expectedRPID: tenant.rpId,
					credential: {
						id: credential.credentialId,
						publicKey: new Uint8Array(credential.cosePublicKey),
						counter: Number(credential.counter),
						transports: (credential.transports ?? undefined) as never,
					},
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
			if (!verification.verified) {
				app.metrics.ceremonyFailures.inc({
					kind: "authentication",
					tenant: tenant.slug,
				});
				throw new ApiError(
					400,
					"verification-failed",
					"authentication response could not be verified",
				);
			}

			// Counter regression check: many passkey providers always report 0, so the
			// regression rule only applies when the authenticator actually increments.
			const newCounter = BigInt(verification.authenticationInfo.newCounter);
			if (
				newCounter > 0n &&
				credential.counter > 0n &&
				newCounter <= credential.counter
			) {
				throw new ApiError(
					400,
					"counter-regression",
					"authenticator counter regressed — possible cloned credential",
				);
			}
			// The counter moves forward, and the backup flags follow the authenticator: a passkey can
			// start or stop syncing after it was registered (PS-1, display only).
			const { credentialDeviceType, credentialBackedUp } =
				verification.authenticationInfo;
			if (
				newCounter > credential.counter ||
				credential.deviceType !== credentialDeviceType ||
				credential.backedUp !== credentialBackedUp
			) {
				await db
					.update(credentials)
					.set({
						...(newCounter > credential.counter ? { counter: newCounter } : {}),
						deviceType: credentialDeviceType,
						backedUp: credentialBackedUp,
					})
					.where(eq(credentials.id, credential.id));
			}

			const user = await db.query.users.findFirst({
				where: eq(users.id, credential.userId),
			});
			// A credential references its user by foreign key, so the row exists.
			if (!user) {
				throw new Error(
					`user ${credential.userId} of the credential is missing`,
				);
			}
			const session = await sessions.create(credential.userId, credential.id);
			return {
				verified: true as const,
				walletAddress: credential.walletAddress,
				credentialId: credential.credentialId,
				externalUserId: user.externalId,
				session: {
					token: session.token,
					expiresAt: session.expiresAt.toISOString(),
				},
			};
		},
	);
}
