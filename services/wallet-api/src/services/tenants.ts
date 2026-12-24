import { createHash } from "node:crypto";
import { PAYMASTER_MIN_POST_OP_GAS_LIMIT } from "@appliedblockchain/giano-contracts";
import { and, eq, ne, sql } from "drizzle-orm";
import { z } from "zod";
import type { Db } from "../db/index.js";
import {
	tenantAdminKeys,
	tenantHistory,
	type tenantHistoryActions,
	tenants,
} from "../db/schema.js";
import { ADDRESS_MESSAGE, ADDRESS_RE } from "../http/schemas.js";
import type { PolicyConfig } from "./userop-policy.js";

/**
 * Tenancy model (specs/DEVELOPER-GUIDE.md §1): tenant ≡ wallet origin ≡ RP ID, 1:1.
 * Tenants are written at runtime by Giano's platform admins (specs/PLATFORM-ADMIN-SPECS.md), and on
 * local stacks by the tenant fixtures (tenant-fixtures.ts). EVERY write passes through
 * checkTenantInvariants and checkOriginClaims, so the RP/origin invariant can never be
 * violated in the database and no origin can ever resolve to two tenants.
 */

export const sha256hex = (value: string) =>
	createHash("sha256").update(value).digest("hex");

const isBareOrigin = (value: string) => {
	try {
		return new URL(value).origin === value;
	} catch {
		return false;
	}
};

/** Decimal-string bigint: policy overrides live in jsonb, so bigints stay strings at rest. */
const bigintString = z
	.string()
	.regex(/^\d+$/, "expected a decimal string (bigints are stored as strings)");

/**
 * A positive decimal-string bigint, for the caps added with G6: 0 would refuse every operation the
 * cap applies to, which is what the chain policy refuses too (chain-policy.ts). The older caps keep
 * accepting 0, so a row stored before G6 still parses.
 */
const positiveBigintString = z
	.string()
	.regex(/^[1-9]\d*$/, "must be a positive integer, as a decimal string");

/** The paymaster requires this much post-op gas: a lower cap refuses every sponsored operation. */
const postOpCapString = positiveBigintString.refine(
	// A malformed value is the regex's issue: only a decimal string is converted.
	(value) =>
		!/^\d+$/.test(value) || BigInt(value) >= PAYMASTER_MIN_POST_OP_GAS_LIMIT,
	`must be at least ${PAYMASTER_MIN_POST_OP_GAS_LIMIT}: the paymaster requires that much post-op gas, so a lower cap refuses every sponsored operation`,
);

/**
 * A relay allowlist is a recorded choice: `"any"`, or the addresses allowed. An empty list is
 * refused: it reads as "nothing allowed" but has always meant "any address", and the two must
 * not be confused (G6). A row stored before `"any"` existed is upgraded on read
 * ({@link upgradeStoredPolicy}).
 */
const allowlist = z
	.union(
		[
			z.literal("any"),
			z
				.array(z.string().regex(ADDRESS_RE, ADDRESS_MESSAGE))
				.min(
					1,
					'an empty list is not a choice: send "any" to allow any address, or the addresses allowed',
				),
		],
		{ error: 'expected "any" or a non-empty list of 0x addresses' },
	)
	.transform((value) =>
		value === "any" ? value : value.map((a) => a.toLowerCase()),
	);

/** The gas caps a tenant may override, once for every chain or per chain. */
const gasAndFeeCaps = {
	maxCallGas: bigintString.optional(),
	maxVerificationGas: bigintString.optional(),
	maxPreVerificationGas: positiveBigintString.optional(),
	maxPaymasterVerificationGas: positiveBigintString.optional(),
	maxPaymasterPostOpGas: postOpCapString.optional(),
	maxFeePerGas: bigintString.optional(),
	maxPriorityFeePerGas: bigintString.optional(),
};

/**
 * Chain-agnostic overrides: gas and fee caps and the rate limit are safe to state once for
 * every chain (and refine per chain under `perChain`). Address-valued fields are NOT here —
 * see below.
 */
const tenantPolicyBaseSchema = z.object({
	...gasAndFeeCaps,
	/** Per-tenant override of USEROP_RATE_LIMIT_PER_MINUTE — shared across chains (MC-63). */
	relayRateLimitPerMinute: z.number().int().positive().optional(),
});

/**
 * The per-chain layer. Address-valued policy (`allowedTargets`, `allowedPaymasters`) exists
 * ONLY here, keyed by chain id — the same address denotes different contracts on different
 * chains, so a chain-agnostic address allowlist is deliberately not expressible (MC-61, S6):
 * the violation is unrepresentable rather than prevented by a resolution rule someone could
 * misread. An absent allowlist inherits the chain's own (a deployment choice that production
 * must state); `"any"` records the choice to allow any address.
 */
const tenantPolicyPerChainSchema = z
	.object({
		// no relayRateLimitPerMinute here: the relay limit is shared across chains (MC-63)
		...gasAndFeeCaps,
		allowedTargets: allowlist.optional(),
		allowedPaymasters: allowlist.optional(),
	})
	.strict();

/** Partial per-tenant overrides of the deployment-wide Relay Policy defaults. */
export const tenantPolicySchema = tenantPolicyBaseSchema
	.extend({
		// zod 4 drops a key schema's message from the issue callers read.
		perChain: z
			.record(z.string().regex(/^\d+$/), tenantPolicyPerChainSchema, {
				error: (issue) =>
					issue.code === "invalid_key"
						? "perChain keys are chain ids"
						: undefined,
			})
			.optional(),
	})
	.strict();

export type TenantPolicy = z.infer<typeof tenantPolicySchema>;

/** One hour to thirty days: long enough for an admin who is away, bounded for a link in an inbox. */
export const MEMBER_INVITE_TTL = {
	min: 3600,
	max: 2_592_000,
	default: 604_800,
};

/**
 * Security level 1 for adding a passkey (openspec member-invites). Off unless a platform admin
 * turns it on: it lets a wallet's admin approve a new owner without a live fingerprint check.
 */
export const memberInvitesSchema = z
	.object({
		enabled: z.boolean(),
		ttlSeconds: z
			.number()
			.int()
			.min(MEMBER_INVITE_TTL.min)
			.max(MEMBER_INVITE_TTL.max)
			.default(MEMBER_INVITE_TTL.default),
		/**
		 * Whether the member and the admin are shown the passkey's fingerprint to compare (openspec
		 * invite-fingerprint-option). On unless a platform admin turns it off, for a tenant that trusts
		 * its own delivery of the links: off, nothing tells the admin that someone else used the link.
		 */
		fingerprintCheck: z.boolean().default(true),
	})
	.strict();

export type MemberInvites = z.infer<typeof memberInvitesSchema>;

/**
 * A PATCH of `memberInvites` names only what changes: the rest stays as stored. The full schema's
 * defaults would otherwise fill an absent field, so turning invites off and on again would reset the
 * lifetime to 7 days and turn the fingerprint check back on.
 */
const memberInvitesPatchSchema = z
	.object({
		enabled: z.boolean(),
		ttlSeconds: z
			.number()
			.int()
			.min(MEMBER_INVITE_TTL.min)
			.max(MEMBER_INVITE_TTL.max),
		fingerprintCheck: z.boolean(),
	})
	.partial()
	.strict();

/** A stored value read back: anything that does not parse means invites off, and the check on. */
export function memberInvitesOf(raw: unknown): MemberInvites {
	const parsed = memberInvitesSchema.safeParse(raw);
	return parsed.success
		? parsed.data
		: {
				enabled: false,
				ttlSeconds: MEMBER_INVITE_TTL.default,
				fingerprintCheck: true,
			};
}

/**
 * A stored policy in today's shape. Before G6 an empty allowlist was how "any address" was
 * written; it is read as `"any"`, which is what it meant, instead of being refused. Runs on every
 * read of a stored policy (the relay, and a patch's merge), so no data migration is needed and
 * the next write stores `"any"`. Anything else, malformed arrays included, is passed through
 * unchanged for the schema to judge.
 */
export function upgradeStoredPolicy(policy: unknown): unknown {
	if (typeof policy !== "object" || policy === null) return policy;
	const { perChain } = policy as { perChain?: unknown };
	// An array is not a perChain map or entry: pass it through so the schema refuses it, instead
	// of spreading it into an empty object that inherits the deployment defaults.
	if (
		typeof perChain !== "object" ||
		perChain === null ||
		Array.isArray(perChain)
	)
		return policy;
	const isEmptyList = (value: unknown) =>
		Array.isArray(value) && value.length === 0;
	return {
		...policy,
		perChain: Object.fromEntries(
			Object.entries(perChain).map(([chainId, entry]) => {
				if (typeof entry !== "object" || entry === null || Array.isArray(entry))
					return [chainId, entry];
				const upgraded: Record<string, unknown> = { ...entry };
				for (const field of ["allowedTargets", "allowedPaymasters"]) {
					if (isEmptyList(upgraded[field])) upgraded[field] = "any";
				}
				return [chainId, upgraded];
			}),
		),
	};
}

const originList = z
	.array(z.string().refine(isBareOrigin, "must be a bare origin"))
	.default([]);

/**
 * Field shapes only, shared by every write path. Strict: an unknown key is refused rather than
 * silently dropped, so a typo in a fixture or a request never reads as "applied".
 */
export const tenantFieldsSchema = z
	.object({
		slug: z
			.string()
			.min(1)
			.max(64)
			.regex(/^[a-z0-9-]+$/, "lowercase slug"),
		/**
		 * Pins the tenant's UUID instead of letting the database generate one.
		 *
		 * Needed because the tenant id is not purely internal: the paymaster keys per-tenant balances
		 * on its 16 bytes, so a deployment that registers a tenant on chain must be able to make the
		 * database agree. Used by the devnet and e2e stacks, where the paymaster is pre-registered
		 * against fixed ids and a random id would leave every sponsorship refused as "unknown tenant".
		 *
		 * Immutable once set, like `rpId`: changing it would orphan that tenant's on-chain balance.
		 */
		id: z.string().uuid().optional(),
		walletOrigin: z
			.string()
			.refine(
				isBareOrigin,
				"must be a bare origin, e.g. https://wallet.example.com",
			),
		/** Defaults to the host of walletOrigin; if supplied it must equal it (D1). */
		rpId: z.string().min(1).optional(),
		rpName: z.string().min(1).max(256),
		expectedOrigins: originList,
		allowedDappOrigins: originList,
		corsOrigins: originList,
		openRegistration: z.boolean().default(false),
		policy: tenantPolicySchema.default({}),
		branding: z.record(z.string(), z.unknown()).default({}),
		memberInvites: memberInvitesSchema.default({
			enabled: false,
			ttlSeconds: MEMBER_INVITE_TTL.default,
			fingerprintCheck: true,
		}),
	})
	.strict();

export type TenantFields = z.infer<typeof tenantFieldsSchema>;
export type TenantIssue = { path: (string | number)[]; message: string };

/**
 * The single-tenant invariants every write must satisfy. Returns issues rather than throwing, so
 * the fixture loader can fail with them and the platform API can return them as a 400.
 */
export function checkTenantInvariants(
	fields: Pick<
		TenantFields,
		"walletOrigin" | "rpId" | "expectedOrigins" | "openRegistration"
	>,
	{ adminKeyCount }: { adminKeyCount: number },
): TenantIssue[] {
	// a malformed origin is already reported by the field schema
	if (!isBareOrigin(fields.walletOrigin)) return [];
	const walletHost = new URL(fields.walletOrigin).hostname;
	if (fields.rpId && fields.rpId !== walletHost) {
		// D1: RP_ID must be the wallet host. Registrable-parent RP IDs need the client
		// rpId plumbing first (gap doc §3.2) and are deliberately not offered here.
		return [
			{
				path: ["rpId"],
				message: `rpId "${fields.rpId}" must equal the walletOrigin host "${walletHost}"`,
			},
		];
	}
	const rpId = fields.rpId ?? walletHost;
	const issues: TenantIssue[] = [];
	// passkeys bind to rp_id irreversibly, so verification-time failures are too late:
	// every ceremony origin's host must equal rp_id or be a subdomain of it
	for (const origin of fields.expectedOrigins) {
		if (!isBareOrigin(origin)) continue;
		const host = new URL(origin).hostname;
		if (host !== rpId && !host.endsWith(`.${rpId}`)) {
			issues.push({
				path: ["expectedOrigins"],
				message: `origin ${origin} is not valid for rpId "${rpId}" — its host must equal the rpId or be a subdomain of it`,
			});
		}
	}
	if (!fields.openRegistration && adminKeyCount === 0) {
		issues.push({
			path: ["adminKeys"],
			message:
				"adminKeys is required when openRegistration is false (something must authorize registration)",
		});
	}
	return issues;
}

/**
 * `memberInvites` as it is stored: `fingerprintCheck` only when it is off. Every write stores the
 * whole field, and a wallet-api from before the option refuses a value that has it, which means
 * invites off. Stored for everyone, a rollback would turn invites off for tenants that never used it.
 */
function storedMemberInvites({
	fingerprintCheck,
	...rest
}: MemberInvites): Tenant["memberInvites"] {
	return fingerprintCheck ? rest : { ...rest, fingerprintCheck };
}

/** A tenant's fields as stored: rpId defaults to the wallet host, and the wallet origin is always an expected origin. */
export function normaliseTenantFields<T extends TenantFields>(
	fields: T,
): Omit<T, "memberInvites"> & {
	rpId: string;
	memberInvites: Tenant["memberInvites"];
} {
	const rpId = fields.rpId ?? new URL(fields.walletOrigin).hostname;
	const expectedOrigins = fields.expectedOrigins.includes(fields.walletOrigin)
		? fields.expectedOrigins
		: [fields.walletOrigin, ...fields.expectedOrigins];
	return {
		...fields,
		rpId,
		expectedOrigins,
		memberInvites: storedMemberInvites(fields.memberInvites),
	};
}

const addIssues = (ctx: z.RefinementCtx, issues: TenantIssue[]) => {
	for (const issue of issues)
		ctx.addIssue({
			code: z.ZodIssueCode.custom,
			path: issue.path,
			message: issue.message,
		});
};

/** A platform admin create: the fields plus labels for admin keys the server generates (H-i). */
export const tenantCreateSchema = tenantFieldsSchema
	.extend({
		adminKeys: z
			.array(z.object({ label: z.string().min(1).max(64) }).strict())
			.default([]),
	})
	.superRefine((input, ctx) =>
		addIssues(
			ctx,
			checkTenantInvariants(input, { adminKeyCount: input.adminKeys.length }),
		),
	)
	.transform(normaliseTenantFields);

export type TenantCreate = z.infer<typeof tenantCreateSchema>;

/** Never changeable through the API (H-f): passkeys and the Tenant Balance key on them. */
export const IMMUTABLE_TENANT_FIELDS = [
	"slug",
	"id",
	"walletOrigin",
	"rpId",
] as const;

const fieldShape = tenantFieldsSchema.shape;

/**
 * The mutable subset. Absent fields stay as stored. zod 4 applies a default even inside
 * `.partial()`, which would reset every absent field, so the defaults are removed first.
 */
export const tenantPatchSchema = z
	.object({
		rpName: fieldShape.rpName,
		expectedOrigins: fieldShape.expectedOrigins.removeDefault(),
		allowedDappOrigins: fieldShape.allowedDappOrigins.removeDefault(),
		corsOrigins: fieldShape.corsOrigins.removeDefault(),
		openRegistration: fieldShape.openRegistration.removeDefault(),
		policy: fieldShape.policy.removeDefault(),
		branding: fieldShape.branding.removeDefault(),
		memberInvites: memberInvitesPatchSchema,
	})
	.partial()
	.strict();

export type TenantPatch = z.infer<typeof tenantPatchSchema>;

/**
 * Validates an update the way a create is validated: the patch is merged onto the stored row and
 * the RESULT is checked, with the admin-key count taken from storage — so a patch can never leave
 * a tenant in a state a create would have refused.
 */
export function validateTenantUpdate(
	stored: Tenant,
	patch: TenantPatch,
	{ adminKeyCount }: { adminKeyCount: number },
):
	| { ok: true; fields: ReturnType<typeof normaliseTenantFields<TenantFields>> }
	| { ok: false; issues: TenantIssue[] } {
	const parsed = tenantFieldsSchema.safeParse({
		...storedFields(stored),
		...patch,
		// Merged field by field, so a patch of `enabled` alone keeps the rest as stored.
		...(patch.memberInvites
			? {
					memberInvites: {
						...memberInvitesOf(stored.memberInvites),
						...patch.memberInvites,
					},
				}
			: {}),
	});
	if (!parsed.success)
		return {
			ok: false,
			issues: parsed.error.issues.map((issue) => ({
				// zod 4 types a path segment as PropertyKey; JSON input never yields a symbol key.
				path: issue.path.map((segment) =>
					typeof segment === "symbol" ? segment.toString() : segment,
				),
				message: issue.message,
			})),
		};
	const issues = checkTenantInvariants(parsed.data, { adminKeyCount });
	if (issues.length > 0) return { ok: false, issues };
	return { ok: true, fields: normaliseTenantFields(parsed.data) };
}

/** The writable fields of a stored row, in the shape the field schema takes. */
function storedFields(row: Tenant) {
	return {
		slug: row.slug,
		walletOrigin: row.walletOrigin,
		rpId: row.rpId,
		rpName: row.rpName,
		expectedOrigins: row.expectedOrigins,
		allowedDappOrigins: row.allowedDappOrigins,
		corsOrigins: row.corsOrigins,
		openRegistration: row.openRegistration,
		// so a patch that leaves the policy alone is not refused for a pre-G6 empty allowlist
		policy: upgradeStoredPolicy(row.policy),
		branding: row.branding,
		memberInvites: memberInvitesOf(row.memberInvites),
	};
}

/** A tenant's origin claims: the origins that resolve to it. No origin may be claimed twice (H-g). */
export function originClaims(fields: {
	walletOrigin: string;
	expectedOrigins?: string[];
}): string[] {
	return [...new Set([fields.walletOrigin, ...(fields.expectedOrigins ?? [])])];
}

// ── Writing ────────────────────────────────────────────────────────────────────

export type Tx = Parameters<Parameters<Db["transaction"]>[0]>[0];
export type TenantHistoryAction = (typeof tenantHistoryActions)[number];

/** A refused tenant write, carrying the HTTP status and error code the platform API returns. */
export class TenantWriteError extends Error {
	constructor(
		readonly status: number,
		readonly code: string,
		message: string,
		readonly detail: Record<string, unknown> = {},
	) {
		super(message);
	}
}

/**
 * Serialises every write of `wallet_origin` or `expected_origins` across the deployment, for the
 * length of the transaction. Postgres cannot put a unique constraint across array elements, so
 * this lock is what makes the origin-claim check race-free. Tenant writes are rare, so one lock
 * per deployment costs nothing.
 */
export async function lockTenantWrites(tx: Tx): Promise<void> {
	await tx.execute(
		sql`SELECT pg_advisory_xact_lock(hashtext('giano:tenant-origin-claims'))`,
	);
}

export type OriginClaimClash = {
	origin: string;
	slug: string;
	status: Tenant["status"];
};

/**
 * Finds another tenant — in ANY lifecycle state, deleted included (H-d) — that already claims one
 * of `claims`. Takes the tenant-write lock first, so the answer holds until the transaction ends.
 */
export async function checkOriginClaims(
	tx: Tx,
	{ selfId, claims }: { selfId: string | null; claims: string[] },
): Promise<OriginClaimClash | null> {
	await lockTenantWrites(tx);
	if (claims.length === 0) return null;
	const list = sql`ARRAY[${sql.join(
		claims.map((claim) => sql`${claim}`),
		sql`, `,
	)}]::text[]`;
	const [row] = await tx
		.select({
			slug: tenants.slug,
			walletOrigin: tenants.walletOrigin,
			expectedOrigins: tenants.expectedOrigins,
			status: tenants.status,
		})
		.from(tenants)
		.where(
			and(
				selfId ? ne(tenants.id, selfId) : undefined,
				sql`(${tenants.walletOrigin} = ANY(${list}) OR ${tenants.expectedOrigins} && ${list})`,
			),
		)
		.limit(1);
	if (!row) return null;
	const origin = claims.find(
		(claim) =>
			claim === row.walletOrigin || row.expectedOrigins.includes(claim),
	);
	// The query matched this row on one of the claims, so one of them is always found.
	if (origin === undefined) {
		throw new Error(`tenant ${row.slug} matched none of the claimed origins`);
	}
	return { origin, slug: row.slug, status: row.status };
}

const UNIQUE_TENANT_FIELDS: Record<string, string> = {
	tenants_pkey: "id",
	tenants_slug_key: "slug",
	tenants_wallet_origin_key: "walletOrigin",
	tenants_rp_id_key: "rpId",
};

/**
 * The tenant field a unique violation is about, or null if the error is not one. drizzle-orm
 * ≥0.44 wraps the driver error in a DrizzleQueryError and keeps the pg error as `cause`.
 */
export function tenantUniqueViolation(error: unknown): string | null {
	if (typeof error !== "object" || error === null) return null;
	const { code, constraint, cause } = error as {
		code?: string;
		constraint?: string;
		cause?: unknown;
	};
	if (code === "23505" && constraint && constraint in UNIQUE_TENANT_FIELDS)
		return UNIQUE_TENANT_FIELDS[constraint];
	return tenantUniqueViolation(cause);
}

/** A tenant row as history records it. Tenants carry no key material, so nothing is redacted. */
export function tenantSnapshot(row: Tenant): Record<string, unknown> {
	return {
		...row,
		createdAt: row.createdAt.toISOString(),
		updatedAt: row.updatedAt.toISOString(),
		statusChangedAt: row.statusChangedAt?.toISOString() ?? null,
	};
}

export async function appendTenantHistory(
	tx: Tx,
	entry: {
		tenantId: string;
		action: TenantHistoryAction;
		actor: string;
		platformAdminSessionId?: string | null;
		before: Tenant | null;
		after: Tenant | null;
		detail?: Record<string, unknown> | null;
	},
): Promise<void> {
	await tx.insert(tenantHistory).values({
		tenantId: entry.tenantId,
		action: entry.action,
		actor: entry.actor,
		platformAdminSessionId: entry.platformAdminSessionId ?? null,
		before: entry.before ? tenantSnapshot(entry.before) : null,
		after: entry.after ? tenantSnapshot(entry.after) : null,
		detail: entry.detail ?? null,
	});
}

export type Tenant = typeof tenants.$inferSelect;

/** Strips an optional :port (Host header form) down to the hostname. */
export function hostHeaderToHostname(hostHeader: string): string | null {
	try {
		return new URL(`http://${hostHeader}`).hostname;
	} catch {
		return null;
	}
}

export type TenantService = ReturnType<typeof createTenantService>;

/**
 * Every resolver that decides which tenant a REQUEST belongs to answers for active tenants only:
 * a suspended or deleted tenant is indistinguishable from an unknown one everywhere
 * (specs/PLATFORM-ADMIN-SPECS.md §8). Resolution stays per request from the database, with no
 * cache, so a lifecycle change is in force on the next request on every replica.
 */
const isActive = eq(tenants.status, "active");

export function createTenantService(db: Db) {
	return {
		/** The session path: a session whose tenant is not active authorises nothing. */
		async getActiveById(id: string): Promise<Tenant | null> {
			return (
				(await db.query.tenants.findFirst({
					where: and(eq(tenants.id, id), isActive),
				})) ?? null
			);
		},

		/**
		 * Any lifecycle state — for platform admin routes and background accounting, never for deciding
		 * whether a request may act as the tenant. Named so that choice is visible at the call site.
		 */
		async getByIdAnyStatus(id: string): Promise<Tenant | null> {
			return (
				(await db.query.tenants.findFirst({ where: eq(tenants.id, id) })) ??
				null
			);
		},

		/** Resolves a browser Origin header: exact wallet_origin or expected_origins member. */
		async getByOrigin(origin: string): Promise<Tenant | null> {
			const row = await db.query.tenants.findFirst({
				where: and(
					sql`(${tenants.walletOrigin} = ${origin} OR ${origin} = ANY(${tenants.expectedOrigins}))`,
					isActive,
				),
			});
			return row ?? null;
		},

		/** Resolves a Host header (may carry a port) by rp_id. */
		async getByHost(hostHeader: string): Promise<Tenant | null> {
			const hostname = hostHeaderToHostname(hostHeader);
			if (!hostname) return null;
			return (
				(await db.query.tenants.findFirst({
					where: and(eq(tenants.rpId, hostname), isActive),
				})) ?? null
			);
		},

		/** Resolves an admin key hash to its tenant (O(1) unique-index lookup). */
		async getByAdminKeyHash(
			keyHash: string,
		): Promise<{ tenant: Tenant; keyId: string; keyHash: string } | null> {
			const [row] = await db
				.select({
					tenant: tenants,
					keyId: tenantAdminKeys.id,
					keyHash: tenantAdminKeys.keyHash,
				})
				.from(tenantAdminKeys)
				.innerJoin(tenants, eq(tenantAdminKeys.tenantId, tenants.id))
				.where(and(eq(tenantAdminKeys.keyHash, keyHash), isActive))
				.limit(1);
			return row ?? null;
		},

		/** CORS delegate lookup: any active tenant's cors_origins (or wallet origin itself). */
		async isCorsOrigin(origin: string): Promise<boolean> {
			const row = await db.query.tenants.findFirst({
				where: and(
					sql`(${tenants.walletOrigin} = ${origin} OR ${origin} = ANY(${tenants.corsOrigins}))`,
					isActive,
				),
			});
			return !!row;
		},
	};
}

/**
 * The tenant's relay rate limit override, shared across chains (MC-63); undefined when it sets none
 * or its policy does not parse (that tenant's operations are refused by `tenant-policy` anyway).
 */
export function tenantRelayRateLimit(
	tenantPolicy: unknown,
): number | undefined {
	const parsed = tenantPolicySchema.safeParse(
		upgradeStoredPolicy(tenantPolicy ?? {}),
	);
	return parsed.success ? parsed.data.relayRateLimitPerMinute : undefined;
}

/**
 * Per-request policy for one (tenant, chain), per specs/MULTICHAIN_SPECS.md §9.5.
 *
 * `defaults` is already per chain (deployment env defaults + the chain descriptor's policy).
 * On top of it: chain-agnostic caps resolve `tenant base` ← `tenant perChain[chainId]`
 * (later wins — inheritance across chains is fine and wanted for numbers, MC-62); the
 * address-valued allowlists resolve from `perChain[chainId]` ONLY, falling back to the
 * chain's own defaults — never to another chain's values, and never to a tenant base value,
 * which the schema cannot even express (MC-61).
 *
 * A stored policy that does not parse FAILS CLOSED: the result carries `tenantPolicyError`, and the
 * `tenant-policy` rule refuses every operation. Falling back to the deployment defaults would let
 * a broken row loosen the tenant's caps and open its allowlists (G6).
 */
export function mergePolicy(
	defaults: PolicyConfig,
	tenantPolicy: unknown,
	chainId: number,
): PolicyConfig & { relayRateLimitPerMinute?: number } {
	const parsed = tenantPolicySchema.safeParse(
		upgradeStoredPolicy(tenantPolicy ?? {}),
	);
	if (!parsed.success) {
		return {
			...defaults,
			tenantPolicyError: parsed.error.issues
				.map((issue) => `${issue.path.join(".") || "policy"}: ${issue.message}`)
				.join("; "),
		};
	}
	const overrides = parsed.data;
	const perChain = overrides.perChain?.[String(chainId)] ?? {};
	const cap = (field: keyof typeof gasAndFeeCaps) => {
		const value = perChain[field] ?? overrides[field];
		return value ? BigInt(value) : defaults[field];
	};
	// `"any"` is no restriction, which evaluatePolicy reads as an empty list
	const list = (value: "any" | string[] | undefined, fallback: string[]) =>
		value === undefined ? fallback : value === "any" ? [] : value;
	return {
		maxCallGas: cap("maxCallGas"),
		maxVerificationGas: cap("maxVerificationGas"),
		maxPreVerificationGas: cap("maxPreVerificationGas"),
		maxPaymasterVerificationGas: cap("maxPaymasterVerificationGas"),
		maxPaymasterPostOpGas: cap("maxPaymasterPostOpGas"),
		maxFeePerGas: cap("maxFeePerGas"),
		maxPriorityFeePerGas: cap("maxPriorityFeePerGas"),
		allowedTargets: list(perChain.allowedTargets, defaults.allowedTargets),
		allowedPaymasters: list(
			perChain.allowedPaymasters,
			defaults.allowedPaymasters,
		),
		// The relay rate limit is SHARED across chains (MC-63) — one window per tenant — so a
		// per-chain value would be meaningless and only the base override applies.
		relayRateLimitPerMinute: overrides.relayRateLimitPerMinute,
	};
}
