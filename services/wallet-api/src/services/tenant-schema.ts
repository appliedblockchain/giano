import { z } from "zod";
import type { tenants } from "../db/schema.js";
import {
	MEMBER_INVITE_TTL,
	memberInvitesOf,
	memberInvitesPatchSchema,
	memberInvitesSchema,
	type StoredMemberInvites,
	storedMemberInvites,
} from "./member-invite-settings.js";
import { tenantPolicySchema, upgradeStoredPolicy } from "./tenant-policy.js";

/**
 * Tenancy model (specs/DEVELOPER-GUIDE.md §1): tenant ≡ wallet origin ≡ RP ID, 1:1.
 * Tenants are written at runtime by Giano's platform admins (specs/PLATFORM-ADMIN-SPECS.md), and on
 * local stacks by the tenant fixtures (tenant-fixtures.ts). EVERY write passes through
 * checkTenantInvariants and checkOriginClaims, so the RP/origin invariant can never be
 * violated in the database and no origin can ever resolve to two tenants.
 */

export type Tenant = typeof tenants.$inferSelect;

const isBareOrigin = (value: string) => {
	try {
		return new URL(value).origin === value;
	} catch {
		return false;
	}
};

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

/** A tenant's fields as stored: rpId defaults to the wallet host, and the wallet origin is always an expected origin. */
export function normaliseTenantFields<T extends TenantFields>(
	fields: T,
): Omit<T, "memberInvites"> & {
	rpId: string;
	memberInvites: StoredMemberInvites;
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
