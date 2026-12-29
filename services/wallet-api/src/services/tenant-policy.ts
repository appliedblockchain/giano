import { PAYMASTER_MIN_POST_OP_GAS_LIMIT } from "@appliedblockchain/giano-contracts";
import { z } from "zod";
import { ADDRESS_MESSAGE, ADDRESS_RE } from "../http/schemas.js";
import type { PolicyConfig } from "./userop-policy.js";

/**
 * A tenant's overrides of the deployment-wide Relay Policy: the schema they are written with, the
 * upgrade a stored row gets on read, and the per-request merge onto a chain's defaults.
 */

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
