import { isIP } from "node:net";
import { z } from "zod";

/** The pieces the env schema is built from: one declaration of each idiom it repeats. */

export const addressSchema = z
	.string()
	.regex(/^0x[0-9a-fA-F]{40}$/, "must be a 0x-prefixed 20-byte hex address");

export const csv = (value: string) =>
	value
		.split(",")
		.map((entry) => entry.trim())
		.filter(Boolean);

/** A `"true"`/`"false"` env var as a boolean; `"false"` when unset. */
export const envFlag = () =>
	z
		.enum(["true", "false"])
		.default("false")
		.transform((v) => v === "true");

/** A positive integer env var with a default. */
export const positiveInt = (fallback: number) =>
	z.coerce.number().int().positive().default(fallback);

/** Adds one issue on `path`: what every cross-field check below reports with. */
export function addIssue(
	ctx: z.RefinementCtx,
	path: string,
	message: string,
): void {
	ctx.addIssue({ code: z.ZodIssueCode.custom, path: [path], message });
}

/** An optional positive bigint env var; an empty string counts as unset. */
export const optionalPositiveBigint = z.preprocess(
	(value) => (value === "" ? undefined : value),
	z.coerce.bigint().positive().optional(),
);

/**
 * A single-chain relay allowlist: `any`, or comma-separated addresses. Unset (or empty) is
 * `undefined` — no recorded choice — which only a non-production deployment accepts.
 */
export const envAllowlist = z
	.string()
	.optional()
	.transform((value): "any" | `0x${string}`[] | undefined => {
		if (!value?.trim()) return undefined;
		if (value.trim() === "any") return "any";
		return csv(value).map((a) => a.toLowerCase() as `0x${string}`);
	})
	.refine(
		// A separator-only value (`,`) is a typo, not a choice: only "any" means unrestricted.
		(value) =>
			value === undefined ||
			value === "any" ||
			(value.length > 0 && value.every((a) => /^0x[0-9a-f]{40}$/.test(a))),
		'must be "any" or comma-separated 0x addresses',
	);

/** The named address ranges Fastify's trustProxy (proxy-addr) accepts in place of a CIDR. */
const TRUST_PROXY_RANGES = new Set(["loopback", "linklocal", "uniquelocal"]);

/** One trustProxy entry: a named range, an IP address, or a CIDR. */
const isTrustProxyEntry = (entry: string) => {
	if (TRUST_PROXY_RANGES.has(entry)) return true;
	const [address, prefix, ...rest] = entry.split("/");
	if (rest.length > 0 || !address) return false;
	const family = isIP(address);
	if (family === 0) return false;
	if (prefix === undefined) return true;
	if (!/^\d{1,3}$/.test(prefix)) return false;
	return Number(prefix) <= (family === 4 ? 32 : 128);
};

/**
 * TRUST_PROXY: a comma-separated list of IPs, CIDRs and named ranges, as Fastify's trustProxy takes
 * it; false when unset.
 */
export const trustProxySchema = z
	.string()
	.optional()
	.transform((raw, ctx): string[] | false => {
		const value = raw?.trim();
		if (!value) return false;
		const entries = csv(value);
		const invalid = entries.filter((entry) => !isTrustProxyEntry(entry));
		if (invalid.length > 0) {
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				message:
					`not an IP, a CIDR or one of loopback, linklocal, uniquelocal: ${invalid.join(", ")}` +
					(invalid.includes("true")
						? " — `true` would trust every peer, so any client could set its own address"
						: ""),
			});
			return z.NEVER;
		}
		return entries;
	});
