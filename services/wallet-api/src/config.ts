import { z } from "zod";
import {
	chainEnvFields,
	checkChainEnv,
	relayPolicyEnvFields,
	resolveChains,
	withoutRemovedChainEnv,
} from "./config/chains.js";
import {
	addIssue,
	envFlag,
	positiveInt,
	trustProxySchema,
} from "./config/env-helpers.js";
import {
	checkSponsorshipEnv,
	sponsorshipEnvFields,
} from "./config/sponsorship.js";
import {
	ENVIRONMENT_NAMES,
	type ReferenceConsole,
	resolveEnvironment,
} from "./environments.js";

export type { ResolvedChain } from "./config/chains.js";
export { SPONSORSHIP_VALIDITY_SECONDS_MAX } from "./config/sponsorship.js";

/**
 * Deployment-wide configuration. Everything tenant-specific (RP ID, expected origins,
 * registration mode, admin keys, CORS origins, policy overrides) lives on the tenant
 * rows, written by Giano's platform admins at runtime — see
 * src/services/tenant-schema.ts and specs/DEVELOPER-GUIDE.md §1. The USEROP_* values, when set, override
 * every chain's stored relay policy field by field (services/chain-policy.ts); unset, the stored
 * policy applies. A tenant's policy jsonb applies on top of the result.
 */
const envSchema = z
	.object({
		NODE_ENV: z
			.enum(["development", "test", "production"])
			.default("production"),
		/**
		 * What kind of deployment this is, as distinct from how the process was built.
		 *
		 * `NODE_ENV` cannot answer this question. A testnet deployment legitimately runs as a
		 * production build, and testnet is where an environment-variable signing key is acceptable —
		 * so gating the signer on `NODE_ENV` would refuse a configuration that is intended. Stated
		 * rather than defaulted on purpose: a default that happens to be permissive is exactly how an
		 * env-var key reaches production.
		 */
		GIANO_DEPLOYMENT_CLASS: z.enum(["development", "testnet", "production"]),
		/**
		 * Which environment this is (src/environments.ts): its platform admin sign-in domain and, for the
		 * init step, its bootstrap platform admins. The one piece of identity the image cannot know itself.
		 */
		GIANO_ENVIRONMENT: z.enum(ENVIRONMENT_NAMES),
		/**
		 * `reference` only: the console's hostname, and the platform admins the init step writes into an
		 * empty table (comma-separated addresses). See `ReferenceConsole` in src/environments.ts.
		 * Any other environment refuses to start if either is set.
		 */
		GIANO_CONSOLE_DOMAIN: z.string().optional(),
		GIANO_BOOTSTRAP_ADMINS: z.string().optional(),
		HOST: z.string().default("0.0.0.0"),
		PORT: z.coerce.number().int().min(1).max(65535).default(8080),
		LOG_LEVEL: z
			.enum(["trace", "debug", "info", "warn", "error", "fatal"])
			.default("info"),

		DATABASE_URL: z.string().url(),
		/** When "true", src/index.ts applies pending migrations before listening. */
		RUN_MIGRATIONS: envFlag(),

		PLATFORM_CHALLENGE_TTL_SECONDS: positiveInt(300),
		/**
		 * Absolute platform admin session lifetime; sessions are never renewed. At most 30 days, the span
		 * Admins lists an admin's sessions for (SESSION_HISTORY_DAYS): a longer one could be counted as
		 * open but never listed, so never ended.
		 */
		PLATFORM_SESSION_TTL_SECONDS: z.coerce
			.number()
			.int()
			.positive()
			.max(30 * 86_400, "must be at most 30 days (2592000 seconds)")
			.default(1800),
		/**
		 * Per platform admin session, and per address for challenge and verify, never per IP. Sign-in also
		 * has a deployment-wide ceiling of ten times this.
		 */
		PLATFORM_RATE_LIMIT_PER_MINUTE: positiveInt(60),
		/**
		 * The platform chain read relay (POST /v1/platform/rpc/:chainId), per platform admin session per
		 * minute. Its own budget, apart from PLATFORM_RATE_LIMIT_PER_MINUTE: a console refresh reads the
		 * chain many times over, and sharing would let polling lock a platform admin out of the tenant
		 * routes.
		 */
		PLATFORM_RPC_RATE_LIMIT_PER_MINUTE: positiveInt(1200),
		/**
		 * The widest eth_getLogs range the platform read relay forwards. At least the paymaster SDK's own
		 * 9 000-block log window, or the console's History tab could never load.
		 */
		PLATFORM_RPC_MAX_LOG_BLOCKS: z.coerce
			.number()
			.int()
			.min(
				9000,
				"PLATFORM_RPC_MAX_LOG_BLOCKS must be at least 9000, the paymaster SDK's log window",
			)
			.default(10000),
		/**
		 * Delete refuses to trust a zero balance read from a ledger more than this many blocks behind
		 * the chain head (§5.3). Must exceed PAYMASTER_WATCHER_CONFIRMATIONS, which the watcher's
		 * cursor trails the head by on purpose.
		 */
		TENANT_DELETE_MAX_LEDGER_LAG_BLOCKS: positiveInt(50),

		...chainEnvFields,

		CHALLENGE_TTL_SECONDS: positiveInt(300),
		/** Absolute wallet session lifetime: activity never extends it (G5). */
		SESSION_TTL_SECONDS: positiveInt(86400),
		/**
		 * A wallet session unused for this long stops resolving (G5 R1), before its absolute expiry.
		 * At least 300 s, at most SESSION_TTL_SECONDS. An expired session costs the user one passkey
		 * sign-in; any operation that moves funds needs a passkey signature regardless.
		 */
		SESSION_IDLE_TIMEOUT_SECONDS: z.coerce
			.number()
			.int()
			.min(300, "must be at least 300 seconds")
			.default(3600),
		/**
		 * Live wallet sessions one user may hold (G5 R4). A sign-in over the cap revokes the user's
		 * sessions used longest ago, so a script cannot pile up valid tokens and the user is never
		 * locked out.
		 */
		SESSION_MAX_PER_USER: z.coerce.number().int().min(1).default(10),

		/**
		 * Lifetime of a pending addition (WM-19): the cross-device handoff slot expires in
		 * minutes, capped at 30 — both devices must be present and awake at the same time by
		 * design (D8), so a long-lived slot buys nothing and widens the window.
		 */
		PENDING_ADDITION_TTL_SECONDS: z.coerce
			.number()
			.int()
			.positive()
			.max(1800)
			.default(300),
		/** Open slots one user may hold at once — the per-user rate limit WM-19 requires. */
		PENDING_ADDITION_MAX_OPEN_PER_USER: positiveInt(3),
		/**
		 * Member invites one user may hold open or waiting for approval (openspec member-invites).
		 * Counted apart from the level-0 cap above: an invite waits days, a device slot minutes.
		 */
		PENDING_INVITE_MAX_OPEN_PER_USER: positiveInt(20),

		...relayPolicyEnvFields,

		...sponsorshipEnvFields,

		/** Chain watcher: ingests paymaster events, settles reservations, reconciles the ledger. */
		PAYMASTER_WATCHER_ENABLED: envFlag(),
		PAYMASTER_WATCHER_POLL_MS: positiveInt(4000),
		/** How often a standby replica retries the watcher lock, so it takes over once the holder goes away. */
		PAYMASTER_WATCHER_LOCK_RETRY_MS: positiveInt(10_000),
		PAYMASTER_WATCHER_CONFIRMATIONS: z.coerce
			.number()
			.int()
			.nonnegative()
			.default(1),
		/** How often the accounting invariant and the deposit drawdown are checked. */
		PAYMASTER_RECONCILE_INTERVAL_MS: positiveInt(60_000),
		/** Low-balance alert threshold for tenants that set none of their own, in wei. */
		PAYMASTER_LOW_BALANCE_DEFAULT_WEI: z.coerce
			.bigint()
			.nonnegative()
			.default(10_000_000_000_000_000n),

		/**
		 * Which peers may tell wallet-api the client's address in X-Forwarded-For. Fastify's
		 * trustProxy: a comma-separated list of IPs, CIDRs and the named ranges loopback, linklocal
		 * and uniquelocal. Unset trusts no one, and request.ip is then the address of whatever
		 * connected, which behind the ALB or wallet-web's nginx is the proxy for every user.
		 *
		 * The proxies' own networks (the VPC CIDR in AWS), not a hop count: a request reaches
		 * wallet-api through one proxy (the ALB) or two (the ALB, then wallet-web's nginx), so
		 * no single hop count is right for both paths. Never `true`: that trusts every peer, and
		 * any client could then choose its own address by sending the header.
		 */
		TRUST_PROXY: trustProxySchema,

		/** Rate limit for ceremony endpoints, requests per minute per tenant + client IP (see TRUST_PROXY). */
		CEREMONY_RATE_LIMIT_PER_MINUTE: positiveInt(30),
		/**
		 * Submission rate limit, per tenant per minute (policy-overridable): eth_sendUserOperation on
		 * the bundler relay, the one door an operation arrives through.
		 */
		USEROP_RATE_LIMIT_PER_MINUTE: positiveInt(60),
		/**
		 * The bundler relay's OTHER methods — estimation and receipt polling — per tenant per minute.
		 * Its own budget, because a transaction estimates once or twice and polls for its receipt
		 * many times; sharing the submission window would silently shrink it.
		 */
		BUNDLER_RELAY_RATE_LIMIT_PER_MINUTE: positiveInt(600),
		/**
		 * The public receipt lookup (GET /v1/userops/:hash/receipt), per client IP per minute. The
		 * route is unauthenticated and tenant-free, so the IP is the only key. The connector polls it
		 * every 2 s per pending operation and retries after a 429.
		 */
		USEROP_RECEIPT_RATE_LIMIT_PER_MINUTE: positiveInt(1200),
		/** The chain RPC read relay (POST /v1/rpc), per tenant per minute — every wallet page load reads through it. */
		RPC_RELAY_RATE_LIMIT_PER_MINUTE: positiveInt(3000),
		/** The widest eth_getLogs range the tenant RPC read relay forwards. The Origin check is spoofable, so this bounds what one request can cost. */
		RPC_RELAY_MAX_LOG_BLOCKS: positiveInt(10000),
		/**
		 * The longest one call to the bundler or a chain's node may take, headers and body together
		 * (G37). A call past it is aborted and answered with a defined error, so a slow or hanging
		 * upstream cannot hold wallet-api's connections for minutes. Also the viem public client's timeout.
		 */
		UPSTREAM_TIMEOUT_MS: positiveInt(10_000),
		/**
		 * The longest one eth_sendUserOperation to the bundler may take (G37). Longer than
		 * UPSTREAM_TIMEOUT_MS on purpose: giano-bundler holds a send until an executor lane is free,
		 * and a lane stays busy until its transaction is mined. The default is above the bundler's
		 * own stuck-lane bound (`laneStuckAfterSeconds`, 270 s with its defaults), so a send is cut
		 * off only when a lane is stuck. A send past it is recorded as unknown, never as failed.
		 */
		UPSTREAM_SEND_TIMEOUT_MS: positiveInt(300_000),
		/**
		 * The largest response body wallet-api accepts from the bundler or a chain's node, in bytes
		 * (G37). A larger body is cancelled while it is read, never held in memory whole. 10 MiB
		 * leaves room for a full block or a bounded eth_getLogs range.
		 */
		UPSTREAM_MAX_RESPONSE_BYTES: positiveInt(10 * 1024 * 1024),

		/** When set (non-empty), GET /metrics requires this bearer token. Unset leaves it open, which only a development deployment accepts. */
		METRICS_BEARER_TOKEN: z
			.string()
			.optional()
			.transform((v) => (v ? v : undefined))
			.refine(
				(v) => v === undefined || v.length >= 16,
				"must be at least 16 characters",
			),
	})
	.superRefine((env, ctx) => {
		if (env.SESSION_IDLE_TIMEOUT_SECONDS > env.SESSION_TTL_SECONDS) {
			addIssue(
				ctx,
				"SESSION_IDLE_TIMEOUT_SECONDS",
				`must not exceed SESSION_TTL_SECONDS (${env.SESSION_TTL_SECONDS})`,
			);
		}

		try {
			resolveEnvironment(env.GIANO_ENVIRONMENT, referenceConsole(env));
		} catch (error) {
			addIssue(ctx, "GIANO_ENVIRONMENT", (error as Error).message);
		}

		// GET /metrics exposes tenant slugs, signer key ids and refusal counters. Without a token it
		// is open to anyone who can reach the port, so only a development deployment may omit it.
		// Gated on the deployment class, like the signer-kind check below, not on NODE_ENV.
		if (
			env.METRICS_BEARER_TOKEN === undefined &&
			env.GIANO_DEPLOYMENT_CLASS !== "development"
		) {
			addIssue(
				ctx,
				"METRICS_BEARER_TOKEN",
				`required when GIANO_DEPLOYMENT_CLASS=${env.GIANO_DEPLOYMENT_CLASS}: without it GET /metrics is open to anyone who can reach wallet-api`,
			);
		}

		if (!checkChainEnv(env, ctx)) return;

		if (
			env.TENANT_DELETE_MAX_LEDGER_LAG_BLOCKS <=
			env.PAYMASTER_WATCHER_CONFIRMATIONS
		) {
			addIssue(
				ctx,
				"TENANT_DELETE_MAX_LEDGER_LAG_BLOCKS",
				`must exceed PAYMASTER_WATCHER_CONFIRMATIONS (${env.PAYMASTER_WATCHER_CONFIRMATIONS}) — the watcher trails the ` +
					"head by that many blocks on purpose, so a smaller threshold would refuse every delete",
			);
		}

		checkSponsorshipEnv(env, ctx);
	})
	.transform((env) => {
		return {
			...withoutRemovedChainEnv(env),
			CHAINS: resolveChains(env),
			ENVIRONMENT: resolveEnvironment(
				env.GIANO_ENVIRONMENT,
				referenceConsole(env),
			),
		};
	});

/** The `reference` console values, in the shape `resolveEnvironment` takes. */
function referenceConsole(env: {
	GIANO_CONSOLE_DOMAIN?: string;
	GIANO_BOOTSTRAP_ADMINS?: string;
}): ReferenceConsole {
	return {
		consoleDomain: env.GIANO_CONSOLE_DOMAIN,
		bootstrapAdmins: env.GIANO_BOOTSTRAP_ADMINS,
	};
}

export type AppConfig = z.infer<typeof envSchema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
	const parsed = envSchema.safeParse(env);
	if (!parsed.success) {
		const details = parsed.error.issues
			.map((i) => `  ${i.path.join(".")}: ${i.message}`)
			.join("\n");
		throw new Error(`Invalid environment configuration:\n${details}`);
	}
	return parsed.data;
}
