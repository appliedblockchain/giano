import { isIP } from "node:net";
import {
	bundlerChainSectionSchema,
	type ChainPolicy,
	type ChainType,
	defaultChainName,
	type GianoDeployment,
	gianoAddresses,
	proxyDeployBlock,
	validateChainList,
	walletApiChainSchema,
} from "@appliedblockchain/giano-contracts";
import { z } from "zod";
import {
	ENVIRONMENT_NAMES,
	type ReferenceConsole,
	resolveEnvironment,
} from "./environments.js";
import { KNOWN_CHAIN_FEE_CAPS } from "./services/chain-fee-caps.js";

const addressSchema = z
	.string()
	.regex(/^0x[0-9a-fA-F]{40}$/, "must be a 0x-prefixed 20-byte hex address");

const csv = (value: string) =>
	value
		.split(",")
		.map((entry) => entry.trim())
		.filter(Boolean);

/** An optional positive bigint env var; an empty string counts as unset. */
const optionalPositiveBigint = z.preprocess(
	(value) => (value === "" ? undefined : value),
	z.coerce.bigint().positive().optional(),
);

/**
 * A single-chain relay allowlist: `any`, or comma-separated addresses. Unset (or empty) is
 * `undefined` — no recorded choice — which only a non-production deployment accepts.
 */
const envAllowlist = z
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
 * A chain the deployment serves, with every address resolved. This is what the chain
 * registry is built from: one entry per chain, and NOTHING chain-bound lives outside it.
 */
export type ResolvedChain = {
	chainId: number;
	/** Human-readable — consent screens and platform admins never see a bare id (MC-81). */
	name: string;
	rpcUrl: string;
	bundlerUrl: string;
	entryPoint: `0x${string}`;
	factory: `0x${string}`;
	/**
	 * The wallet implementation `factory` must clone: GIANO_CHAINS `walletApi.implementation`, else
	 * the contracts registry. Unset only for a chain neither names (a local devnet); the factory's
	 * implementation is then still checked for release code and its EntryPoint.
	 */
	implementation?: `0x${string}`;
	sponsorshipPaymaster?: `0x${string}`;
	/**
	 * The block that deployed {@link sponsorshipPaymaster}, from the contracts registry, and only
	 * when the chain uses the registry's paymaster. On an RPC that refuses `eth_getStorageAt`, the
	 * walk through the proxy's `Upgraded` logs starts here instead of at block 0.
	 */
	sponsorshipPaymasterDeployBlock?: bigint;
	/**
	 * The chain's type as giano-bundler is configured for it: the entry's `bundler.chainType`, read
	 * from the same GIANO_CHAINS document. A configured `default` or `op-stack` is the answer for both
	 * services. With `auto`, each service checks the GasPriceOracle code through its own RPC:
	 * wallet-api through `rpcUrl`, giano-bundler through `bundler.rpcUrl` when it is set. Set
	 * `chainType` explicitly when the two URLs differ. Unset (the single-chain shorthand, or a chain
	 * with no `bundler` section) means `auto`.
	 */
	chainType?: ChainType | "auto";
	/**
	 * Per-chain policy defaults. Address-valued fields live HERE and only here — the same
	 * address denotes different contracts on different chains, so a chain-agnostic address
	 * allowlist is not expressible (MC-61).
	 */
	policy: {
		maxCallGas?: bigint;
		maxVerificationGas?: bigint;
		maxPreVerificationGas?: bigint;
		maxPaymasterVerificationGas?: bigint;
		maxPaymasterPostOpGas?: bigint;
		/**
		 * The descriptor's cap, else `USEROP_MAX_FEE_PER_GAS`, else the chain's known default
		 * (chain-fee-caps.ts). Unset only for a chain none of them covers; the relay then uses the
		 * fallback, which a production deployment refuses to boot with.
		 */
		maxFeePerGas?: bigint;
		maxPriorityFeePerGas?: bigint;
		/** lowercase; empty = no restriction (`"any"`, or no recorded choice outside production) */
		allowedTargets: string[];
		/** lowercase; empty = no restriction */
		allowedPaymasters: string[];
	};
};

/**
 * For a value the envSchema validation guarantees before its transform runs. Zod runs the
 * transform only on a config with no issues, so this throws only if the validation and the
 * transform disagree — a bug in this file, never an operator error.
 */
function unresolvedConfig(message: string): never {
	throw new Error(
		`config validation passed but the chain list cannot be built: ${message}`,
	);
}

/**
 * Deployment-wide configuration. Everything tenant-specific (RP ID, expected origins,
 * registration mode, admin keys, CORS origins, policy overrides) lives on the tenant
 * rows, written by Giano's platform admins at runtime — see
 * src/services/tenants.ts and specs/DEVELOPER-GUIDE.md §1. The USEROP_* values are defaults a tenant's policy
 * jsonb may override per field.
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
		RUN_MIGRATIONS: z
			.enum(["true", "false"])
			.default("false")
			.transform((v) => v === "true"),

		PLATFORM_CHALLENGE_TTL_SECONDS: z.coerce
			.number()
			.int()
			.positive()
			.default(300),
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
		PLATFORM_RATE_LIMIT_PER_MINUTE: z.coerce
			.number()
			.int()
			.positive()
			.default(60),
		/**
		 * The platform chain read relay (POST /v1/platform/rpc/:chainId), per platform admin session per
		 * minute. Its own budget, apart from PLATFORM_RATE_LIMIT_PER_MINUTE: a console refresh reads the
		 * chain many times over, and sharing would let polling lock a platform admin out of the tenant
		 * routes.
		 */
		PLATFORM_RPC_RATE_LIMIT_PER_MINUTE: z.coerce
			.number()
			.int()
			.positive()
			.default(1200),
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
		TENANT_DELETE_MAX_LEDGER_LAG_BLOCKS: z.coerce
			.number()
			.int()
			.positive()
			.default(50),

		/**
		 * The chains this deployment serves (MC-46): the backend chain document giano-bundler reads
		 * too, one entry per chain — `[{ "chainId": 8453, "name": "Base", "rpcUrl": "…",
		 * "walletApi": { … }, "bundler": { … } }, …]` (packages/contracts/chains.ts).
		 * Mutually exclusive with the single-chain scalar shorthand below: supplying both is a
		 * configuration ERROR, not a merge — silent precedence between two ways of saying the
		 * same thing is how a deployment ends up on a chain nobody chose (§3.4).
		 */
		GIANO_CHAINS: z
			.string()
			.optional()
			.transform((raw, ctx) => {
				if (!raw) return undefined;
				let json: unknown;
				try {
					json = JSON.parse(raw);
				} catch (error) {
					ctx.addIssue({
						code: z.ZodIssueCode.custom,
						message: `not valid JSON: ${(error as Error).message}`,
						fatal: true,
					});
					return z.NEVER;
				}
				// Fatal, so the cross-field checks below never see a list that failed to parse.
				const parsed = z.array(walletApiChainSchema).safeParse(json);
				if (!parsed.success) {
					for (const issue of parsed.error.issues) {
						ctx.addIssue({
							code: z.ZodIssueCode.custom,
							message: `${issue.path.join(".") || "(root)"}: ${issue.message}`,
							fatal: true,
						});
					}
					return z.NEVER;
				}
				return parsed.data;
			}),

		/**
		 * Single-chain shorthand (MC-47, MC-88): the complete configuration for the on-premises
		 * profile, normalised internally into a one-entry chain list. A platform admin serving one
		 * chain never needs to know the multi-chain shape exists.
		 */
		CHAIN_ID: z.coerce.number().int().positive().optional(),
		/**
		 * With GIANO_CHAINS: the giano-bundler serving them, e.g. `http://bundler:4337`. Each chain
		 * submits to `<BUNDLER_BASE_URL>/<chainId>` unless its `walletApi.bundlerUrl` names another.
		 */
		BUNDLER_BASE_URL: z
			.string()
			.url()
			.optional()
			.transform((v) => v?.replace(/\/+$/, "")),
		RPC_URL: z.string().url().optional(),
		BUNDLER_URL: z.string().url().optional(),
		/** Single-chain shorthand only; defaulted from the contracts address registry for CHAIN_ID. */
		ENTRYPOINT_ADDRESS: addressSchema.optional(),
		FACTORY_ADDRESS: addressSchema.optional(),
		/**
		 * The wallet implementation FACTORY_ADDRESS must clone. Needed for a chain outside the
		 * registry (a local chain); otherwise the registry's.
		 */
		IMPLEMENTATION_ADDRESS: addressSchema.optional(),

		CHALLENGE_TTL_SECONDS: z.coerce.number().int().positive().default(300),
		/** Absolute wallet session lifetime: activity never extends it (G5). */
		SESSION_TTL_SECONDS: z.coerce.number().int().positive().default(86400),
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
		PENDING_ADDITION_MAX_OPEN_PER_USER: z.coerce
			.number()
			.int()
			.positive()
			.default(3),
		/**
		 * Member invites one user may hold open or waiting for approval (openspec member-invites).
		 * Counted apart from the level-0 cap above: an invite waits days, a device slot minutes.
		 */
		PENDING_INVITE_MAX_OPEN_PER_USER: z.coerce
			.number()
			.int()
			.positive()
			.default(20),

		/**
		 * UserOp policy caps — deployment defaults, overridable per chain descriptor and per tenant
		 * via policy jsonb. What each one protects: README, "Relay policy".
		 */
		USEROP_MAX_CALL_GAS: z.coerce.bigint().positive().default(5_000_000n),
		USEROP_MAX_VERIFICATION_GAS: z.coerce
			.bigint()
			.positive()
			.default(5_000_000n),
		/** Generous: on OP Stack chains it carries the L1 data fee in L2 gas. */
		USEROP_MAX_PRE_VERIFICATION_GAS: z.coerce
			.bigint()
			.positive()
			.default(10_000_000n),
		USEROP_MAX_PAYMASTER_VERIFICATION_GAS: z.coerce
			.bigint()
			.positive()
			.default(1_000_000n),
		USEROP_MAX_PAYMASTER_POST_OP_GAS: z.coerce
			.bigint()
			.positive()
			.default(1_000_000n),
		/**
		 * Fee caps for every chain without its own descriptor cap. No default, so "unset" can be told
		 * apart: unset, a chain falls back to its known default (src/services/chain-fee-caps.ts).
		 */
		USEROP_MAX_FEE_PER_GAS: optionalPositiveBigint,
		USEROP_MAX_PRIORITY_FEE_PER_GAS: optionalPositiveBigint,
		/** `any`, or comma-separated addresses. Unset is no recorded choice: any target outside production. */
		USEROP_ALLOWED_TARGETS: envAllowlist,
		/** `any`, or comma-separated addresses. Unset is no recorded choice: any paymaster outside production. */
		USEROP_ALLOWED_PAYMASTERS: envAllowlist,

		// ── Gas sponsorship ─────────────────────────────────────────────────────────────
		//
		// The paymaster's own configuration — the fee, the overhead allowance, the penalty rate, the
		// signer set, the pause state and tenant registration — is deliberately NOT here. It is
		// on-chain state, changed through the contract's roles, which is what makes it auditable by
		// a tenant rather than something they have to take Giano's word for.

		/** Deployment-wide master switch. Off means the sponsorship routes 404 and nothing is signed. */
		SPONSORSHIP_ENABLED: z
			.enum(["true", "false"])
			.default("false")
			.transform((v) => v === "true"),
		/** The production sponsorship paymaster. Defaults from the contracts registry for known chains. */
		SPONSORSHIP_PAYMASTER_ADDRESS: addressSchema.optional(),
		/**
		 * Where the signing key lives. `hsm` asks a hardware-backed key service for each signature and
		 * never sees the key; `local` holds it in this process and is refused for a production
		 * deployment, because this key authorises spending against customer funds and an environment
		 * variable is the worst blast radius of the available options. The one exception is a
		 * self-hosted install in a TEE (GIANO_KEY_CUSTODY below).
		 */
		SPONSORSHIP_SIGNER_KIND: z.enum(["hsm", "local"]).default("local"),
		/**
		 * Where this process itself runs, when that changes what a `local` key means. `tee`: wallet-api
		 * runs inside a measured trusted execution environment (a TDX confidential VM, for example), and
		 * the operator creates the key inside that VM and passes it to wallet-api there. The production
		 * refusal of a `local` key then does not apply. Unset (or empty): no such claim, and the refusal
		 * stands. Only GIANO_ENVIRONMENT=reference (a self-hosted install) accepts it: Giano's own
		 * environments keep the refusal.
		 *
		 * wallet-api does not create the key, and cannot check the claim. Only the operator of the TEE
		 * can make it true. Setting it on an ordinary host gives the key no protection at all.
		 */
		GIANO_KEY_CUSTODY: z
			.enum(["tee", ""])
			.optional()
			.transform((v) => (v ? v : undefined)),
		/** The HSM key resource name, or — for `local` only — a 32-byte hex private key. */
		SPONSORSHIP_SIGNER_KEY_REF: z.string().optional(),
		/**
		 * The platform's cap on a single wallet-management operation, in wei.
		 *
		 * Wallet management is sponsored whatever a tenant's allowlist says, so the tenant cannot be
		 * the only thing bounding it — this is the bound on the one spend path a tenant cannot close.
		 * Deliberately tight: adding a passkey is a small, predictable operation. A tenant may lower
		 * this figure for itself and never raise it.
		 */
		SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI: z.coerce
			.bigint()
			.positive()
			.default(2_000_000_000_000_000n),
		/**
		 * The most active sponsorship rules a tenant may have on one chain. A tenant that adds a rule
		 * for every contract it deploys stays under it by giving rules an expiry; one that never
		 * removes rules reaches it and has to clean up, which is what it is for.
		 */
		SPONSORSHIP_MAX_RULES_PER_CHAIN: z.coerce
			.number()
			.int()
			.positive()
			.default(1000),
		/** `validUntil` window. Minutes, not hours: an authorisation commits real money. */
		SPONSORSHIP_VALIDITY_SECONDS: z.coerce
			.number()
			.int()
			.positive()
			.max(1800)
			.default(180),
		/**
		 * Reservation lifetime. Must exceed the validity window, so an operation can never still be
		 * valid on-chain after its reservation has been swept back.
		 */
		SPONSORSHIP_RESERVATION_TTL_SECONDS: z.coerce
			.number()
			.int()
			.positive()
			.default(300),
		/** Per-tenant sponsorship request limit. Its own budget, so pre-flight traffic cannot hammer the signer. */
		SPONSORSHIP_RATE_LIMIT_PER_MINUTE: z.coerce
			.number()
			.int()
			.positive()
			.default(120),
		/**
		 * Stops issuance immediately without a restart — the first response to a suspected key
		 * compromise. `pause()` on the contract is the second, stronger lever, which stops even a
		 * leaked key from being useful.
		 */
		SPONSORSHIP_EMERGENCY_STOP: z
			.enum(["true", "false"])
			.default("false")
			.transform((v) => v === "true"),

		/** Chain watcher: ingests paymaster events, settles reservations, reconciles the ledger. */
		PAYMASTER_WATCHER_ENABLED: z
			.enum(["true", "false"])
			.default("false")
			.transform((v) => v === "true"),
		PAYMASTER_WATCHER_POLL_MS: z.coerce.number().int().positive().default(4000),
		/** How often a standby replica retries the watcher lock, so it takes over once the holder goes away. */
		PAYMASTER_WATCHER_LOCK_RETRY_MS: z.coerce
			.number()
			.int()
			.positive()
			.default(10_000),
		PAYMASTER_WATCHER_CONFIRMATIONS: z.coerce
			.number()
			.int()
			.nonnegative()
			.default(1),
		/** How often the accounting invariant and the deposit drawdown are checked. */
		PAYMASTER_RECONCILE_INTERVAL_MS: z.coerce
			.number()
			.int()
			.positive()
			.default(60_000),
		/** Low-balance alert threshold for tenants that set none of their own, in wei. */
		PAYMASTER_LOW_BALANCE_DEFAULT_WEI: z.coerce
			.bigint()
			.nonnegative()
			.default(10_000_000_000_000_000n),

		/**
		 * Which peers may tell wallet-api the client's address in X-Forwarded-For. Fastify's
		 * trustProxy: a comma-separated list of IPs, CIDRs and the named ranges loopback, linklocal
		 * and uniquelocal. Unset trusts no one, and request.ip is then the address of whatever
		 * connected, which behind the ALB or the wallet UI's nginx is the proxy for every user.
		 *
		 * The proxies' own networks (the VPC CIDR in AWS), not a hop count: a request reaches
		 * wallet-api through one proxy (the ALB) or two (the ALB, then the wallet UI's nginx), so
		 * no single hop count is right for both paths. Never `true`: that trusts every peer, and
		 * any client could then choose its own address by sending the header.
		 */
		TRUST_PROXY: z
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
			}),

		/** Rate limit for ceremony endpoints, requests per minute per tenant + client IP (see TRUST_PROXY). */
		CEREMONY_RATE_LIMIT_PER_MINUTE: z.coerce
			.number()
			.int()
			.positive()
			.default(30),
		/**
		 * Submission rate limit, per tenant per minute (policy-overridable). One window whichever
		 * door an operation arrives through — POST /v1/userops or eth_sendUserOperation on the
		 * bundler relay.
		 */
		USEROP_RATE_LIMIT_PER_MINUTE: z.coerce
			.number()
			.int()
			.positive()
			.default(60),
		/**
		 * The bundler relay's OTHER methods — estimation and receipt polling — per tenant per minute.
		 * Its own budget, because a transaction estimates once or twice and polls for its receipt
		 * many times; sharing the submission window would silently shrink it.
		 */
		BUNDLER_RELAY_RATE_LIMIT_PER_MINUTE: z.coerce
			.number()
			.int()
			.positive()
			.default(600),
		/**
		 * The public receipt lookup (GET /v1/userops/:hash/receipt), per client IP per minute. The
		 * route is unauthenticated and tenant-free, so the IP is the only key. The thin SDK polls it
		 * every 2 s per pending operation and retries after a 429.
		 */
		USEROP_RECEIPT_RATE_LIMIT_PER_MINUTE: z.coerce
			.number()
			.int()
			.positive()
			.default(1200),
		/** The chain RPC read relay (POST /v1/rpc), per tenant per minute — every wallet page load reads through it. */
		RPC_RELAY_RATE_LIMIT_PER_MINUTE: z.coerce
			.number()
			.int()
			.positive()
			.default(3000),
		/** The widest eth_getLogs range the tenant RPC read relay forwards. The Origin check is spoofable, so this bounds what one request can cost. */
		RPC_RELAY_MAX_LOG_BLOCKS: z.coerce.number().int().positive().default(10000),
		/**
		 * The longest one call to the bundler or a chain's node may take, headers and body together
		 * (G37). A call past it is aborted and answered with a defined error, so a slow or hanging
		 * upstream cannot hold wallet-api's connections for minutes. Also the viem public client's timeout.
		 */
		UPSTREAM_TIMEOUT_MS: z.coerce.number().int().positive().default(10_000),
		/**
		 * The longest one eth_sendUserOperation to the bundler may take (G37). Longer than
		 * UPSTREAM_TIMEOUT_MS on purpose: giano-bundler holds a send until an executor lane is free,
		 * and a lane stays busy until its transaction is mined. The default is above the bundler's
		 * own stuck-lane bound (`laneStuckAfterSeconds`, 270 s with its defaults), so a send is cut
		 * off only when a lane is stuck. A send past it is recorded as unknown, never as failed.
		 */
		UPSTREAM_SEND_TIMEOUT_MS: z.coerce
			.number()
			.int()
			.positive()
			.default(300_000),
		/**
		 * The largest response body wallet-api accepts from the bundler or a chain's node, in bytes
		 * (G37). A larger body is cancelled while it is read, never held in memory whole. 10 MiB
		 * leaves room for a full block or a bounded eth_getLogs range.
		 */
		UPSTREAM_MAX_RESPONSE_BYTES: z.coerce
			.number()
			.int()
			.positive()
			.default(10 * 1024 * 1024),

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
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["SESSION_IDLE_TIMEOUT_SECONDS"],
				message: `must not exceed SESSION_TTL_SECONDS (${env.SESSION_TTL_SECONDS})`,
			});
		}

		try {
			resolveEnvironment(env.GIANO_ENVIRONMENT, referenceConsole(env));
		} catch (error) {
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["GIANO_ENVIRONMENT"],
				message: (error as Error).message,
			});
		}

		// GET /metrics exposes tenant slugs, signer key ids and refusal counters. Without a token it
		// is open to anyone who can reach the port, so only a development deployment may omit it.
		// Gated on the deployment class, like the signer-kind check below, not on NODE_ENV.
		if (
			env.METRICS_BEARER_TOKEN === undefined &&
			env.GIANO_DEPLOYMENT_CLASS !== "development"
		) {
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["METRICS_BEARER_TOKEN"],
				message: `required when GIANO_DEPLOYMENT_CLASS=${env.GIANO_DEPLOYMENT_CLASS}: without it GET /metrics is open to anyone who can reach wallet-api`,
			});
		}

		const scalarsPresent =
			env.CHAIN_ID !== undefined ||
			env.RPC_URL !== undefined ||
			env.BUNDLER_URL !== undefined;

		if (env.GIANO_CHAINS && scalarsPresent) {
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["GIANO_CHAINS"],
				message:
					"GIANO_CHAINS and the CHAIN_ID/RPC_URL/BUNDLER_URL shorthand are mutually exclusive — supply one, not both. " +
					"Silent precedence between two ways of saying the same thing is how a deployment ends up on a chain nobody chose.",
			});
			return;
		}
		if (!env.GIANO_CHAINS && !scalarsPresent) {
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["GIANO_CHAINS"],
				message:
					"either GIANO_CHAINS (a JSON list of chains) or CHAIN_ID + RPC_URL + BUNDLER_URL must be set",
			});
			return;
		}

		if (!env.GIANO_CHAINS && env.BUNDLER_BASE_URL !== undefined) {
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["BUNDLER_BASE_URL"],
				message:
					"BUNDLER_BASE_URL goes with GIANO_CHAINS — the single-chain shorthand names its bundler with BUNDLER_URL",
			});
		}

		if (env.GIANO_CHAINS) {
			// Address-valued scalars cannot be chain-agnostic (MC-61): in multi-chain mode they
			// belong inside each descriptor, never as deployment-wide environment variables.
			for (const [key, present] of [
				["ENTRYPOINT_ADDRESS", env.ENTRYPOINT_ADDRESS !== undefined],
				["FACTORY_ADDRESS", env.FACTORY_ADDRESS !== undefined],
				["IMPLEMENTATION_ADDRESS", env.IMPLEMENTATION_ADDRESS !== undefined],
				[
					"SPONSORSHIP_PAYMASTER_ADDRESS",
					env.SPONSORSHIP_PAYMASTER_ADDRESS !== undefined,
				],
				["USEROP_ALLOWED_TARGETS", env.USEROP_ALLOWED_TARGETS !== undefined],
				[
					"USEROP_ALLOWED_PAYMASTERS",
					env.USEROP_ALLOWED_PAYMASTERS !== undefined,
				],
			] as const) {
				if (present) {
					ctx.addIssue({
						code: z.ZodIssueCode.custom,
						path: [key],
						message: `${key} is single-chain shorthand — with GIANO_CHAINS, set the equivalent field inside each chain descriptor`,
					});
				}
			}

			const { errors } = validateChainList(env.GIANO_CHAINS);
			for (const message of errors) {
				ctx.addIssue({
					code: z.ZodIssueCode.custom,
					path: ["GIANO_CHAINS"],
					message,
				});
			}
			for (const descriptor of env.GIANO_CHAINS) {
				const registry = gianoAddresses[descriptor.chainId];
				if (!descriptor.entryPoint && !registry) {
					ctx.addIssue({
						code: z.ZodIssueCode.custom,
						path: ["GIANO_CHAINS"],
						message: `chain ${descriptor.chainId}: entryPoint required — the chain is not in the giano-contracts address registry`,
					});
				}
				if (!descriptor.walletApi.factory && !registry) {
					ctx.addIssue({
						code: z.ZodIssueCode.custom,
						path: ["GIANO_CHAINS"],
						message: `chain ${descriptor.chainId}: walletApi.factory required — the chain is not in the giano-contracts address registry`,
					});
				}
				if (!descriptor.walletApi.bundlerUrl) {
					if (descriptor.bundler?.enabled === false) {
						ctx.addIssue({
							code: z.ZodIssueCode.custom,
							path: ["GIANO_CHAINS"],
							message: `chain ${descriptor.chainId}: bundler.enabled is false, so walletApi.bundlerUrl must name the bundler that serves it`,
						});
					} else if (!env.BUNDLER_BASE_URL) {
						ctx.addIssue({
							code: z.ZodIssueCode.custom,
							path: ["BUNDLER_BASE_URL"],
							message: `required: chain ${descriptor.chainId} names no walletApi.bundlerUrl`,
						});
					}
				}
			}
		} else {
			if (env.CHAIN_ID === undefined || !env.RPC_URL || !env.BUNDLER_URL) {
				ctx.addIssue({
					code: z.ZodIssueCode.custom,
					path: ["CHAIN_ID"],
					message:
						"the single-chain shorthand needs all of CHAIN_ID, RPC_URL and BUNDLER_URL",
				});
				return;
			}
			const deployment = gianoAddresses[env.CHAIN_ID];
			if (!env.ENTRYPOINT_ADDRESS && !deployment) {
				ctx.addIssue({
					code: z.ZodIssueCode.custom,
					path: ["ENTRYPOINT_ADDRESS"],
					message: `required: chain ${env.CHAIN_ID} is not in the giano-contracts address registry`,
				});
			}
			if (!env.FACTORY_ADDRESS && !deployment) {
				ctx.addIssue({
					code: z.ZodIssueCode.custom,
					path: ["FACTORY_ADDRESS"],
					message: `required: chain ${env.CHAIN_ID} is not in the giano-contracts address registry`,
				});
			}
		}

		// A production relay policy is decided, not defaulted (G6). Each served chain must state both
		// allowlists — `"any"` is a valid statement — so that a tenant with no entry of its own for the
		// chain inherits a recorded choice; and each must get its fee caps from somewhere that knows the
		// chain, not from the chain-agnostic fallback, which never fires on an L2. Tenant rows are
		// deliberately not checked here: they are runtime data, the service boots with none, and one bad
		// row must not stop every tenant's relay (it fails closed on its own: the `tenant-policy` rule).
		if (env.GIANO_DEPLOYMENT_CLASS === "production") {
			const served: { chainId: number; policy: ChainPolicy | undefined }[] =
				env.GIANO_CHAINS
					? env.GIANO_CHAINS.map((d) => ({
							chainId: d.chainId,
							policy: d.walletApi.policy,
						}))
					: env.CHAIN_ID !== undefined
						? [
								{
									chainId: env.CHAIN_ID,
									policy: {
										allowedTargets: env.USEROP_ALLOWED_TARGETS,
										allowedPaymasters: env.USEROP_ALLOWED_PAYMASTERS,
									},
								},
							]
						: [];
			const where = env.GIANO_CHAINS
				? (field: string) => `walletApi.policy.${field} in GIANO_CHAINS`
				: (field: string) =>
						field === "allowedTargets"
							? "USEROP_ALLOWED_TARGETS"
							: "USEROP_ALLOWED_PAYMASTERS";
			for (const { chainId, policy } of served) {
				for (const field of ["allowedTargets", "allowedPaymasters"] as const) {
					if (policy?.[field] === undefined) {
						ctx.addIssue({
							code: z.ZodIssueCode.custom,
							path: [env.GIANO_CHAINS ? "GIANO_CHAINS" : where(field)],
							message: `chain ${chainId}: ${where(field)} must be stated when GIANO_DEPLOYMENT_CLASS=production — "any", or the addresses allowed`,
						});
					}
				}
				const known = KNOWN_CHAIN_FEE_CAPS[chainId];
				for (const [field, envValue, envName] of [
					[
						"maxFeePerGas",
						env.USEROP_MAX_FEE_PER_GAS,
						"USEROP_MAX_FEE_PER_GAS",
					],
					[
						"maxPriorityFeePerGas",
						env.USEROP_MAX_PRIORITY_FEE_PER_GAS,
						"USEROP_MAX_PRIORITY_FEE_PER_GAS",
					],
				] as const) {
					if (!policy?.[field] && envValue === undefined && !known) {
						ctx.addIssue({
							code: z.ZodIssueCode.custom,
							path: [env.GIANO_CHAINS ? "GIANO_CHAINS" : envName],
							message: `chain ${chainId}: no ${field} cap is known for this chain — set walletApi.policy.${field} for it, or ${envName}, when GIANO_DEPLOYMENT_CLASS=production`,
						});
					}
				}
			}
		}

		if (
			env.TENANT_DELETE_MAX_LEDGER_LAG_BLOCKS <=
			env.PAYMASTER_WATCHER_CONFIRMATIONS
		) {
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["TENANT_DELETE_MAX_LEDGER_LAG_BLOCKS"],
				message:
					`must exceed PAYMASTER_WATCHER_CONFIRMATIONS (${env.PAYMASTER_WATCHER_CONFIRMATIONS}) — the watcher trails the ` +
					"head by that many blocks on purpose, so a smaller threshold would refuse every delete",
			});
		}

		// GIANO_KEY_CUSTODY=tee is for a self-hosted install only: the operator creates the key inside
		// a measured TEE and passes it to this process there. Refused elsewhere even with sponsorship
		// off, so the value cannot sit unnoticed in one of Giano's own environments.
		if (
			env.GIANO_KEY_CUSTODY === "tee" &&
			env.GIANO_ENVIRONMENT !== "reference"
		) {
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["GIANO_KEY_CUSTODY"],
				message:
					"applies only to GIANO_ENVIRONMENT=reference (a self-hosted install); Giano's own environments keep the production rule",
			});
		}
		if (env.SPONSORSHIP_ENABLED) {
			const anyPaymaster = env.GIANO_CHAINS
				? env.GIANO_CHAINS.some(
						(d) =>
							d.sponsorshipPaymaster ??
							gianoAddresses[d.chainId]?.sponsorshipPaymaster,
					)
				: Boolean(
						env.SPONSORSHIP_PAYMASTER_ADDRESS ??
							(env.CHAIN_ID !== undefined &&
								gianoAddresses[env.CHAIN_ID]?.sponsorshipPaymaster),
					);
			if (!anyPaymaster) {
				ctx.addIssue({
					code: z.ZodIssueCode.custom,
					path: ["SPONSORSHIP_PAYMASTER_ADDRESS"],
					message:
						"SPONSORSHIP_ENABLED=true but no configured chain resolves a sponsorship paymaster (sponsorshipPaymaster in GIANO_CHAINS, or the contracts registry)",
				});
			}
			if (!env.SPONSORSHIP_SIGNER_KEY_REF) {
				ctx.addIssue({
					code: z.ZodIssueCode.custom,
					path: ["SPONSORSHIP_SIGNER_KEY_REF"],
					message: "required when SPONSORSHIP_ENABLED=true",
				});
			}
			// The key that authorises spending customer funds must not sit in this process where the
			// funds are real, and refusing to boot is the only enforcement that cannot be forgotten.
			//
			// Gated on the deployment's class rather than on NODE_ENV: development and testnet may hold
			// the key locally (on testnet the balances are worthless, and it is what lets the demo stack
			// provision itself without a credential), and both of those can run as a production build.
			//
			// GIANO_KEY_CUSTODY=tee is the one exception, for a self-hosted install only (checked above,
			// whether or not sponsorship is on).
			if (
				env.SPONSORSHIP_SIGNER_KIND === "local" &&
				env.GIANO_DEPLOYMENT_CLASS === "production" &&
				env.GIANO_KEY_CUSTODY !== "tee"
			) {
				ctx.addIssue({
					code: z.ZodIssueCode.custom,
					path: ["SPONSORSHIP_SIGNER_KIND"],
					message:
						'must be "hsm" when GIANO_DEPLOYMENT_CLASS=production — a local key authorising spend against ' +
						"customer funds has the worst blast radius of the available options " +
						"(a self-hosted install in a TEE may set GIANO_KEY_CUSTODY=tee)",
				});
			}
			if (
				env.SPONSORSHIP_SIGNER_KIND === "local" &&
				!/^0x[0-9a-fA-F]{64}$/.test(env.SPONSORSHIP_SIGNER_KEY_REF ?? "")
			) {
				ctx.addIssue({
					code: z.ZodIssueCode.custom,
					path: ["SPONSORSHIP_SIGNER_KEY_REF"],
					message:
						"must be a 32-byte hex private key when SPONSORSHIP_SIGNER_KIND=local",
				});
			}
			if (
				env.SPONSORSHIP_RESERVATION_TTL_SECONDS <=
				env.SPONSORSHIP_VALIDITY_SECONDS
			) {
				ctx.addIssue({
					code: z.ZodIssueCode.custom,
					path: ["SPONSORSHIP_RESERVATION_TTL_SECONDS"],
					message:
						`must exceed SPONSORSHIP_VALIDITY_SECONDS (${env.SPONSORSHIP_VALIDITY_SECONDS}) — otherwise a reservation ` +
						"can be swept back while its authorisation is still valid on-chain, and the balance it was protecting " +
						"gets spent twice",
				});
			}
		}
	})
	.transform((env) => {
		const big = (value: string | undefined) =>
			value ? BigInt(value) : undefined;
		// `"any"`, an empty list and (outside production) no statement at all resolve to "no restriction".
		const allowlist = (value: ChainPolicy["allowedTargets"]) =>
			value === undefined || value === "any"
				? []
				: value.map((a) => a.toLowerCase());
		const resolvePolicy = (
			chainId: number,
			policy: ChainPolicy | undefined,
		): ResolvedChain["policy"] => ({
			maxCallGas: big(policy?.maxCallGas),
			maxVerificationGas: big(policy?.maxVerificationGas),
			maxPreVerificationGas: big(policy?.maxPreVerificationGas),
			maxPaymasterVerificationGas: big(policy?.maxPaymasterVerificationGas),
			maxPaymasterPostOpGas: big(policy?.maxPaymasterPostOpGas),
			// descriptor > env when set > the chain's known default (chain-fee-caps.ts, design D2)
			maxFeePerGas:
				big(policy?.maxFeePerGas) ??
				env.USEROP_MAX_FEE_PER_GAS ??
				KNOWN_CHAIN_FEE_CAPS[chainId]?.maxFeePerGas,
			maxPriorityFeePerGas:
				big(policy?.maxPriorityFeePerGas) ??
				env.USEROP_MAX_PRIORITY_FEE_PER_GAS ??
				KNOWN_CHAIN_FEE_CAPS[chainId]?.maxPriorityFeePerGas,
			allowedTargets: allowlist(policy?.allowedTargets),
			allowedPaymasters: allowlist(policy?.allowedPaymasters),
		});

		// The single-chain shorthand as one chain. The validation above guarantees every field it reads.
		const singleChain = (): ResolvedChain => {
			const { CHAIN_ID, RPC_URL, BUNDLER_URL } = env;
			if (
				CHAIN_ID === undefined ||
				RPC_URL === undefined ||
				BUNDLER_URL === undefined
			) {
				return unresolvedConfig(
					"the single-chain shorthand needs all of CHAIN_ID, RPC_URL and BUNDLER_URL",
				);
			}
			const deployment = gianoAddresses[CHAIN_ID];
			return {
				chainId: CHAIN_ID,
				name: defaultChainName(CHAIN_ID),
				rpcUrl: RPC_URL,
				bundlerUrl: BUNDLER_URL,
				entryPoint: (env.ENTRYPOINT_ADDRESS ??
					deployment?.entryPoint ??
					unresolvedConfig(
						`chain ${CHAIN_ID} has no entryPoint`,
					)) as `0x${string}`,
				factory: (env.FACTORY_ADDRESS ??
					deployment?.factory ??
					unresolvedConfig(
						`chain ${CHAIN_ID} has no factory`,
					)) as `0x${string}`,
				implementation: (env.IMPLEMENTATION_ADDRESS ??
					(env.FACTORY_ADDRESS ? undefined : deployment?.implementation)) as
					| `0x${string}`
					| undefined,
				sponsorshipPaymaster: (env.SPONSORSHIP_PAYMASTER_ADDRESS ??
					deployment?.sponsorshipPaymaster) as `0x${string}` | undefined,
				sponsorshipPaymasterDeployBlock: registryDeployBlock(
					env.SPONSORSHIP_PAYMASTER_ADDRESS as `0x${string}` | undefined,
					deployment,
				),
				policy: resolvePolicy(CHAIN_ID, {
					allowedTargets: env.USEROP_ALLOWED_TARGETS,
					allowedPaymasters: env.USEROP_ALLOWED_PAYMASTERS,
				}),
			};
		};

		// Single-chain scalars normalise into a one-entry list (MC-132): single-chain is the
		// degenerate case of N, not a separate mode.
		const CHAINS: ResolvedChain[] = env.GIANO_CHAINS
			? env.GIANO_CHAINS.map((descriptor) => {
					const registry = gianoAddresses[descriptor.chainId];
					const { walletApi } = descriptor;
					return {
						chainId: descriptor.chainId,
						name: descriptor.name,
						rpcUrl: descriptor.rpcUrl,
						bundlerUrl:
							walletApi.bundlerUrl ??
							`${env.BUNDLER_BASE_URL}/${descriptor.chainId}`,
						entryPoint: (descriptor.entryPoint ??
							registry?.entryPoint ??
							unresolvedConfig(
								`chain ${descriptor.chainId} has no entryPoint`,
							)) as `0x${string}`,
						factory: (walletApi.factory ??
							registry?.factory ??
							unresolvedConfig(
								`chain ${descriptor.chainId} has no factory`,
							)) as `0x${string}`,
						// The registry's implementation pairs with the registry's factory only. A custom
						// factory without an explicit implementation is checked against the one it reports.
						implementation: (walletApi.implementation ??
							(walletApi.factory ? undefined : registry?.implementation)) as
							| `0x${string}`
							| undefined,
						sponsorshipPaymaster: (descriptor.sponsorshipPaymaster ??
							registry?.sponsorshipPaymaster) as `0x${string}` | undefined,
						sponsorshipPaymasterDeployBlock: registryDeployBlock(
							descriptor.sponsorshipPaymaster,
							registry,
						),
						chainType: bundlerChainType(descriptor.bundler),
						policy: resolvePolicy(descriptor.chainId, walletApi.policy),
					};
				})
			: [singleChain()];

		return {
			...env,
			CHAINS,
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

/**
 * The registry's deployment block for its sponsorship paymaster, when the chain uses that paymaster:
 * `configured` is unset, or names the same address. Undefined otherwise. The rule is
 * `proxyDeployBlock`'s: a block that belongs to another proxy would start the log walk past that
 * proxy's upgrades.
 */
function registryDeployBlock(
	configured: `0x${string}` | undefined,
	registry: GianoDeployment | undefined,
): bigint | undefined {
	return proxyDeployBlock(configured ?? registry?.sponsorshipPaymaster, {
		address: registry?.sponsorshipPaymaster,
		blockNumber: registry?.sponsorshipPaymasterDeployBlock,
	});
}

/**
 * The entry's `bundler.chainType`, for wallet-api's gasless check. wallet-api holds the bundler's
 * section as-is, unvalidated: giano-bundler validates it strictly and refuses to boot on a bad value,
 * so a value wallet-api cannot read is left to `auto` rather than refused here. With
 * `bundler.enabled: false`, giano-bundler does not serve the chain and never checks the value, so it
 * is not trusted either: wallet-api detects the type.
 */
function bundlerChainType(
	section: Record<string, unknown> | undefined,
): ChainType | "auto" {
	if (section?.enabled === false) return "auto";
	const parsed = bundlerChainSectionSchema.shape.chainType.safeParse(
		section?.chainType,
	);
	return parsed.success ? parsed.data : "auto";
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
