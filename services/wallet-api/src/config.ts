import { isIP } from "node:net";
import {
	bundlerChainSectionSchema,
	type ChainPolicy,
	type ChainType,
	defaultChainName,
	type GianoDeployment,
	gianoAddresses,
	PAYMASTER_MIN_POST_OP_GAS_LIMIT,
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
import {
	CHAIN_CAP_FIELDS,
	CHAIN_LIST_FIELDS,
	CHAIN_POLICY_ENV,
	type ChainPolicyOverrides,
} from "./services/chain-policy.js";
import { KMS_KEY_ARN_FORMAT } from "./services/kms-key-arn.js";
import {
	parseSignerKeyRef,
	SIGNER_KEY_REF_FORMATS,
} from "./services/signer-key-ref.js";

/**
 * The largest SPONSORSHIP_VALIDITY_SECONDS any replica may run with. The platform signer view adds it
 * to a switch time, so the previous signer is not removed while an authorisation it signed is valid.
 */
export const SPONSORSHIP_VALIDITY_SECONDS_MAX = 1800;

/**
 * The read relay's per-client window when TRUST_PROXY is set and
 * RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE is not.
 *
 * Sized from what the published wallet reads through the relay (wallet-core, wallet-kit; no
 * batching, so one read is one request, and an idle wallet tab reads nothing). One transaction is
 * 8 reads plus 2 per token on its review screen: 10 for a token transfer, 28 for a batch of ten
 * tokens. A new wallet polls eth_getCode every 4 seconds while it deploys, about 37 reads in two
 * minutes. The management view reads (2 + owners) per chain at once: 60 for five chains with ten
 * owners. The busiest honest minute is about 170 reads (a ten-token batch every 10 seconds, or a
 * passkey added on five chains).
 *
 * 600 is three and a half times that for a single user, and about ten users sending a transaction
 * every 10 seconds from one address (an office, a carrier NAT). The wallet does not retry this
 * refusal and shows it as a lost session, so the default errs high. It is a fifth of the tenant's
 * default 3000: spending the tenant's budget takes five addresses, where it took one.
 */
export const RPC_RELAY_PER_IP_DEFAULT = 600;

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
 * An optional per-minute limit; an empty string counts as unset (a compose file passes
 * `${VAR:-}`), and 0 turns the window off.
 */
const optionalLimit = z.preprocess(
	(value) => (value === "" ? undefined : value),
	z.coerce.number().int().nonnegative().optional(),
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
	 * What the deployment's configuration sets for this chain's relay policy: the descriptor's
	 * `walletApi.policy`, else a `USEROP_*` env var, field by field, each with its source. Every field
	 * it sets overrides the chain's stored policy (services/chain-policy.ts, design D2). Address-valued
	 * fields exist per chain only — the same address denotes different contracts on different chains
	 * (MC-61).
	 */
	policy: ChainPolicyOverrides;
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
 * src/services/tenants.ts and specs/DEVELOPER-GUIDE.md §1. The USEROP_* values, when set, override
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
		 * Single-chain shorthand (MC-47, MC-88): the complete configuration for the self-hosted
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
		/**
		 * The bearer token giano-bundler asks for when its own BUNDLER_AUTH_TOKEN is set: the same
		 * value, sent with every call to every chain's bundler (so also to a bundler a chain's
		 * `walletApi.bundlerUrl` names). Unset or empty sends no Authorization header. The rules are
		 * the bundler's: at least 32 characters, printable ASCII without spaces, as the value travels
		 * in a header. The message never quotes the value.
		 */
		BUNDLER_AUTH_TOKEN: z
			.string()
			.optional()
			.transform((v) => (v ? v : undefined))
			.refine(
				(v) => v === undefined || v.length >= 32,
				"must be at least 32 characters, and the same value as the bundler's BUNDLER_AUTH_TOKEN",
			)
			.refine(
				(v) => v === undefined || /^[\x21-\x7e]+$/.test(v),
				"must be printable ASCII without spaces (it is sent in an Authorization header)",
			),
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
		 * Relay Policy overrides. Each chain's Relay Policy lives in the database and is edited in the
		 * console (services/chain-policy.ts); a variable set here overrides that field on every chain
		 * whose GIANO_CHAINS descriptor does not set it. No defaults: an unset variable overrides
		 * nothing. What each cap protects: README, "Relay policy".
		 */
		USEROP_MAX_CALL_GAS: optionalPositiveBigint,
		USEROP_MAX_VERIFICATION_GAS: optionalPositiveBigint,
		USEROP_MAX_PRE_VERIFICATION_GAS: optionalPositiveBigint,
		USEROP_MAX_PAYMASTER_VERIFICATION_GAS: optionalPositiveBigint,
		// At least the paymaster's post-op minimum: a lower cap refuses every sponsored operation.
		USEROP_MAX_PAYMASTER_POST_OP_GAS: z.preprocess(
			(value) => (value === "" ? undefined : value),
			z.coerce
				.bigint()
				.min(
					PAYMASTER_MIN_POST_OP_GAS_LIMIT,
					`must be at least ${PAYMASTER_MIN_POST_OP_GAS_LIMIT}: the paymaster requires that much post-op gas, so a lower cap refuses every sponsored operation`,
				)
				.optional(),
		),
		USEROP_MAX_FEE_PER_GAS: optionalPositiveBigint,
		USEROP_MAX_PRIORITY_FEE_PER_GAS: optionalPositiveBigint,
		/** Single-chain shorthand only: `any`, or comma-separated addresses. Overrides the stored allowlist. */
		USEROP_ALLOWED_TARGETS: envAllowlist,
		/** Single-chain shorthand only: `any`, or comma-separated addresses. Overrides the stored allowlist. */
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
		/**
		 * The environment's sponsorship signer. The format of the value gives its kind (openspec
		 * sponsorship-signer-self-hosted, design D2):
		 *
		 * `hsm`: the ARN of an AWS KMS `ECC_SECG_P256K1` key
		 * (`arn:<partition>:kms:<region>:<account>:key/<key id>`). KMS (a hardware-backed key service)
		 * makes each signature, and this process never sees the key. A key ARN, never an alias ARN: the
		 * key's address is cached for the life of the process, and an alias can be moved to another key
		 * while it runs. The region comes from the ARN, and the credentials from the runtime role (the ECS
		 * task role), never from static keys.
		 *
		 * `local`: a 32-byte hex private key, held in this process and never stored in the database. It is
		 * refused for a production deployment, because this key authorises spending against customer funds
		 * and an environment variable is the worst blast radius of the available options. The one exception
		 * is a self-hosted install in a TEE (GIANO_KEY_CUSTODY above).
		 *
		 * Unset or empty: outside a TEE, wallet-api starts and refuses sponsorship until a platform admin
		 * sets a key in the console, or this variable is set and wallet-api restarts. In a TEE it refuses to
		 * start.
		 *
		 * The active signer can be stored in the database (openspec hsm-signing-keys, design D3). This
		 * variable names the signer while none is stored; once a platform admin switches it, the stored
		 * signer decides, and a changed variable only logs a warning. A stored local signer still takes its
		 * key from here. In a TEE (GIANO_KEY_CUSTODY=tee), each replica always signs with the signer this
		 * variable names (openspec sponsorship-signer-self-hosted, design D1).
		 */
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
			.max(SPONSORSHIP_VALIDITY_SECONDS_MAX)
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
		 * How far above the chain's live fees a sponsored operation's fees may be, in percent
		 * (fee-sanity.ts): `maxFeePerGas` up to this share of the latest base fee plus the priority
		 * fee bound, `maxPriorityFeePerGas` up to this share of the node's suggestion. The relay's
		 * static fee caps still apply, and are far above normal fees on purpose; this is what stops
		 * a session holder from having a fee at those caps signed and collecting the difference as
		 * the operation's own bundler.
		 *
		 * 500 does not refuse an honest wallet. The published wallets price as viem does (1.2 × base
		 * fee + the suggested tip), read through wallet-api's relay from the same node, just before
		 * they ask for sponsorship. They differ from this service's reading only by time: a reading
		 * here is at most 5 seconds old, and Ethereum's base fee moves at most 12.5% a block. At 500
		 * the wallet's fee still passes after the base fee has fallen to a quarter of what the wallet
		 * saw, and its tip passes at five times the suggestion read here.
		 */
		SPONSORSHIP_FEE_MARGIN_PERCENT: z.coerce
			.number()
			.int()
			.min(100)
			.default(500),
		/**
		 * A priority fee up to this many wei passes whatever the node suggests. On a chain whose
		 * tips are near zero (OP Stack), the suggestion moves between 0 and a few thousand wei from
		 * one read to the next, and five times 0 is 0: without a floor a wallet that read a non-zero
		 * suggestion a moment earlier, or from another provider, would be refused.
		 *
		 * 1,000,000 wei is 0.001 gwei. At that priority fee an operation at every gas cap (about 22
		 * million gas) pays its bundler 0.000022 ETH, so the floor is worth nothing to take. Raise it
		 * for a chain where wallets read fees from a provider whose suggestions are higher than this
		 * node's. Not applied on a chain whose node reports no charge at all (base fee 0 and suggested
		 * tip 0): there every wei of a fee would be the bundler's.
		 */
		SPONSORSHIP_MIN_PRIORITY_FEE_CAP_WEI: z.coerce
			.bigint()
			.nonnegative()
			.default(1_000_000n),
		/**
		 * The margin over what an operation of its size needs as preVerificationGas, in percent; 0
		 * turns the bound off. The EntryPoint pays preVerificationGas in full to whoever bundles the
		 * operation, and the relay's static cap (10,000,000) is sized for OP Stack, where it also
		 * carries the L1 data fee. So this bound applies only on a chain that is not OP Stack. There
		 * the figure is a function of the operation's size (fee-sanity.ts): about 123,000 for a token
		 * transfer, counted with every byte non-zero and a 2048-byte signature, where giano-bundler
		 * asks about 77,000. 200 makes the bound three times what giano-bundler asks, which leaves
		 * room for a bundler with other overheads. Set 0 for a chain
		 * of type `default` that still has an L1 data fee and a bundler that prices it into
		 * preVerificationGas (an Arbitrum chain behind a third-party bundler).
		 */
		SPONSORSHIP_PVG_MARGIN_PERCENT: z.coerce
			.number()
			.int()
			.nonnegative()
			.refine((value) => value === 0 || value >= 110, {
				message:
					"must be 0 (off) or at least 110: giano-bundler answers 110% of its own figure",
			})
			.default(200),
		/**
		 * Each user's share of SPONSORSHIP_RATE_LIMIT_PER_MINUTE, per tenant and user per minute; 0
		 * turns it off. Every user of a tenant shares the tenant's window, so without this one session
		 * could spend it and every other user would be refused.
		 *
		 * The default is sized from what the published wallet sends (wallet-core, wallet-kit; neither
		 * retries a paymaster call). One transaction or batch is 3 calls: a stub for the review screen,
		 * then a stub and the data call in viem's prepareUserOperation. "Try again" on a refused review
		 * is 1 more stub. Adding a passkey on C chains is 1 + 3C (16 on five chains). A user sending a
		 * transaction every 10 seconds, each with a review and a passkey prompt, makes 18 a minute.
		 * 40 is twice that, and a third of the tenant's default 120.
		 */
		SPONSORSHIP_RATE_LIMIT_PER_USER_PER_MINUTE: z.coerce
			.number()
			.int()
			.nonnegative()
			.default(40),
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
		 * connected, which behind the ALB or wallet-web's nginx is the proxy for every user.
		 *
		 * The proxies' own networks (the VPC CIDR in AWS), not a hop count: a request reaches
		 * wallet-api through one proxy (the ALB) or two (the ALB, then wallet-web's nginx), so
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
		 * Each user's share of the submission window above, per tenant and user per minute; 0 turns it
		 * off. One window whichever door the operation arrives through, like the tenant's.
		 *
		 * The default is sized from what the published wallet sends: one submission for a transaction
		 * or a batch of up to 10 calls, one per chain for an owner change, and no automatic resend. A
		 * user sending a transaction every 10 seconds makes 6 a minute; an owner change on five chains
		 * is 5. 20 is three times that, and a third of the tenant's default 60. A tenant policy that
		 * lowers the tenant's window below this one makes the tenant's window the only one that refuses.
		 */
		USEROP_RATE_LIMIT_PER_USER_PER_MINUTE: z.coerce
			.number()
			.int()
			.nonnegative()
			.default(20),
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
		 * route is unauthenticated and tenant-free, so the IP is the only key. The connector polls it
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
		/**
		 * Each client's share of RPC_RELAY_RATE_LIMIT_PER_MINUTE, per tenant and client address per
		 * minute (an IPv6 client is counted by its /64). The relay needs no session and takes the
		 * tenant from the Origin header, so without this one client could spend a tenant's whole
		 * read budget.
		 *
		 * Unset, the window applies only when TRUST_PROXY is set (default
		 * `RPC_RELAY_PER_IP_DEFAULT`): without TRUST_PROXY, request.ip behind a proxy is the proxy
		 * for every user, and a per-address window would be one small budget for the whole tenant.
		 * Set it explicitly to turn the window on without TRUST_PROXY (wallet-api reached directly),
		 * or to 0 to turn it off.
		 */
		RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE: optionalLimit,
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
			const signerKey = parseSignerKeyRef(env.SPONSORSHIP_SIGNER_KEY_REF);
			// Outside a TEE, the key can be set later in the console: wallet-api starts with sponsorship
			// unavailable (openspec sponsorship-signer-self-hosted, design D3). In a TEE only the environment
			// can give the key.
			if (!signerKey && env.GIANO_KEY_CUSTODY === "tee") {
				ctx.addIssue({
					code: z.ZodIssueCode.custom,
					path: ["SPONSORSHIP_SIGNER_KEY_REF"],
					message:
						"required when SPONSORSHIP_ENABLED=true and GIANO_KEY_CUSTODY=tee: in a TEE, only the environment can give the key",
				});
			}
			if (signerKey === "invalid") {
				// Not echoed: a mistaken value could be a private key.
				ctx.addIssue({
					code: z.ZodIssueCode.custom,
					path: ["SPONSORSHIP_SIGNER_KEY_REF"],
					message:
						`must be ${SIGNER_KEY_REF_FORMATS}. ` +
						"An alias ARN is refused: a rotation changes the key ARN and never moves an alias",
				});
			} else if (
				// The key that authorises spending customer funds must not sit in this process where the
				// funds are real, and refusing to boot is the only enforcement that cannot be forgotten.
				//
				// Gated on the deployment's class rather than on NODE_ENV: development and testnet may hold
				// the key locally (on testnet the balances are worthless, and it is what lets the demo stack
				// provision itself without a credential), and both of those can run as a production build.
				//
				// GIANO_KEY_CUSTODY=tee is the one exception, for a self-hosted install only (checked above,
				// whether or not sponsorship is on).
				signerKey?.kind === "local" &&
				env.GIANO_DEPLOYMENT_CLASS === "production" &&
				env.GIANO_KEY_CUSTODY !== "tee"
			) {
				ctx.addIssue({
					code: z.ZodIssueCode.custom,
					path: ["SPONSORSHIP_SIGNER_KEY_REF"],
					message:
						`must be a KMS key ARN (${KMS_KEY_ARN_FORMAT}) when GIANO_DEPLOYMENT_CLASS=production — a local key ` +
						"authorising spend against customer funds has the worst blast radius of the available options " +
						"(a self-hosted install in a TEE may set GIANO_KEY_CUSTODY=tee)",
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
		// Field by field: the descriptor's `walletApi.policy`, else the env var when set. An empty list in a
		// descriptor has always meant "any address" and still does (G6).
		const resolvePolicy = (
			policy: ChainPolicy | undefined,
		): ChainPolicyOverrides => {
			const overrides: ChainPolicyOverrides = {};
			for (const field of CHAIN_CAP_FIELDS) {
				const own = policy?.[field];
				const envName = CHAIN_POLICY_ENV[field] as keyof typeof env;
				const fromEnv = env[envName] as bigint | undefined;
				if (own)
					overrides[field] = { value: BigInt(own), source: "GIANO_CHAINS" };
				else if (fromEnv !== undefined)
					overrides[field] = { value: fromEnv, source: envName };
			}
			for (const field of CHAIN_LIST_FIELDS) {
				const own = policy?.[field];
				if (own === undefined) continue;
				overrides[field] = {
					value:
						own === "any" || own.length === 0
							? "any"
							: own.map((a) => a.toLowerCase()),
					source: env.GIANO_CHAINS ? "GIANO_CHAINS" : CHAIN_POLICY_ENV[field],
				};
			}
			return overrides;
		};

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
				policy: resolvePolicy({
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
						policy: resolvePolicy(walletApi.policy),
					};
				})
			: [singleChain()];

		return {
			...env,
			// Resolved here so every reader sees one number: 0 = no per-client window.
			RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE:
				env.RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE ??
				(env.TRUST_PROXY ? RPC_RELAY_PER_IP_DEFAULT : 0),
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
