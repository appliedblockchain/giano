import cors from "@fastify/cors";
import rateLimit from "@fastify/rate-limit";
import swagger from "@fastify/swagger";
import swaggerUi from "@fastify/swagger-ui";
import Fastify from "fastify";
import {
	jsonSchemaTransform,
	serializerCompiler,
	validatorCompiler,
	type ZodTypeProvider,
} from "fastify-type-provider-zod";
import type { AppConfig } from "./config.js";
import type { Db } from "./db/index.js";
import { logSerializers } from "./log-serializers.js";
import authPlugin from "./plugins/auth.js";
import chainPlugin from "./plugins/chain.js";
import errorHandler from "./plugins/error-handler.js";
import metricsPlugin from "./plugins/metrics.js";
import tenantPlugin from "./plugins/tenant.js";
import { releaseVersion } from "./release-version.js";
import adminRoutes from "./routes/admin.js";
import adminSponsorshipRoutes from "./routes/admin-sponsorship.js";
import adminSponsorshipRulesRoutes from "./routes/admin-sponsorship-rules.js";
import adminTxMappingRoutes from "./routes/admin-tx-mappings.js";
import appSignOutRoutes from "./routes/app-sign-out.js";
import bundlerRelayRoutes from "./routes/bundler-relay.js";
import credentialRoutes from "./routes/credentials.js";
import healthRoutes from "./routes/health.js";
import paymasterRoutes from "./routes/paymaster.js";
import platformAdminRoutes from "./routes/platform-admins.js";
import platformAuthRoutes from "./routes/platform-auth.js";
import platformChainPolicyRoutes from "./routes/platform-chain-policies.js";
import platformChainRoutes from "./routes/platform-chains.js";
import platformDriftRoutes from "./routes/platform-drift.js";
import platformRpcRoutes from "./routes/platform-rpc.js";
import platformSponsorshipSignerRoutes from "./routes/platform-sponsorship-signer.js";
import platformTenantRoutes from "./routes/platform-tenants.js";
import platformUsageRoutes from "./routes/platform-usage.js";
import rpcRelayRoutes from "./routes/rpc-relay.js";
import txMappingRoutes from "./routes/tx-mappings.js";
import useropRoutes from "./routes/userops.js";
import walletManagementRoutes from "./routes/wallet-management.js";
import webauthnRoutes from "./routes/webauthn.js";
import wellKnownRoutes from "./routes/well-known.js";
import { createChainPolicyService } from "./services/chain-policy.js";
import { buildChainRegistry, type ChainRegistry } from "./services/chains.js";
import { createChallengeService } from "./services/challenges.js";
import { createDriftStore, type DriftStore } from "./services/drift.js";
import { createKmsSignerAdapter } from "./services/kms-signer-adapter.js";
import type { PaymasterReader } from "./services/paymaster-contract.js";
import { createPlatformAdminService } from "./services/platform-admins.js";
import { createPlatformSessionService } from "./services/platform-sessions.js";
import { createSessionService } from "./services/sessions.js";
import {
	parseSignerKeyRef,
	SIGNER_KEY_REF_FORMATS,
} from "./services/signer-key-ref.js";
import { createLedgerService } from "./services/sponsorship-ledger.js";
import type { HsmSignerAdapter } from "./services/sponsorship-signer.js";
import {
	createSponsorshipSignerStore,
	type SponsorshipSignerStore,
} from "./services/sponsorship-signer-store.js";
import { createTenantService } from "./services/tenants.js";
import { createUseropRelay } from "./services/userop-relay.js";

export type BuildAppOptions = {
	config: AppConfig;
	db: Db;
	/** Overridable in tests. */
	fetchImpl?: typeof fetch;
	/**
	 * Seed each served chain's relay policy before the relay starts (default true). Turned off only
	 * where the app is built without a database and serves no request: the OpenAPI generator and
	 * the logger test.
	 */
	seedChainPolicies?: boolean;
	/**
	 * Builds the adapter for an HSM key, by its KMS key ARN: the stored signer's key, a key a platform
	 * admin checks or switches to, or the environment's key, which signs while none is stored. Called once for each
	 * key ARN. By default, the AWS KMS adapter (`services/kms-signer-adapter.ts`); the key material never
	 * enters this process. Overridable in tests.
	 *
	 * With an `hsm` signer, a sponsoring chain refuses sponsorship (`signer-registered`) until the
	 * signer-set check has confirmed the key's address on that chain; a request with no result checks
	 * the chain itself. A caller other than `src/index.ts` should also call `app.chains.checkSignerSet()`
	 * after boot and periodically (`src/index.ts` does it on every chain probe), so a removed key is
	 * found.
	 */
	hsmSignerAdapterFor?: (keyRef: string) => HsmSignerAdapter;
	/**
	 * Overridable in tests, so a sponsorship test needs no chain: one reader for every sponsoring chain,
	 * or one for each chain.
	 */
	paymasterReader?: PaymasterReader | ((chainId: number) => PaymasterReader);
	/** Overridable in tests: how long a chain's fee reading is kept. By default, `CHAIN_FEES_TTL_MS`. */
	chainFeesTtlMs?: number;
};

/**
 * Design constraint: buildApp must never READ the tenants table — tenant resolution is
 * strictly per-request (plugins/tenant.ts), so tenants created or edited after boot are
 * live immediately and openapi/generate.ts can build the app without a database. The same
 * holds for chains: the registry is CONSTRUCTED here (pure object wiring, no network);
 * verification against the chains themselves happens in index.ts before listen (§3.5).
 */
export async function buildApp({
	config,
	db,
	fetchImpl,
	hsmSignerAdapterFor = (keyRef) => createKmsSignerAdapter({ keyRef }),
	paymasterReader,
	chainFeesTtlMs,
	seedChainPolicies = true,
}: BuildAppOptions) {
	const app = Fastify({
		// request.ip is the client, not the ALB or nginx in front of it, only when this names
		// those proxies. The per-IP ceremony rate limits depend on it (config.ts TRUST_PROXY).
		trustProxy: config.TRUST_PROXY,
		logger: {
			level: config.LOG_LEVEL,
			// viem's errors carry calldata and the node's URL: log only their short message.
			serializers: logSerializers,
			...(config.NODE_ENV === "development"
				? { transport: { target: "pino-pretty" } }
				: {}),
		},
	}).withTypeProvider<ZodTypeProvider>();

	app.setValidatorCompiler(validatorCompiler);
	app.setSerializerCompiler(serializerCompiler);

	const challenges = createChallengeService(db, config.CHALLENGE_TTL_SECONDS);
	const sessions = createSessionService(db, {
		ttlSeconds: config.SESSION_TTL_SECONDS,
		idleTimeoutSeconds: config.SESSION_IDLE_TIMEOUT_SECONDS,
		maxPerUser: config.SESSION_MAX_PER_USER,
	});
	const tenants = createTenantService(db);
	// The platform tier exists only where the environment runs a console to sign in from: one with
	// no sign-in domain registers no platform admin route at all (src/environments.ts, H-b).
	const admins = createPlatformAdminService(db);
	const { siweDomain, siweUri } = config.ENVIRONMENT;
	const platformAdminSessions =
		siweDomain && siweUri
			? createPlatformSessionService(db, {
					adminByAddress: (address) => admins.byAddress(address),
					domain: siweDomain,
					uri: siweUri,
					challengeTtlSeconds: config.PLATFORM_CHALLENGE_TTL_SECONDS,
					sessionTtlSeconds: config.PLATFORM_SESSION_TTL_SECONDS,
				})
			: undefined;

	await app.register(errorHandler);
	await app.register(metricsPlugin, {
		bearerToken: config.METRICS_BEARER_TOKEN,
	});
	await app.register(rateLimit, { global: false });
	// CORS is per-tenant and fail-closed: only origins listed in some tenant's
	// cors_origins (or a tenant wallet origin itself) receive ACAO headers. Server-side
	// authorization never relies on CORS — requireTenant/requireSession do the guarding.
	// No `credentials: true`: wallet sessions are bearer headers, which a browser never attaches on
	// its own, so no caller needs credentialed CORS (G5 R6). Requested headers are still reflected,
	// so `authorization` passes preflight.
	await app.register(cors, {
		origin: (origin, cb) => {
			if (!origin) return cb(null, false); // non-browser callers need no CORS
			tenants
				.isCorsOrigin(origin)
				.then((allowed) => cb(null, allowed))
				.catch((error) => cb(error as Error, false));
		},
		// @fastify/cors 11 allows only the CORS-safelisted methods by default. The wallets and the
		// paymaster-admin also call PUT, PATCH and DELETE routes, so list the methods the API serves.
		methods: ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
	});

	await app.register(swagger, {
		openapi: {
			openapi: "3.1.0",
			info: {
				title: "Giano Wallet API",
				description:
					"WebAuthn ceremonies, sessions and policied ERC-4337 user-operation relay for Giano smart wallets (multi-tenant, multi-chain).",
				version: "1.0.0",
			},
			components: {
				securitySchemes: {
					session: {
						type: "http",
						scheme: "bearer",
						description: "Opaque session token from a ceremony verify endpoint",
					},
					adminKey: {
						type: "http",
						scheme: "bearer",
						description: "Per-tenant admin API key, issued by an admin",
					},
					platformSession: {
						type: "http",
						scheme: "bearer",
						description:
							"Platform admin session from POST /v1/platform/auth/verify (EIP-4361 sign-in)",
					},
				},
			},
		},
		transform: jsonSchemaTransform,
	});
	if (config.NODE_ENV !== "production") {
		await app.register(swaggerUi, { routePrefix: "/docs" });
	}

	await app.register(tenantPlugin, { tenants });
	await app.register(authPlugin, { sessions, tenants, platformAdminSessions });

	// ── The chain registry ─────────────────────────────────────────────────────────
	//
	// One entry per configured chain, each holding its own read client, bundler, paymaster
	// reader and sponsorship service (MC-50). Sponsorship is off by default and wired only
	// when explicitly enabled, so a deployment that does not sponsor carries none of it:
	// no routes, no signer, no chain reads.
	const ledger = createLedgerService(db);
	// The active sponsorship signer: the row in the database, or with no row the environment's signer
	// (openspec hsm-signing-keys, design D3). In a TEE the environment always chooses, so that no admin
	// can move the key outside the TEE (openspec sponsorship-signer-self-hosted, design D1). Each
	// sponsorship request reads it once. Only a platform admin's switch writes the row; nothing is
	// written at boot.
	const environmentSigner = config.SPONSORSHIP_ENABLED
		? parseSignerKeyRef(config.SPONSORSHIP_SIGNER_KEY_REF)
		: undefined;
	// loadConfig refuses it; this is for a config that was built another way.
	if (environmentSigner === "invalid")
		throw new Error(
			`SPONSORSHIP_SIGNER_KEY_REF must be ${SIGNER_KEY_REF_FORMATS}`,
		);
	const sponsorshipSigner = config.SPONSORSHIP_ENABLED
		? createSponsorshipSignerStore({
				db,
				environment: environmentSigner,
				environmentChooses: config.GIANO_KEY_CUSTODY === "tee",
				adapterFor: hsmSignerAdapterFor,
				log: app.log,
			})
		: undefined;
	// Each chain's relay policy lives in the database (openspec chain-relay-policy-console). Built
	// here so that sponsorship refuses what the relay would refuse under `chain-policy`; it is seeded
	// below, before the relay can take an operation.
	const chainPolicies = createChainPolicyService({
		db,
		chains: config.CHAINS,
		production: config.GIANO_DEPLOYMENT_CLASS === "production",
	});
	const registry: ChainRegistry = buildChainRegistry({
		config,
		db,
		ledger,
		fetchImpl,
		signer: sponsorshipSigner?.resolve,
		paymasterReader,
		chainFeesTtlMs,
		chainPolicies,
		log: app.log,
		onDecision: (chainId) => (event) => {
			// Slugs, not uuids, as metric labels: bounded cardinality and readable on a dashboard.
			// Resolving the slug is a lookup we deliberately skip here — the tenant id is already on
			// the log line, and a metric that needed a database read per increment would be a
			// liability on the hot path.
			app.metrics.sponsorshipDecisions.inc({
				tenant: event.tenantId,
				method: event.method,
				outcome: event.outcome,
				reason: event.reason ?? "",
				chain: String(chainId),
			});
			if (event.keyId)
				app.metrics.sponsorshipSignatures.inc({
					tenant: event.tenantId,
					key_id: event.keyId,
					chain: String(chainId),
				});
			// A refusal because the chain's relay policy is not usable is its own cause: the platform
			// fixes it in the console, not in the signer, and the chain-policy alert watches it.
			if (event.reason === "temporarily-unavailable")
				app.metrics.sponsorshipUnavailable.inc({
					cause: event.failedRules?.includes("chain-policy")
						? "chain-policy"
						: "signer",
				});
		},
	});
	app.decorate("chains", registry);
	app.decorate("sponsorshipSigner", sponsorshipSigner);
	const drift = createDriftStore();
	app.decorate("drift", drift);

	// The registry wires a chain's paymaster and sponsorship service together, and only with a signer.
	const sponsoringChains = registry.all.flatMap((chain) => {
		if (!chain.sponsorship) return [];
		if (!chain.paymaster) {
			throw new Error(
				`chain ${chain.chainId} has gas sponsorship but no paymaster`,
			);
		}
		return [
			{
				chainId: chain.chainId,
				paymaster: chain.paymaster,
				sponsorship: chain.sponsorship,
			},
		];
	});
	if (sponsoringChains.length > 0) {
		if (!sponsorshipSigner) {
			throw new Error(
				"a chain has gas sponsorship but no sponsorship signer was built",
			);
		}
		// The signer itself is logged at boot (`logAtBoot`, src/index.ts) and by the signer-set check.
		app.log.info(
			{
				chains: sponsoringChains.map((chain) => ({
					chainId: chain.chainId,
					paymaster: chain.paymaster.address,
				})),
			},
			"gas sponsorship enabled",
		);
	}
	const signerHealth =
		sponsoringChains.length > 0 && sponsorshipSigner
			? () => sponsorshipSigner.health()
			: undefined;

	await app.register(chainPlugin, { registry });

	await app.register(healthRoutes, {
		db,
		version: process.env.GIANO_VERSION ?? releaseVersion,
		registry,
		// The sponsorship service is on the critical path for transacting: if it cannot sign, this
		// deployment cannot sponsor, and reporting itself healthy would hide that. One signer, the
		// stored one, serves every chain (MC-72); with none stored, the signer is unavailable.
		sponsorshipHealth: signerHealth,
	});
	await app.register(wellKnownRoutes, { db });
	await app.register(adminRoutes, { db, sessions });
	await app.register(adminSponsorshipRoutes, { db, config, ledger, registry });
	await app.register(adminSponsorshipRulesRoutes, { db, config });
	await app.register(adminTxMappingRoutes, { db });
	await app.register(txMappingRoutes, { db });
	if (sponsoringChains.length > 0) {
		await app.register(paymasterRoutes, { config, registry });
	}
	await app.register(webauthnRoutes, {
		db,
		config,
		challenges,
		sessions,
		registry,
	});
	await app.register(credentialRoutes, { db, sessions, registry });
	await app.register(appSignOutRoutes, { config, sessions });
	await app.register(walletManagementRoutes, {
		db,
		config,
		challenges,
		registry,
	});
	// A chain without a relay policy is seeded with safe defaults before the relay can take an
	// operation; a database error here stops the boot, because a relay must not run without its
	// policy. Every chain's remaining problems are logged at error level.
	if (seedChainPolicies) await chainPolicies.seed(app.log);

	// One relay pipeline behind two doors: the REST endpoint and the JSON-RPC bundler facade
	// share policy, audit log, idempotency and the per-tenant submission window. The chain's
	// policy is read for each operation, and the tenant's policy applies on top (mergePolicy).
	const relay = createUseropRelay({
		db,
		config,
		chainPolicies,
		metrics: app.metrics,
	});
	await app.register(useropRoutes, {
		db,
		registry,
		relay,
		receiptRatePerMinute: config.USEROP_RECEIPT_RATE_LIMIT_PER_MINUTE,
	});
	await app.register(bundlerRelayRoutes, { config, relay });
	await app.register(rpcRelayRoutes, { config });
	if (platformAdminSessions) {
		await app.register(platformAuthRoutes, {
			platformAdminSessions,
			ratePerMinute: config.PLATFORM_RATE_LIMIT_PER_MINUTE,
		});
		await app.register(platformTenantRoutes, {
			db,
			config,
			registry,
			sessions,
		});
		await app.register(platformAdminRoutes, { admins, config });
		await app.register(platformRpcRoutes, { config });
		await app.register(platformDriftRoutes, { db, config, registry, drift });
		await app.register(platformUsageRoutes, { db, config, registry });
		await app.register(platformChainPolicyRoutes, { config, chainPolicies });
		await app.register(platformChainRoutes, {
			db,
			config,
			registry,
			signerHealth,
		});
		if (sponsorshipSigner)
			await app.register(platformSponsorshipSignerRoutes, {
				config,
				registry,
				store: sponsorshipSigner,
			});
	}

	return app;
}

declare module "fastify" {
	interface FastifyInstance {
		/** The chain registry — the only way this process reaches a chain (MC-96). */
		chains: ChainRegistry;
		/** Each chain's latest drift, from the watcher this replica runs for it (B5). */
		drift: DriftStore;
		/** The stored sponsorship signer; absent when sponsorship is off (design D3). */
		sponsorshipSigner: SponsorshipSignerStore | undefined;
	}
}
