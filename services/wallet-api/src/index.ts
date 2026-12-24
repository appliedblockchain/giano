import { sql } from "drizzle-orm";
import { buildApp } from "./app.js";
import { verifyChainsAtBoot } from "./boot/verify-chains.js";
import { startPaymasterWatchers } from "./boot/watchers.js";
import { loadConfig } from "./config.js";
import { createDb } from "./db/index.js";
import { runMigrations } from "./migrate.js";
import { CHAIN_PROBE_INTERVAL_MS, probeChain } from "./services/chain-probe.js";
import {
	HOUSEKEEPING_INTERVAL_MS,
	pruneExpiredChallenges,
} from "./services/housekeeping.js";
import { ignoredSignerKindWarning } from "./services/signer-key-ref.js";
import { reconcileAllLegacyRules } from "./services/sponsorship-rule-store.js";

const config = loadConfig();

if (config.RUN_MIGRATIONS) {
	const applied = await runMigrations(config.DATABASE_URL);
	if (applied.length > 0) {
		console.log(`Applied migrations: ${applied.join(", ")}`);
	}
}

const { db, pool } = createDb(config.DATABASE_URL);

// Tenants are created by Giano's platform admins at runtime, so a deployment may well boot with none.
const [{ count: tenantCount }] = (
	await db.execute(
		sql`SELECT count(*)::int AS count FROM tenants WHERE status = 'active'`,
	)
).rows as [{ count: number }];
if (tenantCount === 0) {
	console.warn(
		"No active tenants yet — tenant-scoped routes refuse requests until a platform admin creates one in paymaster-admin",
	);
}

// The sponsorship signer is the row in the database, or with no row the one that
// SPONSORSHIP_SIGNER_KEY_REF names (openspec hsm-signing-keys, design D3). buildApp signs with an AWS KMS
// key through its default adapter, for the key ARN the active signer names.
const app = await buildApp({ config, db });
// For one release, a set SPONSORSHIP_SIGNER_KIND logs a warning; it has no other effect.
const signerKindWarning = ignoredSignerKindWarning(process.env);
if (signerKindWarning) app.log.warn(signerKindWarning);
// Says which signer signs, and warns when the environment names another than the stored one. Writes
// nothing.
await app.sponsorshipSigner?.logAtBoot();
const registry = app.chains;

/**
 * Sponsorship rules (openspec sponsorship-rules-api, design D8): an earlier release writes only the
 * settings' `allowlist`, during a rollback or a rolling deploy. Applied to the rules at boot and on
 * each housekeeping tick, so a contract removed meanwhile is not sponsored again.
 */
const reconcileSponsorshipRules = () =>
	reconcileAllLegacyRules(db, {
		now: new Date(),
		maxRules: config.SPONSORSHIP_MAX_RULES_PER_CHAIN,
	}).then((changed) => {
		if (changed > 0)
			app.log.warn(
				{ tenantChains: changed },
				"sponsorship rules rebuilt from an allowlist an earlier release wrote",
			);
	});
await reconcileSponsorshipRules().catch((error: Error) =>
	app.log.warn(
		{ error: error.message },
		"sponsorship rule reconciliation failed at boot",
	),
);

// Chain verification at boot (§3.5, §4.2): structural misconfiguration refuses start-up; mere
// unreachability does not (boot/verify-chains.ts).
const { servedProbes, fatal } = await verifyChainsAtBoot(app);
if (fatal) process.exit(1);

for (const chain of registry.all) {
	app.metrics.chainAvailable.set(
		{ chain: String(chain.chainId) },
		chain.status === "ready" ? 1 : 0,
	);
}

// The signer-set check (openspec hsm-signing-keys, design D4): is the sponsorship signer's address in
// each ready sponsoring chain's paymaster signer set? Never fatal. With an HSM key, a chain whose answer
// is not `true` refuses sponsorship; a chain or key service that is down now is checked again by the
// prober below.
await registry.checkSignerSet();

// Background prober: re-runs the reachability half of verifyChain and flips status
// (MC-54), keeping what it found on each chain for GET /v1/platform/chains (B3). After each probe it
// runs the signer-set check on the chain again, so a signer added or removed while this runs is found.
const prober = setInterval(() => {
	for (const chain of registry.all)
		void probeChain(chain, {
			log: app.log,
			servedProbes,
			onStatus: (probed) =>
				app.metrics.chainAvailable.set(
					{ chain: String(probed.chainId) },
					probed.status === "ready" ? 1 : 0,
				),
		}).then(() => registry.checkSignerSet([chain]));
}, CHAIN_PROBE_INTERVAL_MS);
prober.unref();

// Challenge housekeeping: nothing else removes expired ceremony or platform admin sign-in challenges.
// Idempotent, so every replica runs it.
const housekeeping = setInterval(() => {
	pruneExpiredChallenges(db).catch((error: Error) =>
		app.log.warn({ error: error.message }, "challenge housekeeping failed"),
	);
	reconcileSponsorshipRules().catch((error: Error) =>
		app.log.warn(
			{ error: error.message },
			"sponsorship rule reconciliation failed",
		),
	);
}, HOUSEKEEPING_INTERVAL_MS);
housekeeping.unref();

// The chain watchers, one per sponsoring chain, behind a Postgres advisory lock (boot/watchers.ts).
const watchers = await startPaymasterWatchers({ app, config, db, pool });

const shutdown = async (signal: string) => {
	app.log.info({ signal }, "shutting down");
	clearInterval(prober);
	clearInterval(housekeeping);
	await Promise.all(watchers.map((watcher) => watcher.stop()));
	await app.close();
	await pool.end();
	process.exit(0);
};
process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));

await app.listen({ host: config.HOST, port: config.PORT });
