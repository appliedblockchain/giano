import { eq, sql } from "drizzle-orm";
import { buildApp } from "./app.js";
import { loadConfig } from "./config.js";
import { createDb } from "./db/index.js";
import { tenants as tenantsTable } from "./db/schema.js";
import { runMigrations } from "./migrate.js";
import {
	CHAIN_PROBE_INTERVAL_MS,
	probeChain,
	recordVerification,
} from "./services/chain-probe.js";
import {
	describeFailure,
	isFatalFailure,
	PAYMASTER_LOG_REQUESTS_AT_BOOT,
	probeDivergence,
	recoveryVerified,
	unverifiedImplementationWarning,
	verifyChain,
} from "./services/chain-verify.js";
import { isOwnDrift } from "./services/drift.js";
import {
	HOUSEKEEPING_INTERVAL_MS,
	pruneExpiredChallenges,
} from "./services/housekeeping.js";
import {
	createPaymasterWatcher,
	type PaymasterWatcher,
} from "./services/paymaster-watcher.js";
import { ignoredSignerKindWarning } from "./services/signer-key-ref.js";
import { createLedgerService } from "./services/sponsorship-ledger.js";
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

// ── Chain verification at boot (§3.5, §4.2) ──────────────────────────────────────
//
// Every configured chain is verified against the chain ITSELF, before serving traffic:
// endpoint identity, EntryPoint, release code and immutables at the chain's own factory, wallet
// implementation and paymaster, and the live factory cross-check. Structural misconfiguration
// refuses start-up; mere unreachability does not (S7, MC-92): the deployment starts,
// marks that chain unavailable, serves its other chains and retries in the background.
/**
 * The probe address each admitted chain's factory derives (MC-22); a recovering chain must match it.
 * Only a completed verification (recoveryVerified) enters it: a probe read before a later check
 * timed out belongs to a chain that was never admitted, and must not become the reference.
 */
const servedProbes = new Map<number, string>();
{
	// Every probe read at boot, admitted or not: any divergence among them refuses start-up.
	const probeAddresses = new Map<number, string>();
	let fatal = false;
	for (const chain of registry.all) {
		const verification = await verifyChain(
			chain.descriptor,
			chain.publicClient,
			undefined,
			{ logRequests: PAYMASTER_LOG_REQUESTS_AT_BOOT },
		);
		for (const failure of verification.failures) {
			const line = describeFailure(chain.chainId, failure);
			if (isFatalFailure(failure)) {
				fatal = true;
				app.log.fatal({ chainId: chain.chainId, failure }, line);
			} else {
				app.log.warn(
					{
						chainId: chain.chainId,
						failure,
						err: verification.unreachableError,
					},
					line,
				);
			}
		}
		if (verification.implementationUnchecked)
			app.log.warn(
				{ chainId: chain.chainId },
				`chain ${chain.chainId}: no wallet implementation configured (walletApi.implementation, IMPLEMENTATION_ADDRESS) or registered — the factory's implementation was checked for release code and EntryPoint, but not compared with the chain's own`,
			);
		if (verification.paymasterImplementationUnverified)
			app.log.warn(
				{ chainId: chain.chainId },
				unverifiedImplementationWarning(chain.chainId),
			);
		// Not fatal, but not verified: served only once a background check completes.
		if (verification.failures.some((failure) => !isFatalFailure(failure))) {
			chain.status = "unavailable";
		}
		recordVerification(chain, verification);
		if (verification.probeAddress)
			probeAddresses.set(
				chain.chainId,
				verification.probeAddress.toLowerCase(),
			);
		if (recoveryVerified(verification))
			servedProbes.set(chain.chainId, verification.probeAddress.toLowerCase());
	}
	// MC-22: every served chain's factory must derive the SAME address for the same owner.
	// Comparing addresses alone would miss a factory at the right address running different
	// code; this catches it.
	const divergence = probeDivergence(probeAddresses);
	if (divergence) {
		fatal = true;
		app.log.fatal(
			{ probeAddresses: Object.fromEntries(probeAddresses) },
			divergence,
		);
	}
	if (fatal) {
		app.log.fatal(
			"refusing to start: a configured chain failed structural verification — see the failures above (MC-20, MC-49)",
		);
		process.exit(1);
	}
}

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

/**
 * The chain watchers run inside this process, behind a Postgres advisory lock so exactly one
 * replica ingests. Enabled separately from sponsorship itself: a deployment can serve
 * sponsorship requests while a single designated replica does the watching.
 *
 * One watcher PER CHAIN, as independent loops (MC-73): each has its own cursor, its own
 * confirmation depth and its own lag metrics, so one chain falling behind or being
 * unreachable never stalls another.
 *
 * Nothing before this point is safe to point at real money — until the watcher runs, the
 * accounting invariant is not being checked at all.
 */
const watchers: PaymasterWatcher[] = [];
if (config.SPONSORSHIP_ENABLED && config.PAYMASTER_WATCHER_ENABLED) {
	const slugCache = new Map<string, string | undefined>();
	const tenantSlug = async (tenantUuid: string) => {
		if (slugCache.has(tenantUuid)) return slugCache.get(tenantUuid);
		const [row] = await db
			.select({ slug: tenantsTable.slug })
			.from(tenantsTable)
			.where(eq(tenantsTable.id, tenantUuid));
		slugCache.set(tenantUuid, row?.slug);
		return row?.slug;
	};

	for (const chain of registry.all) {
		if (!chain.paymaster) continue;
		const chainLabel = String(chain.chainId);
		const watcher = createPaymasterWatcher({
			db,
			pool,
			client: chain.publicClient,
			paymaster: chain.paymaster,
			ledger: createLedgerService(db),
			chainId: chain.chainId,
			pollMs: config.PAYMASTER_WATCHER_POLL_MS,
			lockRetryMs: config.PAYMASTER_WATCHER_LOCK_RETRY_MS,
			confirmations: config.PAYMASTER_WATCHER_CONFIRMATIONS,
			reconcileIntervalMs: config.PAYMASTER_RECONCILE_INTERVAL_MS,
			tenantSlug,
			metrics: {
				setBalance(slug, balanceWei, reservedWei, deficitWei) {
					app.metrics.tenantBalanceWei.set(
						{ tenant: slug, chain: chainLabel },
						Number(balanceWei),
					);
					app.metrics.tenantReservedWei.set(
						{ tenant: slug, chain: chainLabel },
						Number(reservedWei),
					);
					app.metrics.tenantAvailableWei.set(
						{ tenant: slug, chain: chainLabel },
						Number(balanceWei - reservedWei),
					);
					app.metrics.tenantDeficitWei.set(
						{ tenant: slug, chain: chainLabel },
						Number(deficitWei),
					);
				},
				setInvariant({ breach, slackWei, depositWei, treasuryWei }) {
					app.metrics.paymasterInvariantBreach.set(
						{ chain: chainLabel },
						breach ? 1 : 0,
					);
					app.metrics.paymasterInvariantSlackWei.set(
						{ chain: chainLabel },
						Number(slackWei),
					);
					app.metrics.paymasterDepositWei.set(
						{ chain: chainLabel },
						Number(depositWei),
					);
					app.metrics.paymasterTreasuryWei.set(
						{ chain: chainLabel },
						Number(treasuryWei),
					);
				},
				setLag(blocks) {
					app.metrics.paymasterWatcherLagBlocks.set(
						{ chain: chainLabel },
						Number(blocks),
					);
					app.metrics.watcherPassed(chainLabel);
				},
				setDivergence(wei) {
					app.metrics.paymasterReconciliationDivergenceWei.set(
						{ chain: chainLabel },
						Number(wei),
					);
				},
				setActive(active) {
					app.metrics.paymasterWatcherActive.set(
						{ chain: chainLabel },
						active ? 1 : 0,
					);
					if (active) app.metrics.watcherPassed(chainLabel);
					else app.metrics.watcherStopped(chainLabel);
				},
			},
			onDrift: (drift) => {
				app.drift.set(drift);
				// Another deployment's tenants on a shared paymaster are not this deployment's drift
				// (PAYMASTER-SPECS): counted apart, so the drift gauge can be 0.
				app.metrics.paymasterDriftedTenants.set(
					{ chain: chainLabel },
					new Set(
						drift.entries.filter(isOwnDrift).map((entry) => entry.tenantId),
					).size,
				);
				app.metrics.paymasterUnknownTenants.set(
					{ chain: chainLabel },
					drift.entries.filter((entry) => !isOwnDrift(entry)).length,
				);
				// Not drift: a tenant waiting for registerTenant (openspec tenant-chain-readiness).
				app.metrics.paymasterUnregisteredTenants.set(
					{ chain: chainLabel },
					drift.unregistered.length,
				);
			},
			onDriftLost: () => {
				app.drift.clear(chain.chainId);
				app.metrics.paymasterDriftedTenants.remove({ chain: chainLabel });
				app.metrics.paymasterUnknownTenants.remove({ chain: chainLabel });
				app.metrics.paymasterUnregisteredTenants.remove({ chain: chainLabel });
			},
			logger: app.log.child({ chainId: chain.chainId }),
		});
		watchers.push(watcher);
		await watcher.start();
	}
}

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
