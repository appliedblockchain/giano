import { eq } from "drizzle-orm";
import type pg from "pg";
import type { buildApp } from "../app.js";
import type { AppConfig } from "../config.js";
import type { Db } from "../db/index.js";
import { tenants as tenantsTable } from "../db/schema.js";
import { isOwnDrift } from "../services/drift.js";
import {
	createPaymasterWatcher,
	type PaymasterWatcher,
} from "../services/paymaster-watcher.js";
import { createLedgerService } from "../services/sponsorship-ledger.js";

type App = Awaited<ReturnType<typeof buildApp>>;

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
export async function startPaymasterWatchers({
	app,
	config,
	db,
	pool,
}: {
	app: App;
	config: AppConfig;
	db: Db;
	pool: pg.Pool;
}): Promise<PaymasterWatcher[]> {
	const registry = app.chains;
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
					app.metrics.paymasterUnregisteredTenants.remove({
						chain: chainLabel,
					});
				},
				logger: app.log.child({ chainId: chain.chainId }),
			});
			watchers.push(watcher);
			await watcher.start();
		}
	}
	return watchers;
}
