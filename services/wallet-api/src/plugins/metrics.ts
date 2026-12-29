import { timingSafeEqual } from "node:crypto";
import type { FastifyInstance } from "fastify";
import fp from "fastify-plugin";
import {
	Counter,
	collectDefaultMetrics,
	Gauge,
	Histogram,
	Registry,
} from "prom-client";
import { sha256hex } from "../crypto.js";
import { ApiError } from "../errors.js";

declare module "fastify" {
	interface FastifyInstance {
		metrics: {
			useropRelayed: Counter<"status" | "tenant" | "chain">;
			/** The JSON-RPC bundler facade, by method and outcome — submissions ALSO count in useropRelayed. */
			bundlerRelay: Counter<"method" | "outcome" | "tenant" | "chain">;
			/** The chain RPC read relay (POST /v1/rpc/:chainId), by method and outcome. */
			rpcRelay: Counter<"method" | "outcome" | "tenant" | "chain">;
			/** The platform chain read relay (POST /v1/platform/rpc/:chainId) the console reads through. */
			platformRpcRelay: Counter<"method" | "outcome" | "chain">;
			policyRejections: Counter<"rule" | "tenant" | "chain">;
			ceremonyFailures: Counter<"kind" | "tenant">;
			useropLatency: Histogram<"tenant" | "chain">;
			/** ALERTABLE: if this ever fires, RP resolution is broken or someone is probing. */
			crossTenantRejections: Counter<"kind" | "tenant">;
			/** Platform admin sign-in and guard failures by cause. The client always sees one generic 401. */
			platformAuthFailures: Counter<"reason">;
			/**
			 * Wallet-management lifecycle events (WM-50…WM-52). ALERTABLE on
			 * action="pending-declined": a fingerprint the user refused to confirm is either a
			 * bug or an attempted key substitution — exactly what D8 exists to prevent.
			 */
			walletManagement: Counter<"action" | "outcome" | "tenant">;

			// ── Gas sponsorship ──────────────────────────────────────────────────────
			/** ALERTABLE: a refusal-rate spike for one tenant usually means a rule change went wrong. */
			sponsorshipDecisions: Counter<
				"tenant" | "method" | "outcome" | "reason" | "chain"
			>;
			/** ALERTABLE: any signature from an unexpected key_id, and signing stopping entirely. */
			sponsorshipSignatures: Counter<"tenant" | "key_id" | "chain">;
			/** ALERTABLE: an outage, as distinct from a rule refusal — the two need different responses. */
			sponsorshipUnavailable: Counter<"cause">;
			tenantBalanceWei: Gauge<"tenant" | "chain">;
			tenantReservedWei: Gauge<"tenant" | "chain">;
			tenantAvailableWei: Gauge<"tenant" | "chain">;
			/** ALERTABLE on non-zero: money the pooled deposit absorbed on one tenant's behalf. */
			tenantDeficitWei: Gauge<"tenant" | "chain">;
			/** PAGES on 1: claims exceed the deposit, which is an insolvency. Per chain — each chain has its own deposit. */
			paymasterInvariantBreach: Gauge<"chain">;
			/** Expected positive; unexpectedly fast growth means tenants are being overcharged. */
			paymasterInvariantSlackWei: Gauge<"chain">;
			paymasterDepositWei: Gauge<"chain">;
			paymasterTreasuryWei: Gauge<"chain">;
			paymasterStakeWei: Gauge<"chain">;
			paymasterWatcherLagBlocks: Gauge<"chain">;
			/** ALERTABLE: grows while the watcher's passes keep failing, which the block lag does not show. */
			paymasterWatcherLagSeconds: Gauge<"chain">;
			/** The chain's watcher completed a pass, or took the chain lock: its lag in seconds counts from now. */
			watcherPassed: (chain: string) => void;
			/** The chain's watcher stopped on this replica: its lag in seconds is no longer reported. */
			watcherStopped: (chain: string) => void;
			/** ALERTABLE: summed across replicas, 0 means no replica is watching that chain. */
			paymasterWatcherActive: Gauge<"chain">;
			/** ALERTABLE: a drawdown the events do not explain is the signature of a leaked signing key. */
			paymasterReconciliationDivergenceWei: Gauge<"chain">;
			/** Tenants whose registry, ledger and paymaster disagree, per chain (B5); reported, not a health failure. */
			paymasterDriftedTenants: Gauge<"chain">;
			paymasterUnknownTenants: Gauge<"chain">;
			/** Active tenants with sponsorship on for a chain, not registered on its paymaster: not yet sponsorable, not drift. */
			paymasterUnregisteredTenants: Gauge<"chain">;
			/** 0/1 per served chain — drives the chain-unavailable alert (MC-54, MC-103). */
			chainAvailable: Gauge<"chain">;
		};
	}
}

/** The label value for every JSON-RPC method a route does not serve. */
const OTHER_METHOD = "other";

/**
 * A JSON-RPC method as a metric label value. The method is text the caller chose, and
 * prom-client keeps one series per distinct label value for the life of the process, so a
 * method outside `known` is counted as {@link OTHER_METHOD}. The number of series then stays
 * bounded by the methods the route serves, whatever a caller sends.
 */
export function methodLabel(method: string, known: ReadonlySet<string>) {
	return known.has(method) ? method : OTHER_METHOD;
}

/**
 * Prometheus metrics for the userop relay and ceremonies, exposed at GET /metrics.
 * Every metric carries a `tenant` label (the slug — human-readable, bounded
 * cardinality) so per-tenant billing/alerting/capacity dashboards are possible.
 * When `bearerToken` is set the endpoint requires it (D3.6 — per-tenant volumes are
 * not public data); unset keeps it open for dev/compose stacks.
 */
export default fp(
	async (app: FastifyInstance, opts: { bearerToken?: string }) => {
		const registry = new Registry();
		collectDefaultMetrics({ register: registry });
		// Per chain, when its watcher last completed a pass. The lag in seconds is computed at each
		// scrape, so it keeps growing while every pass fails.
		const watcherPassedAt = new Map<string, number>();

		const metrics = {
			useropRelayed: new Counter({
				name: "giano_userop_relayed_total",
				help: "User operations processed by the relay, by outcome, tenant and chain",
				labelNames: ["status", "tenant", "chain"] as const,
				registers: [registry],
			}),
			bundlerRelay: new Counter({
				name: "giano_bundler_relay_requests_total",
				help: "JSON-RPC bundler relay requests (POST /v1/bundler/:chainId), by method, outcome, tenant and chain",
				labelNames: ["method", "outcome", "tenant", "chain"] as const,
				registers: [registry],
			}),
			rpcRelay: new Counter({
				name: "giano_rpc_relay_requests_total",
				help: "Chain RPC read relay requests (POST /v1/rpc/:chainId), by method, outcome, tenant and chain",
				labelNames: ["method", "outcome", "tenant", "chain"] as const,
				registers: [registry],
			}),
			platformRpcRelay: new Counter({
				name: "giano_platform_rpc_relay_requests_total",
				help: "Platform chain read relay requests (POST /v1/platform/rpc/:chainId), by method, outcome and chain",
				labelNames: ["method", "outcome", "chain"] as const,
				registers: [registry],
			}),
			policyRejections: new Counter({
				name: "giano_userop_policy_rejections_total",
				help: "Policy rule rejections, by rule, tenant and chain — a rejection means different things on different chains",
				labelNames: ["rule", "tenant", "chain"] as const,
				registers: [registry],
			}),
			ceremonyFailures: new Counter({
				name: "giano_ceremony_failures_total",
				help: "WebAuthn ceremony verification failures, by kind and tenant",
				labelNames: ["kind", "tenant"] as const,
				registers: [registry],
			}),
			useropLatency: new Histogram({
				name: "giano_userop_relay_seconds",
				help: "Latency of the userop relay endpoint",
				labelNames: ["tenant", "chain"] as const,
				buckets: [0.05, 0.1, 0.25, 0.5, 1, 2, 5],
				registers: [registry],
			}),
			crossTenantRejections: new Counter({
				name: "giano_cross_tenant_rejections_total",
				help: "Requests rejected for crossing a tenant boundary (kind: credential|challenge|session) — alert on any increase",
				labelNames: ["kind", "tenant"] as const,
				registers: [registry],
			}),
			platformAuthFailures: new Counter({
				name: "giano_platform_auth_failures_total",
				help: "Platform admin sign-in and session failures by reason; the response is the same 401 whatever the reason",
				labelNames: ["reason"] as const,
				registers: [registry],
			}),
			walletManagement: new Counter({
				name: "giano_wallet_management_events_total",
				help: 'Wallet-management lifecycle events by action, outcome and tenant — alert on action="pending-declined" (a refused fingerprint is a bug or an attempted key substitution)',
				labelNames: ["action", "outcome", "tenant"] as const,
				registers: [registry],
			}),

			sponsorshipDecisions: new Counter({
				name: "giano_sponsorship_decisions_total",
				help: "Sponsorship decisions by tenant, method (stub|data), outcome, refusal reason and chain",
				labelNames: ["tenant", "method", "outcome", "reason", "chain"] as const,
				registers: [registry],
			}),
			sponsorshipSignatures: new Counter({
				name: "giano_sponsorship_signatures_total",
				help: "Sponsorship authorisations signed, by tenant, signing key id and chain — alert on an unexpected key_id",
				labelNames: ["tenant", "key_id", "chain"] as const,
				registers: [registry],
			}),
			sponsorshipUnavailable: new Counter({
				name: "giano_sponsorship_unavailable_total",
				help: "Sponsorship failures that are outages rather than refusals (cause: signer|hsm|database|chain)",
				labelNames: ["cause"] as const,
				registers: [registry],
			}),
			tenantBalanceWei: new Gauge({
				name: "giano_tenant_balance_wei",
				help: "A tenant's on-chain gas balance, per chain",
				labelNames: ["tenant", "chain"] as const,
				registers: [registry],
			}),
			tenantReservedWei: new Gauge({
				name: "giano_tenant_reserved_wei",
				help: "A tenant's outstanding sponsorship reservations, per chain",
				labelNames: ["tenant", "chain"] as const,
				registers: [registry],
			}),
			tenantAvailableWei: new Gauge({
				name: "giano_tenant_available_wei",
				help: "balance − reserved: what a new operation may actually draw on — alert below the tenant threshold",
				labelNames: ["tenant", "chain"] as const,
				registers: [registry],
			}),
			tenantDeficitWei: new Gauge({
				name: "giano_tenant_deficit_wei",
				help: "Money the pooled deposit absorbed on a tenant's behalf — alert on any non-zero value",
				labelNames: ["tenant", "chain"] as const,
				registers: [registry],
			}),
			paymasterInvariantBreach: new Gauge({
				name: "giano_paymaster_invariant_breach",
				help: "1 when Σ tenant balances + treasury exceeds the deposit. This is an insolvency — page immediately",
				labelNames: ["chain"] as const,
				registers: [registry],
			}),
			paymasterInvariantSlackWei: new Gauge({
				name: "giano_paymaster_invariant_slack_wei",
				help: "deposit − (Σ balances + treasury). Expected positive; growth faster than the overhead model predicts means tenants are overcharged",
				labelNames: ["chain"] as const,
				registers: [registry],
			}),
			paymasterDepositWei: new Gauge({
				name: "giano_paymaster_deposit_wei",
				help: "The paymaster's EntryPoint deposit",
				labelNames: ["chain"] as const,
				registers: [registry],
			}),
			paymasterTreasuryWei: new Gauge({
				name: "giano_paymaster_treasury_wei",
				help: "Accrued platform fees not yet withdrawn",
				labelNames: ["chain"] as const,
				registers: [registry],
			}),
			paymasterStakeWei: new Gauge({
				name: "giano_paymaster_stake_wei",
				help: "The paymaster's EntryPoint stake — bundlers reject an unstaked validating paymaster",
				labelNames: ["chain"] as const,
				registers: [registry],
			}),
			paymasterWatcherLagBlocks: new Gauge({
				name: "giano_paymaster_watcher_lag_blocks",
				help: "Blocks between the chain head and the watcher cursor",
				labelNames: ["chain"] as const,
				registers: [registry],
			}),
			paymasterWatcherLagSeconds: new Gauge({
				name: "giano_paymaster_watcher_lag_seconds",
				help: "Seconds since the watcher last completed a pass, or took the chain lock; absent while this replica does not hold it",
				labelNames: ["chain"] as const,
				registers: [registry],
				collect() {
					for (const [chain, at] of watcherPassedAt) {
						this.set({ chain }, (Date.now() - at) / 1000);
					}
				},
			}),
			watcherPassed(chain: string) {
				watcherPassedAt.set(chain, Date.now());
			},
			watcherStopped(chain: string) {
				watcherPassedAt.delete(chain);
				metrics.paymasterWatcherLagSeconds.remove({ chain });
			},
			paymasterWatcherActive: new Gauge({
				name: "giano_paymaster_watcher_active",
				help: "1 while this replica holds the chain lock and runs the watcher. Alert when the sum across replicas is 0",
				labelNames: ["chain"] as const,
				registers: [registry],
			}),
			paymasterReconciliationDivergenceWei: new Gauge({
				name: "giano_paymaster_reconciliation_divergence_wei",
				help: "Deposit drawdown the observed events do not account for — the signature of a leaked signing key",
				labelNames: ["chain"] as const,
				registers: [registry],
			}),
			paymasterDriftedTenants: new Gauge({
				name: "giano_paymaster_drifted_tenants",
				help: "This deployment's tenants whose registry, ledger and paymaster disagree, from the watcher's last drift pass; absent while no current pass stands",
				labelNames: ["chain"] as const,
				registers: [registry],
			}),
			paymasterUnknownTenants: new Gauge({
				name: "giano_paymaster_unknown_tenants",
				help: "Tenants on the paymaster with no registry row (another deployment's, on a shared paymaster), from the watcher's last drift pass",
				labelNames: ["chain"] as const,
				registers: [registry],
			}),
			paymasterUnregisteredTenants: new Gauge({
				name: "giano_paymaster_unregistered_tenants",
				help: "Active tenants with sponsorship switched on for the chain that its paymaster has not registered, so not yet sponsorable, from the watcher's last drift pass; absent while no current pass stands",
				labelNames: ["chain"] as const,
				registers: [registry],
			}),
			chainAvailable: new Gauge({
				name: "giano_chain_available",
				help: "1 while a served chain is reachable, 0 while it is not — one series per chain (MC-103)",
				labelNames: ["chain"] as const,
				registers: [registry],
			}),
		};
		app.decorate("metrics", metrics);

		app.get("/metrics", { schema: { hide: true } }, async (request, reply) => {
			if (opts.bearerToken) {
				const header = request.headers.authorization;
				const presented = header?.startsWith("Bearer ")
					? header.slice("Bearer ".length).trim()
					: "";
				// compare sha256 digests so lengths always match for timingSafeEqual
				const ok =
					presented &&
					timingSafeEqual(
						Buffer.from(sha256hex(presented)),
						Buffer.from(sha256hex(opts.bearerToken)),
					);
				if (!ok) {
					throw new ApiError(
						401,
						"unauthorized",
						"metrics bearer token required",
					);
				}
			}
			reply.header("content-type", registry.contentType);
			return registry.metrics();
		});
	},
	{ name: "metrics" },
);
