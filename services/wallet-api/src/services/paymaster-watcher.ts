import { and, eq, isNull, lte, or, sql } from "drizzle-orm";
import type pg from "pg";
import type { Address, Log, PublicClient } from "viem";
import { parseAbiItem } from "viem";
import type { Db } from "../db/index.js";
import {
	paymasterState,
	paymasterTenants,
	sponsorshipSettlements,
} from "../db/schema.js";
import { type ChainDrift, computeDrift } from "./drift.js";
import type { PaymasterReader } from "./paymaster-contract.js";
import type { LedgerService } from "./sponsorship-ledger.js";

/**
 * The chain watcher.
 *
 * Everything the ledger knows about money comes from here. Balances are written straight through
 * from the `newBalance` each event carries, rather than accumulated as deltas, so the cache
 * *converges* on chain truth instead of drifting from it — a missed event corrects itself on the
 * next one for that tenant, and a reorged-away log is corrected the same way.
 *
 * Losing the watcher degrades rather than breaks: settlements queue up on chain, reservations
 * expire by TTL rather than by settlement, and authorisation keeps working against a slightly
 * stale balance. That is why the lag is a metric with an alert rather than a fatal condition.
 */

export type WatcherOptions = {
	db: Db;
	/** A dedicated pool: the advisory lock must be held by one connection for the process lifetime. */
	pool: pg.Pool;
	client: PublicClient;
	paymaster: PaymasterReader;
	ledger: LedgerService;
	chainId: number;
	pollMs: number;
	/**
	 * How often a standby replica retries the singleton lock. A rolling deploy starts the new task
	 * while the old one still holds it, so standby is the normal state for a new replica; the
	 * retry is what lets it take over once the old one drains.
	 */
	lockRetryMs: number;
	confirmations: number;
	reconcileIntervalMs: number;
	/** Tenant slug for a uuid, for metric labels. Absent for a tenant this deployment does not know. */
	tenantSlug: (tenantUuid: string) => Promise<string | undefined>;
	metrics?: WatcherMetrics;
	/** Each pass's drift between the registry, the ledger and the paymaster (B5). */
	onDrift?: (drift: ChainDrift) => void;
	/**
	 * The last drift no longer stands: the drift pass failed, or this replica stopped running the
	 * watcher. Whoever kept the last result forgets it, rather than serve it as current.
	 */
	onDriftLost?: () => void;
	logger?: {
		info: (o: unknown, m?: string) => void;
		warn: (o: unknown, m?: string) => void;
		error: (o: unknown, m?: string) => void;
	};
};

export type WatcherMetrics = {
	setBalance: (
		slug: string,
		balanceWei: bigint,
		reservedWei: bigint,
		deficitWei: bigint,
	) => void;
	setInvariant: (args: {
		breach: boolean;
		slackWei: bigint;
		depositWei: bigint;
		treasuryWei: bigint;
	}) => void;
	/** A pass completed, `blocks` behind the chain head. */
	setLag: (blocks: bigint) => void;
	setDivergence: (wei: bigint) => void;
	/** 1 while this replica holds the chain's lock and runs the watcher. Summed across replicas, 0 means nobody does. */
	setActive: (active: boolean) => void;
};

/**
 * `giano.paymaster.watcher.<chainId>` — distinct from the migration lock. Exactly one
 * replica may ingest PER CHAIN, or a rolling deploy would process the same log twice. The
 * lock key is derived from the chain id: each chain's watcher is an independent loop with
 * its own cursor and its own lock (MC-73), so one process running watchers for N chains
 * holds N locks — a deployment-wide key would leave every chain but the first permanently
 * on standby. `hashtextextended` rather than a two-int key because chain ids can exceed int4.
 */
const WATCHER_LOCK_NAME = "giano.paymaster.watcher";

/** Blocks to look back on a cold start, so a brief outage does not need a manual backfill. */
const COLD_START_LOOKBACK = 5_000n;

/**
 * Blocks one pass may span (PAYMASTER-SPECS §8.2).
 *
 * Hosted RPCs cap `eth_getLogs` at a span and refuse anything wider outright rather than truncating
 * it. A watcher asking for more than the cap is refused identically on every poll: nothing is
 * ingested, so the cursor never advances, every tenant reads as unfunded and every sponsorship is
 * refused. Clamping makes a backlog a catch-up over successive polls instead.
 *
 * 200 is the tightest cap Giano's chains are served with: `https://sepolia.base.org`, the Base
 * Sepolia profile's public RPC, accepts `toBlock - fromBlock` up to 200 and refuses anything wider
 * ("eth_getLogs is limited to a 200 range", -32614). Keyed endpoints serve 10,000, but a watcher
 * pinned to their cap stalls on the public one (the testnet rehearsal's N4). At a 4-second poll, 200
 * blocks a pass still catches up about 100 times faster than a two-second chain makes them, so a
 * six-hour outage clears in under four minutes. Making the span follow the RPC is left for later
 * (tech lead's call on #279).
 */
const MAX_POLL_RANGE = 200n;

/**
 * The block range one pass ingests.
 *
 * Separate from the pass itself because the interesting cases — a cold start, a resume, a backlog
 * wider than the RPC will serve, a chain shallower than the confirmation depth — are arithmetic,
 * and testing them against a database and a chain would say less about them than this does.
 */
export function pollRange(args: {
	head: bigint;
	confirmations: number;
	cursor: bigint | null;
}): { from: bigint; to: bigint } {
	const confirmations = BigInt(args.confirmations);
	const confirmed = args.head > confirmations ? args.head - confirmations : 0n;
	const from =
		args.cursor === null
			? confirmed > COLD_START_LOOKBACK
				? confirmed - COLD_START_LOOKBACK
				: 0n
			: args.cursor + 1n;
	const to =
		confirmed - from >= MAX_POLL_RANGE ? from + MAX_POLL_RANGE - 1n : confirmed;
	return { from, to };
}

const EVENTS = {
	sponsored: parseAbiItem(
		"event Sponsored(bytes16 indexed tenantId, address indexed sender, bytes32 indexed userOpHash, uint256 gasCostWei, uint256 feeWei, uint256 overheadWei, uint256 newBalance, bool success)",
	),
	deficit: parseAbiItem(
		"event SponsorshipDeficit(bytes16 indexed tenantId, bytes32 indexed userOpHash, uint256 shortfallWei, uint256 totalDeficitWei)",
	),
	funded: parseAbiItem(
		"event TenantFunded(bytes16 indexed tenantId, address indexed from, uint256 amount, uint256 deficitCleared, uint256 newBalance)",
	),
	withdrawn: parseAbiItem(
		"event TenantWithdrawn(bytes16 indexed tenantId, address indexed to, uint256 amount, uint256 newBalance)",
	),
	registered: parseAbiItem(
		"event TenantRegistered(bytes16 indexed tenantId, address indexed withdrawAddress, string slug)",
	),
	withdrawAddressChanged: parseAbiItem(
		"event TenantWithdrawAddressChanged(bytes16 indexed tenantId, address oldAddress, address newAddress)",
	),
} as const;

export type PaymasterWatcher = {
	start: () => Promise<void>;
	stop: () => Promise<void>;
	/** One ingestion pass. Exposed so tests can drive it deterministically. */
	pollOnce: () => Promise<{ from: bigint; to: bigint; events: number }>;
	/** One drift pass (B5): compares, reports through `onDrift`, changes nothing. */
	driftOnce: () => Promise<ChainDrift>;
	/** One reconciliation pass. */
	reconcileOnce: () => Promise<{
		breach: boolean;
		slackWei: bigint;
		divergenceWei: bigint;
	}>;
};

/** UUID → the 16-byte id the contract keys on. */
function uuidToBytes16(tenantUuid: string): `0x${string}` {
	return `0x${tenantUuid.replace(/-/g, "").toLowerCase()}`;
}

/** bytes16 tenant id → the UUID form the database keys on. */
function bytes16ToUuid(id: string): string {
	const hex = id.replace(/^0x/, "").padStart(32, "0");
	return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

export function createPaymasterWatcher(
	options: WatcherOptions,
): PaymasterWatcher {
	const { db, client, paymaster, ledger, chainId } = options;
	const log = options.logger ?? {
		info: () => {},
		warn: () => {},
		error: () => {},
	};

	const lockKey = `${WATCHER_LOCK_NAME}.${chainId}`;
	let lockConnection: pg.PoolClient | undefined;
	let pollTimer: NodeJS.Timeout | undefined;
	let reconcileTimer: NodeJS.Timeout | undefined;
	let retryTimer: NodeJS.Timeout | undefined;
	let standbyLogged = false;
	let stopping = false;

	async function cursor(): Promise<bigint | null> {
		const [row] = await db
			.select({ block: paymasterState.lastSyncedBlock })
			.from(paymasterState)
			.where(eq(paymasterState.chainId, chainId));
		return row?.block ?? null;
	}

	async function setCursor(block: bigint): Promise<void> {
		await db
			.insert(paymasterState)
			.values({
				chainId,
				paymasterAddress: paymaster.address.toLowerCase(),
				lastSyncedBlock: block,
			})
			.onConflictDoUpdate({
				target: paymasterState.chainId,
				set: { lastSyncedBlock: block },
			});
	}

	/**
	 * Writes a tenant's balance from what the event says it now is.
	 *
	 * `GREATEST(block, existing)` is the reorg and out-of-order guard: a log replayed from an older
	 * block must not overwrite a newer balance, and re-processing the same log is then a no-op
	 * rather than a correction in the wrong direction.
	 */
	async function applyBalance(args: {
		tenantUuid: string;
		balanceWei: bigint;
		deficitWei?: bigint;
		blockNumber: bigint;
		withdrawAddress?: Address;
	}): Promise<void> {
		// `INSERT … SELECT FROM tenants` rather than `INSERT … VALUES`: the paymaster is shared, so it
		// can legitimately carry tenants this deployment has no row for — another deployment against
		// the same chain, or a tenant since removed. Their events are not our business, and one of
		// them must not fail the whole ingestion pass for everybody else.
		await db.execute(sql`
      INSERT INTO paymaster_tenants (tenant_id, chain_id, paymaster_address, balance_wei, deficit_wei, withdraw_address, last_synced_block, last_synced_at)
      SELECT
        t.id, ${chainId}, ${paymaster.address.toLowerCase()},
        ${args.balanceWei.toString()}, ${(args.deficitWei ?? 0n).toString()},
        ${args.withdrawAddress?.toLowerCase() ?? null}, ${args.blockNumber.toString()}, now()
      FROM tenants t
      WHERE t.id = ${args.tenantUuid}
      ON CONFLICT (tenant_id, chain_id) DO UPDATE SET
        balance_wei = CASE WHEN EXCLUDED.last_synced_block >= COALESCE(paymaster_tenants.last_synced_block, 0)
                           THEN EXCLUDED.balance_wei ELSE paymaster_tenants.balance_wei END,
        deficit_wei = CASE WHEN ${args.deficitWei === undefined} THEN paymaster_tenants.deficit_wei
                           WHEN EXCLUDED.last_synced_block >= COALESCE(paymaster_tenants.last_synced_block, 0)
                           THEN EXCLUDED.deficit_wei ELSE paymaster_tenants.deficit_wei END,
        withdraw_address = COALESCE(EXCLUDED.withdraw_address, paymaster_tenants.withdraw_address),
        last_synced_block = GREATEST(EXCLUDED.last_synced_block, COALESCE(paymaster_tenants.last_synced_block, 0)),
        last_synced_at = now()
    `);
	}

	async function ingestSponsored(
		entry: Log<bigint, number, false, typeof EVENTS.sponsored>,
	): Promise<void> {
		const {
			tenantId,
			sender,
			userOpHash,
			gasCostWei,
			feeWei,
			overheadWei,
			newBalance,
			success,
		} = entry.args as {
			tenantId: `0x${string}`;
			sender: Address;
			userOpHash: `0x${string}`;
			gasCostWei: bigint;
			feeWei: bigint;
			overheadWei: bigint;
			newBalance: bigint;
			success: boolean;
		};
		const tenantUuid = bytes16ToUuid(tenantId);

		// Keyed on (chain, userop hash), so re-processing a log after a reorg or a restart is a no-op
		// rather than a double count.
		// Same reasoning as `applyBalance`: an operation billed to a tenant this deployment does not
		// know is recorded without the reference rather than dropped, so the chain-level fact survives
		// even when the local tenant row does not.
		const knownTenant = await db.execute(
			sql`SELECT 1 FROM tenants WHERE id = ${tenantUuid}`,
		);

		await db
			.insert(sponsorshipSettlements)
			.values({
				chainId,
				useropHash: userOpHash,
				tenantId: knownTenant.rows.length > 0 ? tenantUuid : null,
				sender: sender.toLowerCase(),
				gasCostWei: gasCostWei.toString(),
				feeWei: feeWei.toString(),
				overheadWei: overheadWei.toString(),
				totalWei: (gasCostWei + feeWei + overheadWei).toString(),
				success,
				blockNumber: entry.blockNumber,
				logIndex: entry.logIndex,
			})
			.onConflictDoNothing({
				target: [
					sponsorshipSettlements.chainId,
					sponsorshipSettlements.useropHash,
				],
			});

		await applyBalance({
			tenantUuid,
			balanceWei: newBalance,
			blockNumber: entry.blockNumber,
		});
		await ledger.settle({ chainId, sender, useropHash: userOpHash });
	}

	const watcher: PaymasterWatcher = {
		async pollOnce() {
			// The lock this poll started under: if it is lost before the poll ends, `demote` or `stop`
			// has already removed the lag, and this poll must not put it back.
			const connection = lockConnection;
			const setLag = (blocks: bigint) => {
				if (connection === lockConnection && !stopping)
					options.metrics?.setLag(blocks);
			};
			// cacheTime: 0 — viem otherwise serves a head up to `pollingInterval` old, and a poll bounded
			// by a stale head skips blocks already mined: the event lands a whole poll late, or, for a
			// caller that polls once and reads back (the chain suite), not at all.
			const head = await client.getBlockNumber({ cacheTime: 0 });
			const { from, to } = pollRange({
				head,
				confirmations: options.confirmations,
				cursor: await cursor(),
			});

			if (to < from) {
				setLag(0n);
				return { from, to, events: 0 };
			}

			const address = paymaster.address;
			const [
				sponsored,
				deficits,
				funded,
				withdrawn,
				registered,
				addressChanges,
			] = await Promise.all([
				client.getLogs({
					address,
					event: EVENTS.sponsored,
					fromBlock: from,
					toBlock: to,
				}),
				client.getLogs({
					address,
					event: EVENTS.deficit,
					fromBlock: from,
					toBlock: to,
				}),
				client.getLogs({
					address,
					event: EVENTS.funded,
					fromBlock: from,
					toBlock: to,
				}),
				client.getLogs({
					address,
					event: EVENTS.withdrawn,
					fromBlock: from,
					toBlock: to,
				}),
				client.getLogs({
					address,
					event: EVENTS.registered,
					fromBlock: from,
					toBlock: to,
				}),
				client.getLogs({
					address,
					event: EVENTS.withdrawAddressChanged,
					fromBlock: from,
					toBlock: to,
				}),
			]);

			// Registrations first, then funding, then spending: a settlement for a tenant whose row does
			// not exist yet would otherwise be dropped by the insert.
			for (const entry of registered) {
				const args = entry.args as {
					tenantId: `0x${string}`;
					withdrawAddress: Address;
					slug: string;
				};
				await applyBalance({
					tenantUuid: bytes16ToUuid(args.tenantId),
					balanceWei: 0n,
					blockNumber: entry.blockNumber,
					withdrawAddress: args.withdrawAddress,
				});
			}

			// In block order, so the ledger's withdrawal address is the chain's as of every block the
			// watcher has reached, not only as of the last reconcile: drift compares them there.
			for (const entry of [...addressChanges].sort((a, b) =>
				a.blockNumber === b.blockNumber
					? a.logIndex - b.logIndex
					: a.blockNumber < b.blockNumber
						? -1
						: 1,
			)) {
				const args = entry.args as {
					tenantId: `0x${string}`;
					newAddress: Address;
				};
				// As applyBalance: a change replayed from an older block must not overwrite what a
				// reconcile wrote at a newer one (a catch-up after an outage).
				await db
					.update(paymasterTenants)
					.set({ withdrawAddress: args.newAddress.toLowerCase() })
					.where(
						and(
							eq(paymasterTenants.tenantId, bytes16ToUuid(args.tenantId)),
							eq(paymasterTenants.chainId, chainId),
							or(
								isNull(paymasterTenants.lastSyncedBlock),
								lte(paymasterTenants.lastSyncedBlock, entry.blockNumber),
							),
						),
					);
			}

			for (const entry of funded) {
				const args = entry.args as {
					tenantId: `0x${string}`;
					newBalance: bigint;
				};
				await applyBalance({
					tenantUuid: bytes16ToUuid(args.tenantId),
					balanceWei: args.newBalance,
					// Funding clears a deficit on chain, so the cached deficit clears with it — which is
					// what un-blocks that tenant's authorisations again.
					deficitWei: 0n,
					blockNumber: entry.blockNumber,
				});
			}

			for (const entry of withdrawn) {
				const args = entry.args as {
					tenantId: `0x${string}`;
					newBalance: bigint;
				};
				await applyBalance({
					tenantUuid: bytes16ToUuid(args.tenantId),
					balanceWei: args.newBalance,
					blockNumber: entry.blockNumber,
				});
			}

			for (const entry of sponsored) {
				await ingestSponsored(entry as never);
			}

			for (const entry of deficits) {
				const args = entry.args as {
					tenantId: `0x${string}`;
					totalDeficitWei: bigint;
					shortfallWei: bigint;
				};
				const tenantUuid = bytes16ToUuid(args.tenantId);
				// A deficit means the pooled deposit — other tenants' money — absorbed a shortfall. It is
				// recorded, alerted and blocks this tenant from authorising again until it funds.
				await db
					.update(paymasterTenants)
					.set({ deficitWei: args.totalDeficitWei.toString() })
					.where(
						and(
							eq(paymasterTenants.tenantId, tenantUuid),
							eq(paymasterTenants.chainId, chainId),
						),
					);
				log.error(
					{
						alert: "sponsorship-deficit",
						tenantId: tenantUuid,
						shortfallWei: args.shortfallWei.toString(),
					},
					"a sponsored operation settled for more than the tenant held",
				);
			}

			await setCursor(to);
			await ledger.expireStale();
			setLag(head - to);

			const total =
				sponsored.length +
				deficits.length +
				funded.length +
				withdrawn.length +
				registered.length +
				addressChanges.length;
			if (total > 0)
				log.info(
					{ from: from.toString(), to: to.toString(), events: total },
					"paymaster events ingested",
				);
			return { from, to, events: total };
		},

		async driftOnce() {
			// The lock this pass started under: if it is lost while the chain is read, `demote` has
			// already forgotten the last result, and this one must not put it (and the gauges) back.
			const connection = lockConnection;
			const drift = await computeDrift({ db, chainId, paymaster });
			if (connection === lockConnection && !stopping) options.onDrift?.(drift);
			if (drift.entries.length > 0)
				log.warn(
					{ alert: "paymaster-drift", drift: drift.entries },
					"wallet-api's records and the paymaster disagree",
				);
			return drift;
		},

		/**
		 * The accounting invariant, plus the drawdown check.
		 *
		 * Balances are re-read **from the contract** here, not accumulated from events, and that is
		 * deliberate. Event ingestion gives the per-operation breakdown a tenant reconciles against
		 * (R-43), but it cannot be the source of truth for a balance: a cold start only looks back a
		 * bounded number of blocks, and on a real chain a tenant's funding transaction may be millions
		 * of blocks behind the head. A cache built only from events would then read zero and every
		 * sponsorship would be refused for "insufficient balance" — a stack that comes up looking
		 * healthy and cannot sponsor anything.
		 *
		 * Reading the contract makes the cache converge on chain truth on every pass, whatever the
		 * event history looks like.
		 */
		async reconcileOnce() {
			const [treasury, deposit, blockNumber] = await Promise.all([
				paymaster.treasury(),
				paymaster.deposit(),
				client.getBlockNumber({ cacheTime: 0 }),
			]);

			// Every tenant this deployment could bill: one that has a ledger row, and one that has
			// configured sponsorship but has not been seen on chain yet.
			const known = await db.execute(sql`
        SELECT tenant_id FROM paymaster_tenants WHERE chain_id = ${chainId}
        UNION
        SELECT tenant_id FROM tenant_sponsorship WHERE chain_id = ${chainId}
      `);

			let tenantTotal = 0n;
			for (const row of known.rows as Array<{ tenant_id: string }>) {
				let onChain: Awaited<ReturnType<PaymasterReader["tenant"]>>;
				try {
					onChain = await paymaster.tenant(uuidToBytes16(row.tenant_id));
				} catch (error) {
					log.warn(
						{ err: error, tenantId: row.tenant_id },
						"could not read a tenant from the paymaster",
					);
					continue;
				}

				// An unregistered tenant is not an error: it has configured rules but nobody has
				// registered it on chain yet, so it holds nothing and can sponsor nothing.
				if (!onChain.registered) continue;

				tenantTotal += onChain.balanceWei;
				await applyBalance({
					tenantUuid: row.tenant_id,
					balanceWei: onChain.balanceWei,
					deficitWei: onChain.deficitWei,
					blockNumber,
					withdrawAddress: onChain.withdrawAddress,
				});

				if (options.metrics) {
					const slug = await options.tenantSlug(row.tenant_id);
					if (slug) {
						const view = await ledger.getBalanceView(row.tenant_id, chainId);
						options.metrics.setBalance(
							slug,
							view.balanceWei,
							view.reservedWei,
							view.deficitWei,
						);
					}
				}
			}

			const claims = tenantTotal + treasury;
			const breach = claims > deposit;
			const slackWei = deposit - claims;

			/*
			 * Attributed spend against actual drawdown.
			 *
			 * Expressed as a change in slack rather than by summing settlements, and that is the whole
			 * trick. Slack is `deposit − claims`. Every *explained* movement leaves it flat or growing:
			 * funding raises both sides equally, a settlement lowers the ledger by at least what it
			 * lowered the deposit by (the overhead allowance is a deliberate over-charge), and a
			 * withdrawal lowers both by the same amount.
			 *
			 * So slack can only *shrink* if money left the deposit that no event accounted for — which
			 * is the signature of sponsorships being issued that this backend never recorded, i.e. a
			 * leaked signing key. Comparing sums of settlements against the deposit could not see that
			 * without also modelling funding, withdrawals and fee collection; this needs none of them.
			 */
			const [previous] = await db
				.select({ slack: paymasterState.invariantSlackWei })
				.from(paymasterState)
				.where(eq(paymasterState.chainId, chainId));

			const previousSlack =
				previous?.slack == null ? undefined : BigInt(previous.slack);
			const divergenceWei =
				previousSlack !== undefined && slackWei < previousSlack
					? previousSlack - slackWei
					: 0n;

			await db
				.insert(paymasterState)
				.values({
					chainId,
					paymasterAddress: paymaster.address.toLowerCase(),
					treasuryWei: treasury.toString(),
					depositWei: deposit.toString(),
					invariantSlackWei: slackWei.toString(),
					checkedAt: new Date(),
				})
				.onConflictDoUpdate({
					target: paymasterState.chainId,
					set: {
						treasuryWei: treasury.toString(),
						depositWei: deposit.toString(),
						invariantSlackWei: slackWei.toString(),
						checkedAt: new Date(),
					},
				});

			options.metrics?.setInvariant({
				breach,
				slackWei,
				depositWei: deposit,
				treasuryWei: treasury,
			});
			options.metrics?.setDivergence(divergenceWei);

			if (breach) {
				log.error(
					{
						alert: "paymaster-invariant-breach",
						claims: claims.toString(),
						deposit: deposit.toString(),
					},
					"INSOLVENCY: tenant balances plus treasury exceed the paymaster deposit",
				);
			}
			if (divergenceWei > 0n) {
				log.error(
					{
						alert: "paymaster-unexplained-drawdown",
						divergenceWei: divergenceWei.toString(),
					},
					"the deposit fell by more than the observed events account for — sponsorships may be being issued that this backend did not record",
				);
			}

			return { breach, slackWei, divergenceWei };
		},

		/**
		 * Acquires the singleton lock and starts polling, or goes to standby if another replica holds
		 * it. Standby is the intended outcome of a rolling deploy, not an error: the replica keeps
		 * retrying, and takes over once the holder drains, crashes or loses its connection.
		 */
		async start() {
			stopping = false;
			await attempt();
		},

		async stop() {
			stopping = true;
			if (retryTimer) clearTimeout(retryTimer);
			retryTimer = undefined;
			stopTimers();
			options.onDriftLost?.();
			const connection = lockConnection;
			lockConnection = undefined;
			if (connection) {
				try {
					await connection.query(
						"SELECT pg_advisory_unlock(hashtextextended($1, 0))",
						[lockKey],
					);
					connection.release();
				} catch (error) {
					// The lock dies with the session, so a connection that cannot unlock is destroyed instead.
					connection.release(error as Error);
				}
			}
			options.metrics?.setActive(false);
		},
	};

	function stopTimers(): void {
		if (pollTimer) clearInterval(pollTimer);
		if (reconcileTimer) clearInterval(reconcileTimer);
		pollTimer = undefined;
		reconcileTimer = undefined;
	}

	function scheduleRetry(): void {
		if (stopping) return;
		retryTimer = setTimeout(() => {
			retryTimer = undefined;
			void attempt();
		}, options.lockRetryMs);
		retryTimer.unref?.();
	}

	/** One try at the lock. Never throws: a failure is logged and retried like a held lock. */
	async function attempt(): Promise<void> {
		if (stopping) return;
		let connection: pg.PoolClient | undefined;
		try {
			connection = await options.pool.connect();
			const { rows } = await connection.query<{ locked: boolean }>(
				"SELECT pg_try_advisory_lock(hashtextextended($1, 0)) AS locked",
				[lockKey],
			);
			if (rows[0]?.locked && !stopping) {
				await activate(connection);
				return;
			}
			if (rows[0]?.locked)
				await connection.query(
					"SELECT pg_advisory_unlock(hashtextextended($1, 0))",
					[lockKey],
				);
			connection.release();
			if (!standbyLogged) {
				standbyLogged = true;
				options.metrics?.setActive(false);
				log.info(
					{ watcher: "standby", retryMs: options.lockRetryMs },
					"another replica is running the paymaster watcher; retrying the lock",
				);
			}
		} catch (error) {
			connection?.release(error as Error);
			options.metrics?.setActive(false);
			log.warn(
				{ err: error, watcher: "standby" },
				"could not take the paymaster watcher lock; retrying",
			);
		}
		scheduleRetry();
	}

	async function activate(connection: pg.PoolClient): Promise<void> {
		lockConnection = connection;
		standbyLogged = false;
		// A checked-out client with no error listener crashes the process when its socket drops.
		// Postgres frees the lock with the session, so another replica may already hold it: stop
		// watching and compete for it again.
		connection.on("error", (error) => demote(connection, error));
		options.metrics?.setActive(true);
		log.info(
			{ watcher: "active", paymaster: paymaster.address },
			"paymaster watcher started",
		);

		// Every pass first proves the lock's session is still alive, so a replica that lost it never
		// runs a pass alongside the new holder.
		const holdsLock = async (): Promise<boolean> => {
			if (stopping || lockConnection !== connection) return false;
			try {
				await connection.query("SELECT 1");
				return true;
			} catch (error) {
				demote(connection, error);
				return false;
			}
		};
		// The poll and the drift-and-reconcile pass run one at a time: drift must not read a poll
		// half-way (a balance written, its deficit not yet). A pass already queued is not queued again.
		const serial = createSerialRunner();
		const runPoll = () =>
			serial.run("poll", async () => {
				if (!(await holdsLock())) return;
				try {
					await watcher.pollOnce();
				} catch (error) {
					log.warn({ err: error }, "paymaster watcher poll failed");
				}
			});
		const runReconcile = () =>
			serial.run("reconcile", async () => {
				if (!(await holdsLock())) return;
				await driftThenReconcile(watcher, log, options.onDriftLost);
			});

		await runPoll();
		await runReconcile();
		if (lockConnection !== connection || stopping) return;
		pollTimer = setInterval(runPoll, options.pollMs);
		reconcileTimer = setInterval(runReconcile, options.reconcileIntervalMs);
		pollTimer.unref?.();
		reconcileTimer.unref?.();
	}

	function demote(connection: pg.PoolClient, error: unknown): void {
		if (lockConnection !== connection) return;
		lockConnection = undefined;
		stopTimers();
		options.onDriftLost?.();
		connection.release(
			error instanceof Error ? error : new Error(String(error)),
		);
		options.metrics?.setActive(false);
		log.error(
			{ err: error, watcher: "standby" },
			"lost the paymaster watcher lock connection; retrying the lock",
		);
		scheduleRetry();
	}

	return watcher;
}

/**
 * One reconcile pass: drift first, before the reconcile overwrites the ledger with the chain (after
 * it, they agree by construction), then the reconcile. A failed drift pass forgets the last result
 * (`onDriftLost`) rather than leave it standing as current.
 */
export async function driftThenReconcile(
	watcher: Pick<PaymasterWatcher, "driftOnce" | "reconcileOnce">,
	log: { warn: (o: unknown, m?: string) => void },
	onDriftLost?: () => void,
): Promise<void> {
	try {
		await watcher.driftOnce();
	} catch (error) {
		onDriftLost?.();
		log.warn({ err: error }, "paymaster drift check failed");
	}
	try {
		await watcher.reconcileOnce();
	} catch (error) {
		log.warn({ err: error }, "paymaster reconciliation failed");
	}
}

/** Runs one task at a time, in order; a kind already waiting is not queued twice. */
export function createSerialRunner() {
	let tail: Promise<void> = Promise.resolve();
	const waiting = new Set<string>();
	return {
		run(kind: string, task: () => Promise<void>): Promise<void> {
			if (waiting.has(kind)) return tail;
			waiting.add(kind);
			// A task that throws must not stop the ones after it.
			tail = tail
				.then(async () => {
					waiting.delete(kind);
					await task();
				})
				.catch(() => undefined);
			return tail;
		},
	};
}

export { bytes16ToUuid, uuidToBytes16 };
