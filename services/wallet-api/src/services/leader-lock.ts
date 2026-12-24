import type pg from "pg";

/**
 * A singleton lock across replicas, held on one Postgres session.
 *
 * Exactly one replica holds the lock for a key; the others stand by and retry, and one of them
 * takes over once the holder stops, crashes or loses its connection. A session advisory lock is
 * what makes that safe without a heartbeat: Postgres frees it with the session, so a holder that
 * dies or is cut off cannot keep it.
 *
 * The key is a string hashed with `hashtextextended` rather than a two-int key, so it can carry an
 * id wider than int4 (a chain id, for one).
 */

/**
 * One tenure of the lock: from the moment this replica took it until it stops or loses it. Work
 * started under a tenure checks it before it publishes a result ({@link LeaderLock.isCurrent}), so
 * a result that arrives after the lock moved is dropped instead of overwriting the new holder's.
 */
export type LeaderTenure = { readonly key: string };

export type LeaderLockOptions = {
	/** A dedicated pool: the lock is held by one connection for as long as the tenure lasts. */
	pool: pg.Pool;
	/** The lock's name. Replicas compete only with the ones that use the same key. */
	key: string;
	/**
	 * How often a standby replica retries the lock. A rolling deploy starts the new task while the
	 * old one still holds it, so standby is the normal state for a new replica; the retry is what
	 * lets it take over once the old one drains.
	 */
	retryMs: number;
	/**
	 * This replica took the lock. Awaited before anything else happens to the lock; if it throws,
	 * the attempt is reported through `onError` and retried.
	 */
	onAcquired: (tenure: LeaderTenure) => Promise<void> | void;
	/**
	 * The tenure ended because the lock's connection failed (`error` is set, and the replica
	 * competes for the lock again), or `stop` was called (no `error`; also when this replica held no
	 * lock). Called synchronously, after the tenure stopped being current and before the lock is
	 * released.
	 */
	onReleased: (error?: unknown) => void;
	/** Another replica holds the lock. Called once per stretch of standby, not on every retry. */
	onStandby?: () => void;
	/** An attempt at the lock failed; it is retried like a held lock. */
	onError?: (error: unknown) => void;
};

export type LeaderLock = {
	/**
	 * Takes the lock, or goes to standby if another replica holds it. Standby is the intended
	 * outcome of a rolling deploy, not an error. Never throws.
	 */
	start: () => Promise<void>;
	/** Ends the tenure, if any, releases the lock and stops retrying. */
	stop: () => Promise<void>;
	/** The tenure this replica is in, if it holds the lock. */
	current: () => LeaderTenure | undefined;
	/**
	 * Whether `tenure` is still the one this replica is in and the lock has not been stopped. Takes
	 * what {@link LeaderLock.current} returned when the work started, `undefined` included: work
	 * started with no lock (a test driving one pass) stays current until a tenure begins.
	 */
	isCurrent: (tenure: LeaderTenure | undefined) => boolean;
	/**
	 * Proves the tenure's session is still alive, so a replica that lost the lock never works
	 * alongside the new holder. A dead session ends the tenure.
	 */
	verify: (tenure: LeaderTenure) => Promise<boolean>;
};

const TRY_LOCK =
	"SELECT pg_try_advisory_lock(hashtextextended($1, 0)) AS locked";
const UNLOCK = "SELECT pg_advisory_unlock(hashtextextended($1, 0))";

export function createLeaderLock(options: LeaderLockOptions): LeaderLock {
	const { key } = options;
	let held: { tenure: LeaderTenure; connection: pg.PoolClient } | undefined;
	let retryTimer: NodeJS.Timeout | undefined;
	let standbyReported = false;
	let stopping = false;

	function scheduleRetry(): void {
		if (stopping) return;
		retryTimer = setTimeout(() => {
			retryTimer = undefined;
			void attempt();
		}, options.retryMs);
		retryTimer.unref?.();
	}

	/** One try at the lock. Never throws: a failure is reported and retried like a held lock. */
	async function attempt(): Promise<void> {
		if (stopping) return;
		let connection: pg.PoolClient | undefined;
		try {
			connection = await options.pool.connect();
			const { rows } = await connection.query<{ locked: boolean }>(TRY_LOCK, [
				key,
			]);
			if (rows[0]?.locked && !stopping) {
				await begin(connection);
				return;
			}
			if (rows[0]?.locked) await connection.query(UNLOCK, [key]);
			connection.release();
			if (!standbyReported) {
				standbyReported = true;
				options.onStandby?.();
			}
		} catch (error) {
			connection?.release(error as Error);
			options.onError?.(error);
		}
		scheduleRetry();
	}

	async function begin(connection: pg.PoolClient): Promise<void> {
		const tenure: LeaderTenure = Object.freeze({ key });
		held = { tenure, connection };
		standbyReported = false;
		// A checked-out client with no error listener crashes the process when its socket drops.
		// Postgres frees the lock with the session, so another replica may already hold it: end the
		// tenure and compete for the lock again.
		connection.on("error", (error) => lose(tenure, error));
		await options.onAcquired(tenure);
	}

	function lose(tenure: LeaderTenure, error: unknown): void {
		if (held?.tenure !== tenure) return;
		const { connection } = held;
		held = undefined;
		options.onReleased(error);
		connection.release(
			error instanceof Error ? error : new Error(String(error)),
		);
		scheduleRetry();
	}

	return {
		async start() {
			stopping = false;
			await attempt();
		},

		async stop() {
			stopping = true;
			if (retryTimer) clearTimeout(retryTimer);
			retryTimer = undefined;
			const ended = held;
			held = undefined;
			options.onReleased();
			if (!ended) return;
			try {
				await ended.connection.query(UNLOCK, [key]);
				ended.connection.release();
			} catch (error) {
				// The lock dies with the session, so a connection that cannot unlock is destroyed instead.
				ended.connection.release(error as Error);
			}
		},

		current: () => held?.tenure,

		isCurrent: (tenure) => tenure === held?.tenure && !stopping,

		async verify(tenure) {
			if (stopping || held?.tenure !== tenure) return false;
			try {
				await held.connection.query("SELECT 1");
				return true;
			} catch (error) {
				lose(tenure, error);
				return false;
			}
		},
	};
}
