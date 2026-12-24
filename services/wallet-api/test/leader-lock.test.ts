import {
	PostgreSqlContainer,
	type StartedPostgreSqlContainer,
} from "@testcontainers/postgresql";
import pg from "pg";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import {
	createLeaderLock,
	type LeaderLock,
	type LeaderTenure,
} from "../src/services/leader-lock.js";
import { watcherLockKey } from "../src/services/paymaster-watcher.js";
import { stopPostgres } from "./postgres.js";

/**
 * The lock a singleton runs under (services/leader-lock.ts), and the name the paymaster watcher
 * takes it by. What the watcher does with the lock across replicas is paymaster-watcher-lock.test.ts.
 */

const RETRY_MS = 100;

describe("the paymaster watcher's lock key", () => {
	// The old and the new replica of a rolling deploy compete for the lock by this name. A release
	// that changed it would run two watchers on one chain for as long as both replicas live.
	it("is giano.paymaster.watcher.<chainId>", () => {
		expect(watcherLockKey(31337)).toBe("giano.paymaster.watcher.31337");
		expect(watcherLockKey(8453)).toBe("giano.paymaster.watcher.8453");
		// wider than int4: the reason the key is a hashed string
		expect(watcherLockKey(11155111_000)).toBe(
			"giano.paymaster.watcher.11155111000",
		);
	});
});

describe("leader lock", () => {
	let container: StartedPostgreSqlContainer;
	let observer: pg.Pool;
	const pools: pg.Pool[] = [];
	const locks: LeaderLock[] = [];

	beforeAll(async () => {
		container = await new PostgreSqlContainer("postgres:17-alpine").start();
		observer = new pg.Pool({ connectionString: container.getConnectionUri() });
	});

	afterEach(async () => {
		for (const lock of locks.splice(0)) await lock.stop();
		for (const pool of pools.splice(0)) await pool.end();
	});

	afterAll(async () => {
		await observer?.end();
		await stopPostgres(container);
	});

	function contender(key: string) {
		const pool = new pg.Pool({
			connectionString: container.getConnectionUri(),
		});
		pools.push(pool);
		const events: string[] = [];
		const tenures: LeaderTenure[] = [];
		const lock = createLeaderLock({
			pool,
			key,
			retryMs: RETRY_MS,
			onAcquired: (tenure) => {
				tenures.push(tenure);
				events.push("acquired");
			},
			onReleased: (error) => {
				events.push(error === undefined ? "released" : "lost");
			},
			onStandby: () => {
				events.push("standby");
			},
			onError: () => {
				events.push("error");
			},
		});
		locks.push(lock);
		return { lock, events, tenures };
	}

	/** Whether another session can take the lock for `key`: false while a contender holds it. */
	async function free(key: string): Promise<boolean> {
		const client = await observer.connect();
		try {
			const { rows } = await client.query<{ locked: boolean }>(
				"SELECT pg_try_advisory_lock(hashtextextended($1, 0)) AS locked",
				[key],
			);
			if (rows[0].locked)
				await client.query(
					"SELECT pg_advisory_unlock(hashtextextended($1, 0))",
					[key],
				);
			return rows[0].locked;
		} finally {
			client.release();
		}
	}

	async function waitFor(condition: () => boolean): Promise<void> {
		const deadline = Date.now() + 5_000;
		while (!condition()) {
			if (Date.now() > deadline)
				throw new Error("timed out waiting for the lock to move");
			await new Promise((resolve) => setTimeout(resolve, 20));
		}
	}

	it("holds the advisory lock of its key, and of no other", async () => {
		const key = watcherLockKey(31337);
		const holder = contender(key);
		await holder.lock.start();
		expect(holder.events).toEqual(["acquired"]);
		expect(await free(key)).toBe(false);
		// each chain's watcher has its own lock (MC-73)
		expect(await free(watcherLockKey(8453))).toBe(true);

		await holder.lock.stop();
		expect(holder.events).toEqual(["acquired", "released"]);
		expect(await free(key)).toBe(true);
	});

	it("keeps one holder per key: the second stands by, reports it once, and takes over", async () => {
		const first = contender("test.one-holder");
		const second = contender("test.one-holder");
		await first.lock.start();
		await second.lock.start();
		expect(second.events).toEqual(["standby"]);
		expect(second.lock.current()).toBeUndefined();

		// several retries later it has still said so once
		await new Promise((resolve) => setTimeout(resolve, RETRY_MS * 3));
		expect(second.events).toEqual(["standby"]);

		await first.lock.stop();
		await waitFor(() => second.events.includes("acquired"));
		expect(second.lock.current()).toBe(second.tenures[0]);
	});

	it("a tenure stops being current when the lock stops, so a late result is dropped", async () => {
		const holder = contender("test.late-result");
		await holder.lock.start();
		const tenure = holder.lock.current();
		expect(tenure).toBeDefined();
		expect(holder.lock.isCurrent(tenure)).toBe(true);
		expect(await holder.lock.verify(tenure as LeaderTenure)).toBe(true);

		await holder.lock.stop();
		expect(holder.lock.isCurrent(tenure)).toBe(false);
		expect(await holder.lock.verify(tenure as LeaderTenure)).toBe(false);

		// a new tenure is a new token: work started under the old one stays stale
		await holder.lock.start();
		expect(holder.lock.current()).not.toBe(tenure);
		expect(holder.lock.isCurrent(tenure)).toBe(false);
		expect(holder.lock.isCurrent(holder.lock.current())).toBe(true);
	});

	it("work started with no lock is current until a tenure begins or the lock stops", async () => {
		const loner = contender("test.no-lock");
		expect(loner.lock.isCurrent(undefined)).toBe(true);
		await loner.lock.start();
		expect(loner.lock.isCurrent(undefined)).toBe(false);
		await loner.lock.stop();
		expect(loner.lock.isCurrent(undefined)).toBe(false);
	});

	it("a holder whose session is cut loses the tenure and competes again", async () => {
		const key = "test.cut-session";
		const holder = contender(key);
		await holder.lock.start();
		const tenure = holder.lock.current() as LeaderTenure;

		// Only this test's own session: other files share the server.
		await observer.query(
			`SELECT pg_terminate_backend(l.pid) FROM pg_locks l
			 WHERE l.locktype = 'advisory' AND l.granted AND l.pid <> pg_backend_pid()
			   AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())`,
		);

		await waitFor(() => holder.events.includes("lost"));
		expect(holder.lock.isCurrent(tenure)).toBe(false);
		// nobody else wants the lock, so the retry gives it back, under a new tenure
		await waitFor(() => holder.tenures.length === 2);
		expect(holder.lock.current()).not.toBe(tenure);
		expect(await free(key)).toBe(false);
	});
});
