import { randomBytes } from "node:crypto";
import pg from "pg";
import { inject } from "vitest";
import { TEMPLATE_DATABASE } from "./postgres-template.js";

/**
 * Test databases on the run's one Postgres (`test/global-setup.ts`).
 *
 * A test that used to start its own container asks for a database instead: a clone of the migrated
 * template, or an empty one for the tests whose subject is the migrations themselves.
 */

/** One test's database. */
export type TestDatabase = {
	name: string;
	/** The connection string, as a container's `getConnectionUri()` gave it. */
	getConnectionUri: () => string;
};

async function withAdmin<T>(run: (admin: pg.Client) => Promise<T>): Promise<T> {
	const admin = new pg.Client({
		connectionString: inject("postgresAdminUrl"),
	});
	await admin.connect();
	try {
		return await run(admin);
	} finally {
		await admin.end();
	}
}

async function createDatabase(template?: string): Promise<TestDatabase> {
	// Lower-case hex after a letter: a name Postgres takes unquoted.
	const name = `t_${randomBytes(8).toString("hex")}`;
	await withAdmin((admin) =>
		admin.query(
			template
				? `CREATE DATABASE ${name} TEMPLATE ${template}`
				: `CREATE DATABASE ${name}`,
		),
	);
	const url = new URL(inject("postgresAdminUrl"));
	url.pathname = `/${name}`;
	const uri = url.toString();
	return { name, getConnectionUri: () => uri };
}

/** A database with every migration applied: a clone of the run's template. */
export const createTestDatabase = (): Promise<TestDatabase> =>
	createDatabase(TEMPLATE_DATABASE);

/** A database with nothing in it, for a test that applies migrations itself. */
export const createEmptyTestDatabase = (): Promise<TestDatabase> =>
	createDatabase();

/**
 * Drops a test database once every session on it has closed.
 *
 * pg-pool's `end()` resolves when it has asked its clients to end, not when they have, so a
 * database dropped straight after it can still hold their sessions. Postgres would then have to
 * cut them (57P01, "terminating connection due to administrator command"), the pool re-emits it
 * with no listener, and vitest fails the run on an uncaught error after every test passed. Waiting
 * here makes that ordering deterministic, and turns a genuinely leaked connection into a clear
 * failure instead of an intermittent one.
 *
 * Only this database's sessions count: the server is shared with the rest of the run.
 */
export async function stopPostgres(
	database: TestDatabase | undefined,
	timeoutMs = 5_000,
): Promise<void> {
	if (!database) return;
	await withAdmin(async (admin) => {
		const deadline = Date.now() + timeoutMs;
		for (;;) {
			const { rows } = await admin.query<{ open: number }>(
				`SELECT count(*)::int AS open FROM pg_stat_activity WHERE backend_type = 'client backend' AND datname = $1`,
				[database.name],
			);
			const open = rows[0].open;
			if (open === 0) break;
			if (Date.now() > deadline)
				throw new Error(
					`${open} Postgres connection(s) still open on ${database.name} at teardown — a pool or client was not ended`,
				);
			await new Promise((resolve) => setTimeout(resolve, 20));
		}
		await admin.query(`DROP DATABASE ${database.name}`);
	});
}
