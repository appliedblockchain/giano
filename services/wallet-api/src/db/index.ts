import { drizzle } from "drizzle-orm/node-postgres";
import pg from "pg";
import * as schema from "./schema.js";

export type Db = ReturnType<typeof createDb>["db"];

/** The handle a `db.transaction` callback receives. */
export type Tx = Parameters<Parameters<Db["transaction"]>[0]>[0];

export function createDb(databaseUrl: string) {
	const pool = new pg.Pool({ connectionString: databaseUrl, max: 10 });
	const db = drizzle(pool, { schema });
	return { db, pool };
}

export { schema };
