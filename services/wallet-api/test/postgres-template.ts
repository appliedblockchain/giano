/**
 * The migrated database every test database is cloned from (`test/global-setup.ts` makes it,
 * `test/postgres.ts` clones it). Nothing connects to it after setup: Postgres refuses to clone a
 * database that has a session.
 */
export const TEMPLATE_DATABASE = "giano_test_template";

declare module "vitest" {
	export interface ProvidedContext {
		/** The server's maintenance database, for creating and dropping test databases. */
		postgresAdminUrl: string;
	}
}
