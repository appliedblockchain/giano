import { fileURLToPath } from "node:url";
import { PostgreSqlContainer } from "@testcontainers/postgresql";
import pg from "pg";
import type { TestProject } from "vitest/node";
import { runMigrations } from "../src/migrate.js";
import { TEMPLATE_DATABASE } from "./postgres-template.js";

/**
 * One Postgres for the whole run.
 *
 * Starting a container per test file (and per stack inside a file) was most of the suite's time.
 * This starts one, applies every migration once to a template database, and hands the tests the
 * server's address: each stack then clones the template (`test/postgres.ts`), which is a file copy
 * and takes a fraction of the time the migrations do.
 *
 * Tests stay as isolated as they were: a database of their own, with its own tables, sessions
 * counted per database, and advisory locks, which Postgres scopes to a database.
 */

export default async function setup(project: TestProject) {
	const container = await new PostgreSqlContainer("postgres:17-alpine").start();
	const adminUrl = container.getConnectionUri();

	const admin = new pg.Client({ connectionString: adminUrl });
	await admin.connect();
	try {
		await admin.query(`CREATE DATABASE ${TEMPLATE_DATABASE}`);
	} finally {
		await admin.end();
	}
	const templateUrl = new URL(adminUrl);
	templateUrl.pathname = `/${TEMPLATE_DATABASE}`;
	// The migrations directory by its path: this file runs in vitest's own process.
	await runMigrations(
		templateUrl.toString(),
		fileURLToPath(new URL("../migrations", import.meta.url)),
	);

	project.provide("postgresAdminUrl", adminUrl);

	return async () => {
		await container.stop();
	};
}
