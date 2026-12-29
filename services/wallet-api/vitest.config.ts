import { defineConfig } from "vitest/config";

export default defineConfig({
	test: {
		include: ["test/**/*.test.ts"],
		// One Postgres for the run; each test stack clones its migrated template (test/postgres.ts).
		globalSetup: ["test/global-setup.ts"],
		testTimeout: 30_000,
		hookTimeout: 120_000,
		pool: "forks",
		poolOptions: { forks: { singleFork: true } },
	},
});
