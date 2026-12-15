import { defineConfig } from "@playwright/test";

import { loopbackOf, ORIGINS, portOf } from "./origins.mjs";

/** `DEMO=1` adds the reference dApp's project and dev server (see `pnpm test:demo`). */
const DEMO = process.env.DEMO === "1";
/**
 * `LEGACY=1` adds the legacy-migration reference app's project and server (see `pnpm test:legacy`).
 * It needs the stack's `legacy` compose profile.
 */
const LEGACY = process.env.LEGACY === "1";

/**
 * Two-tenant, four-origin topology against ONE shared backend stack
 * (deploy/docker-compose.e2e.yml):
 *  - tenant "stock": dApp http://app.localhost     → wallet http://wallet.localhost
 *                    (Giano's stock wallet-web container)
 *  - tenant "byo":   dApp http://app-byo.localhost → wallet http://wallet-byo.localhost
 *                    (tenant-built vanilla-TS fixture, e2e/wallet-byo/)
 * Those names are served by portless on port 80 (see origins.mjs and portless-setup.mjs),
 * which is why no origin here carries a port.
 * WebAuthn uses the CDP virtual authenticator on the popup page — Chromium-only.
 */
export default defineConfig({
	testDir: "./tests",
	timeout: 120_000,
	forbidOnly: !!process.env.CI,
	retries: process.env.CI ? 1 : 0,
	workers: 1, // one shared backend + stateful wallet popups — serialize
	// CI splits the suite by single test across two jobs, so each test must pass without data an
	// earlier test created, unless both are in a serial block. See README "Every test must pass on its own".
	// Registers the demo's names with portless and refuses to start until they answer.
	globalSetup: "./portless-setup.mjs",
	use: {
		baseURL: process.env.DAPP_URL ?? ORIGINS.dapp,
		trace: "retain-on-failure",
	},
	projects: [
		{
			name: "chromium",
			use: { browserName: "chromium" },
			// The reference dApps' specs live under tests/demo and tests/legacy and run only in the opt-in
			// projects below.
			testIgnore: [/tests\/demo\//, /tests\/legacy\//],
		},
		// Opt-in (`pnpm test:demo`, DEMO=1): drives the reference dApp (services/custom-example) on its own
		// origin. Defined only when asked for, so `pnpm test` neither starts the demo nor depends on it.
		...(DEMO
			? [
					{
						name: "demo",
						use: { browserName: "chromium" as const, baseURL: ORIGINS.demo },
						testMatch: /tests\/demo\/.*\.spec\.ts/,
					},
				]
			: []),
		// Opt-in (`pnpm test:legacy`, LEGACY=1): drives the legacy-migration reference app
		// (demos/legacy-migration) on its own origin, against the stack's `legacy` profile.
		...(LEGACY
			? [
					{
						name: "legacy",
						use: { browserName: "chromium" as const, baseURL: ORIGINS.escrow },
						testMatch: /tests\/legacy\/.*\.spec\.ts/,
						timeout: 240_000,
					},
				]
			: []),
	],
	// The fixtures listen on fixed loopback ports and portless publishes each one under a
	// name; `url` below is deliberately the loopback address rather than the name, so that
	// this readiness check tests the fixture alone and stays independent of both the proxy
	// and the order Playwright runs `webServer` and `globalSetup` in. portless-setup.mjs is
	// what proves the names themselves resolve.
	webServer: [
		{
			// tenant A dApp
			command: "node dapp/serve.mjs",
			env: {
				DAPP_PORT: String(portOf("app")),
				WALLET_URL: process.env.WALLET_URL ?? ORIGINS.wallet,
			},
			url: loopbackOf("app"),
			reuseExistingServer: true,
		},
		{
			// tenant B dApp (same fixture, different wallet origin)
			command: "node dapp/serve.mjs",
			env: {
				DAPP_PORT: String(portOf("app-byo")),
				WALLET_URL: process.env.WALLET_BYO_URL ?? ORIGINS.walletByo,
			},
			url: loopbackOf("app-byo"),
			reuseExistingServer: true,
		},
		{
			// tenant B wallet origin (BYO UI + /api proxy to the wallet-api container)
			command: "node wallet-byo/serve.mjs",
			env: {
				BYO_WALLET_PORT: String(portOf("wallet-byo")),
				WALLET_API_UPSTREAM:
					process.env.WALLET_API_UPSTREAM ?? loopbackOf("api"),
			},
			url: loopbackOf("wallet-byo"),
			reuseExistingServer: true,
		},
		...(DEMO
			? [
					{
						// the reference dApp, tenant stock, on its own name (http://demo.localhost)
						command: "pnpm -C services/custom-example dev:stock",
						cwd: "..",
						url: loopbackOf("demo"),
						reuseExistingServer: true,
						timeout: 120_000,
					},
					{
						// the reference dApp, tenant byo, on its own name (http://demo-byo.localhost)
						command: "pnpm -C services/custom-example dev:byo",
						cwd: "..",
						url: loopbackOf("demo-byo"),
						reuseExistingServer: true,
						timeout: 120_000,
					},
				]
			: []),
		...(LEGACY
			? [
					{
						// the legacy-migration reference app (http://escrow.localhost), with a fresh store
						command:
							"pnpm -F @appliedblockchain/giano-legacy-migration-example dev",
						cwd: "..",
						env: {
							DATA_DIR: `${process.env.TMPDIR ?? "/tmp"}/escrow-market-e2e-${Date.now()}`,
						},
						url: `${loopbackOf("escrow")}/api/config`,
						reuseExistingServer: true,
						timeout: 120_000,
					},
				]
			: []),
	],
});
