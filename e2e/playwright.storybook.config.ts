import { defineConfig } from "@playwright/test";

import { loopbackOf, ORIGINS, portOf } from "./origins.mjs";

/**
 * Captures the wallet storybook's screenshots (openspec wallet-storybook) from the stock wallet of the
 * e2e stack. It is not a test suite: a scenario that fails costs only its own screens, and
 * storybook/build-site.mjs says on the page which ones are missing.
 *
 *   pnpm -F @appliedblockchain/giano-e2e storybook
 */
export default defineConfig({
	testDir: "./storybook",
	testMatch: "capture.spec.ts",
	timeout: 180_000,
	expect: { timeout: 30_000 },
	retries: process.env.CI ? 1 : 0,
	workers: 1, // one shared backend, as in playwright.config.ts
	// The manifest first: when the names or the stack do not answer, no earlier screenshots are left.
	globalSetup: ["./storybook/write-manifest.ts", "./portless-setup.mjs"],
	use: {
		browserName: "chromium",
		baseURL: ORIGINS.dapp,
		deviceScaleFactor: 2,
		trace: "retain-on-failure",
	},
	webServer: [
		{
			// The fixture dApp, not the reference demo: the demo installs the published connector, which
			// cannot open a screen that is merged and not released.
			command: "node dapp/serve.mjs",
			env: { DAPP_PORT: String(portOf("app")), WALLET_URL: ORIGINS.wallet },
			url: loopbackOf("app"),
			reuseExistingServer: !process.env.CI,
		},
	],
});
