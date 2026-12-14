import { defineConfig } from "vitest/config";

export default defineConfig({
	test: {
		// The upstream unit tests, kept next to their sources as in appliedblockchain/toolbox.
		include: ["src/**/*.test.ts"],
		environment: "node",
	},
});
