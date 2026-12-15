import { defineConfig } from "tsdown";

// One entry per subpath export in package.json. The package is private (never published), and its only
// consumers are Giano's ESM services, so the build emits ESM only.
export default defineConfig({
	entry: {
		"core/index": "src/core/index.ts",
		"aws/index": "src/aws/index.ts",
		"aws/viem": "src/aws/viem.ts",
		"viem/index": "src/viem/index.ts",
		"mock/index": "src/mock/index.ts",
		"mock/viem": "src/mock/viem.ts",
	},
	format: ["esm"],
	platform: "node",
	target: "es2022",
	sourcemap: true,
	clean: true,
	tsconfig: "./tsconfig.json",
	outExtensions: () => ({ js: ".mjs", dts: ".d.mts" }),
	// Declarations from each source file alone (isolatedDeclarations), as in the published packages.
	dts: { generator: "oxc" },
});
