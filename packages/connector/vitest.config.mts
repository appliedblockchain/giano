import { defineConfig } from "vitest/config";
import { packageVersionDefine } from "../../tsdown.base.mts";
import packageJson from "./package.json" with { type: "json" };

export default defineConfig({
	// The same substitution the build makes: the sources read the package's own version.
	...packageVersionDefine(packageJson.version),
	test: {
		include: ["test/**/*.test.ts"],
		environment: "node",
	},
});
