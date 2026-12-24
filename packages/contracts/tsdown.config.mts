import { defineConfig } from "tsdown";
import { libraryConfig } from "../../tsdown.base.mts";

export default defineConfig(
	libraryConfig({
		// One file per entry point of package.json `exports`. The subpaths are source files as they
		// are: `./abis` is the generated file, with every ABI. `addresses` and `chains` import no ABI,
		// so neither do their bundles.
		entry: {
			index: "index.ts",
			abis: "generated.ts",
			addresses: "addresses.ts",
			chains: "chains.ts",
			timelock: "timelock.ts",
		},
		tsconfig: "./tsconfig.build.json",
	}),
);
