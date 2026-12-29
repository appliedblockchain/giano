import { defineConfig } from "tsdown";
import { libraryConfig } from "../../tsdown.base.mts";

export default defineConfig(
	libraryConfig({
		entry: { index: "src/index.ts", react: "src/react.ts" },
		deps: { neverBundle: ["react"] },
	}),
);
