import { defineConfig } from "tsdown";
import { libraryConfig } from "../../tsdown.base.mts";

export default defineConfig(
	libraryConfig({
		entry: { index: "index.ts" },
		tsconfig: "./tsconfig.build.json",
	}),
);
