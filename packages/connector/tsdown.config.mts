import { defineConfig } from "tsdown";
import { libraryConfig } from "../../tsdown.base.mts";

export default defineConfig(
	libraryConfig({ entry: { index: "src/index.ts" } }),
);
