import { defineConfig } from "tsdown";
import { libraryConfig } from "../../tsdown.base.mts";

// Two builds rather than one: declarations are for the library, and the CLI is an executable that
// nothing imports. `cli` is a second entry rather than a separate package: it is a thin shell over
// the same client, and splitting it would mean versioning the two in step forever.
export default defineConfig([
	libraryConfig({ entry: { index: "src/index.ts" } }),
	libraryConfig({ entry: { cli: "cli/index.ts" }, clean: false, dts: false }),
]);
