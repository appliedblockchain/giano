import { defineConfig } from "tsdown";
import { libraryConfig, packageVersionDefine } from "../../tsdown.base.mts";
import packageJson from "./package.json" with { type: "json" };

export default defineConfig(
	libraryConfig({
		entry: { index: "src/index.ts" },
		// The connector reports its own version in the transport handshake (`sdkVersion`).
		...packageVersionDefine(packageJson.version),
	}),
);
