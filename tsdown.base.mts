// The build contract of the published `packages/*` libraries, stated once. Each package's
// `tsdown.config.mts` passes its own `entry` (and the few settings that differ) to `libraryConfig`.
//
// This file imports nothing, `tsdown` included: the root workspace does not depend on tsdown, and a
// package's build must not depend on what the root installs. The package's own config wraps the
// result in tsdown's `defineConfig`, which is where it is type-checked.
//
// Every image that builds a package copies this file next to `tsconfig.base.json` (the Dockerfiles'
// first COPY): a package config that cannot import it fails the build.

type LibraryDefaults = {
	format: ("esm" | "cjs")[];
	platform: "node";
	target: string;
	sourcemap: boolean;
	clean: boolean;
	tsconfig: string;
	outExtensions: (context: { format: string }) => { js: string; dts: string };
	dts: { generator: "oxc" };
};

const libraryDefaults: LibraryDefaults = {
	format: ["esm", "cjs"],
	platform: "node",
	target: "es2022",
	sourcemap: true,
	clean: true,
	tsconfig: "./tsconfig.json",
	// The file names package.json `exports` (and `bin`) names: .mjs/.d.mts for ESM, .js/.d.ts for CJS.
	outExtensions: ({ format }) => ({
		js: format === "es" ? ".mjs" : ".js",
		dts: format === "es" ? ".d.mts" : ".d.ts",
	}),
	// Declarations from each source file alone (isolatedDeclarations): no TypeScript compiler involved,
	// so the build does not depend on its API. An export without explicit types fails the build.
	dts: { generator: "oxc" },
};

/**
 * The name a package's sources use for their own version: `declare const __GIANO_PACKAGE_VERSION__:
 * string`. The build replaces it with the `version` of the package's `package.json`, so what a
 * package reports about itself (the connector's `sdkVersion` in the handshake) is the version that
 * was published, not a constant someone has to remember to edit.
 *
 * Spread the result into the package's `libraryConfig` options, and give the same `define` to the
 * package's vitest config so its tests run the same substitution.
 */
export function packageVersionDefine(version: string): {
	define: { __GIANO_PACKAGE_VERSION__: string };
} {
	if (!/^\d+\.\d+\.\d+/.test(version))
		throw new Error(`not a package version: ${JSON.stringify(version)}`);
	return { define: { __GIANO_PACKAGE_VERSION__: JSON.stringify(version) } };
}

/** The shared library build, with `options` (at least `entry`) laid over it. */
export function libraryConfig<T extends { entry: Record<string, string> }>(
	options: T,
): Omit<LibraryDefaults, keyof T> & T {
	return { ...libraryDefaults, ...options };
}
