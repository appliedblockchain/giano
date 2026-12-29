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

/** The shared library build, with `options` (at least `entry`) laid over it. */
export function libraryConfig<T extends { entry: Record<string, string> }>(
	options: T,
): Omit<LibraryDefaults, keyof T> & T {
	return { ...libraryDefaults, ...options };
}
