/**
 * `process.env.X` in the SPA is not Node's: serve.mjs gives esbuild a `define` for each variable
 * the SPA reads, and esbuild replaces the expression with its value when it bundles (see the
 * `define` block in serve.mjs). This declaration only gives the type checker that shape.
 */
declare const process: {
	readonly env: Readonly<Record<string, string | undefined>>;
};
