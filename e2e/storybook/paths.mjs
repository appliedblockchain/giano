import { fileURLToPath } from "node:url";

/** Everything generated, never committed: `capture` is written by Playwright, `site` by build-site.mjs. */
export const OUT_DIR = fileURLToPath(new URL("./.out/", import.meta.url));
export const CAPTURE_DIR = `${OUT_DIR}capture/`;
export const SITE_DIR = `${OUT_DIR}site/`;
export const MANIFEST = `${CAPTURE_DIR}manifest.json`;

export const THEMES = /** @type {const} */ (["light", "dark"]);

/**
 * A screenshot's file name.
 * @param {string} lane @param {string} screen @param {"light" | "dark"} theme
 */
export const imageName = (lane, screen, theme) =>
	`${lane}--${screen}--${theme}.png`;
