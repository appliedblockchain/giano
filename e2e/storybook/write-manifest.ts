import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { LANES } from "./flows";
import { CAPTURE_DIR, MANIFEST } from "./paths.mjs";

/**
 * Playwright's global setup: removes the screenshots of an earlier run, so that none is taken for this
 * one's, and writes for build-site.mjs what the flow scripts declare, and the commit and date of the
 * capture: the page names those, also when it is built later.
 */
export default function writeManifest(): void {
	rmSync(CAPTURE_DIR, { recursive: true, force: true });
	mkdirSync(CAPTURE_DIR, { recursive: true });
	const lanes = LANES.map(({ scenarios: _, ...declared }) => declared);
	const commit = execFileSync("git", ["rev-parse", "HEAD"], {
		encoding: "utf8",
	}).trim();
	const date = new Date().toISOString();
	writeFileSync(MANIFEST, JSON.stringify({ commit, date, lanes }, null, "\t"));
}
