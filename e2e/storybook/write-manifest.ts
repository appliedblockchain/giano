import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { LANES } from "./flows";
import { CAPTURE_DIR, MANIFEST } from "./paths.mjs";

/**
 * Playwright's global setup: removes the screenshots of an earlier run, so that none is taken for this
 * one's, and writes what the flow scripts declare for build-site.mjs.
 */
export default function writeManifest(): void {
	rmSync(CAPTURE_DIR, { recursive: true, force: true });
	mkdirSync(CAPTURE_DIR, { recursive: true });
	const lanes = LANES.map(({ scenarios: _, ...declared }) => declared);
	writeFileSync(MANIFEST, JSON.stringify({ lanes }, null, "\t"));
}
