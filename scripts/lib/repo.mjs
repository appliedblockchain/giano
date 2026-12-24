// Where the repository is, for the scripts under scripts/. No dependencies.

import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** The repository root: the directory that holds `scripts/`. */
export const ROOT = resolve(
	dirname(fileURLToPath(import.meta.url)),
	"..",
	"..",
);
