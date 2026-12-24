// Runs the deploy tooling's tests (`deploy/*.test.ts`) with node's test runner, picking the files by
// name so that a new test file runs without being added to a list:
//
//   node scripts/run-deploy-tests.mjs unit         every test file that is not an integration test
//   node scripts/run-deploy-tests.mjs integration  `integration.test.ts` and `*.integration.test.ts`,
//                                                  which need anvil
//
// `release-compile.test.ts` recompiles every release with solc and has its own script
// (`test:releases`), so neither group takes it. Further arguments go to `node --test`.
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const packageRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const OWN_SCRIPT = new Set(["release-compile.test.ts"]);
const isIntegration = (name) =>
	name === "integration.test.ts" || name.endsWith(".integration.test.ts");

const [group, ...extra] = process.argv.slice(2);
if (group !== "unit" && group !== "integration") {
	console.error(
		"usage: run-deploy-tests.mjs <unit|integration> [node --test arguments]",
	);
	process.exit(2);
}

const files = readdirSync(join(packageRoot, "deploy"))
	.filter((name) => name.endsWith(".test.ts") && !OWN_SCRIPT.has(name))
	.filter((name) => isIntegration(name) === (group === "integration"))
	.sort()
	.map((name) => `deploy/${name}`);
if (files.length === 0) {
	console.error(`no ${group} test file under deploy/`);
	process.exit(1);
}

const result = spawnSync(
	process.execPath,
	["--import", "tsx", "--test", ...extra, ...files],
	{ cwd: packageRoot, stdio: "inherit" },
);
if (result.error) throw result.error;
process.exit(result.status ?? 1);
