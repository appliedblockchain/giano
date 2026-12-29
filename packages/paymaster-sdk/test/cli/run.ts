import { spawn } from "node:child_process";
import { resolve } from "node:path";

const PACKAGE = resolve(__dirname, "../..");

export type CliResult = {
	stdout: string;
	stderr: string;
	/** The process exit code. */
	code: number | null;
};

/**
 * Runs `giano-paymaster` (or another entry of this package) from source as its own process, with only the environment given: nothing
 * of the developer's shell (an `RPC_URL`, a key) reaches it.
 */
export function runCli(
	args: readonly string[],
	env: Record<string, string> = {},
	/** The program: the operator CLI, or the walkthrough (`demo/cli.ts`). */
	entry = "cli/index.ts",
): Promise<CliResult> {
	return new Promise((resolvePromise, reject) => {
		const child = spawn(process.execPath, ["--import", "tsx", entry, ...args], {
			cwd: PACKAGE,
			env: { PATH: process.env.PATH ?? "", ...env },
			stdio: ["ignore", "pipe", "pipe"],
		});
		let stdout = "";
		let stderr = "";
		child.stdout.on("data", (chunk) => {
			stdout += chunk;
		});
		child.stderr.on("data", (chunk) => {
			stderr += chunk;
		});
		child.on("error", reject);
		child.on("close", (code) => resolvePromise({ stdout, stderr, code }));
	});
}
