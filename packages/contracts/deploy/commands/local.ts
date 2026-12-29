import { createTestClient } from "viem";
import { DEPLOYERS } from "../config";
import { installCreateX, installEntryPoint } from "../local";
import type { Cli } from "./context";

/**
 * `install-createx` and `install-entrypoint`: the infrastructure a public chain already has, on a
 * local chain only. The header of deploy/cli.ts documents the
 * command and its flags; the order of the checks below is deliberate.
 */
export async function run(cli: Cli): Promise<void> {
	const { command, log, connect, localOnly } = cli;
	const { chain, transport, publicClient, local } = await connect();
	localOnly(local, command);
	const testClient = createTestClient({ chain, transport, mode: "anvil" });
	if (command === "install-createx")
		await installCreateX(publicClient, testClient, log);
	else await installEntryPoint(publicClient, testClient, DEPLOYERS.local, log);
}
