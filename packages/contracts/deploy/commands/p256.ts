import { deployP256Verifier } from "../p256";
import type { Cli } from "./context";

/**
 * `p256`: the optional daimo P-256 verifier (a gas optimisation, never a requirement). The header of deploy/cli.ts documents the
 * command and its flags; the order of the checks below is deliberate.
 */
export async function run(cli: Cli): Promise<void> {
	const { log, deployerContext, signer } = cli;
	const ctx = await deployerContext();
	await deployP256Verifier(ctx.publicClient, signer(ctx), log);
}
