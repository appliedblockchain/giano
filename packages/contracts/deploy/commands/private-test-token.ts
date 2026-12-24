import { classDeployer } from "../config";
import { deployPrivateTestToken } from "../deploy";
import { privateTestTokenProblem } from "../preflight";
import type { Cli } from "./context";

/**
 * `private-test-token`: the private test token alone, where the chain profile opts in. The header of deploy/cli.ts documents the
 * command and its flags; the order of the checks below is deliberate.
 */
export async function run(cli: Cli): Promise<void> {
	const { deployerContext, save } = cli;
	const ctx = await deployerContext({ verifyOnly: true });
	const problem = privateTestTokenProblem({
		chainId: ctx.chainId,
		network: ctx.network,
		local: ctx.local,
		optIn: ctx.target.profile?.privateTestErc20,
		signer: ctx.walletClient?.account.address,
		canonical: classDeployer(ctx.network),
	});
	if (problem) throw new Error(problem);
	await deployPrivateTestToken(ctx);
	save(ctx);
}
