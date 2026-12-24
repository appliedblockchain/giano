import { parseEther } from "viem";
import { deployTesting, privateTestErc20Wanted } from "../deploy";
import { testingProblem } from "../preflight";
import type { Cli } from "./context";

/**
 * `testing`: the test fixtures (PrivateERC20, PermissivePaymaster, the private test token), never
 * on a production chain (R-29). The header of deploy/cli.ts documents the
 * command and its flags; the order of the checks below is deliberate.
 */
export async function run(cli: Cli): Promise<void> {
	const { required, address, deployerContext, release, save } = cli;
	const ctx = await deployerContext({ verifyOnly: true });
	const problem = testingProblem(ctx.chainId, ctx.network);
	if (problem) throw new Error(problem);
	await deployTesting(ctx, release(ctx.local, ctx.target), {
		holder: address("holder"),
		owner: address("owner"),
		entryPoint: address("entry-point"),
		fundWei: parseEther(required("fund-eth")),
		privateTestErc20: privateTestErc20Wanted({
			local: ctx.local,
			optIn: ctx.target.profile?.privateTestErc20,
		}),
	});
	save(ctx);
}
