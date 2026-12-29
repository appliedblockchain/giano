import { getAddress, zeroAddress } from "viem";
import { classDeployer, LABELS } from "../config";
import { create3Address } from "../create3";
import { deployTestToken } from "../deploy";
import { testTokenProblem } from "../preflight";
import type { Cli } from "./context";

/**
 * `test-token`: the test ERC-20 alone, for the reference dApp. The header of deploy/cli.ts documents the
 * command and its flags; the order of the checks below is deliberate.
 */
export async function run(cli: Cli): Promise<void> {
	const { values, log, address, deployerContext, release, save } = cli;
	const ctx = await deployerContext({ verifyOnly: true });
	const problem = testTokenProblem({
		chainId: ctx.chainId,
		network: ctx.network,
		local: ctx.local,
		signer: ctx.walletClient?.account.address,
		canonical: classDeployer(ctx.network),
	});
	if (problem) throw new Error(problem);
	// The holder only receives the initial supply when the token is deployed: it is neither part
	// of the CREATE3 address nor of the runtime code, so a verify-only run does not need it, and
	// a rerun over an existing token cannot apply or check it.
	const existing = await ctx.publicClient.getCode({
		address: create3Address(ctx.deployer, LABELS.testErc20),
	});
	const deployed = Boolean(existing && existing !== "0x");
	if (deployed && values.holder)
		log(
			`  note: the test ERC-20 is already deployed; --holder ${getAddress(values.holder)} is ignored (only the deploying run mints the supply)`,
		);
	if (!deployed && ctx.walletClient && !values.holder)
		throw new Error(
			"--holder is required to deploy the test ERC-20 (it receives the initial supply)",
		);
	// The profile's release, as `core`: both chains must get the same bytecode at the same address.
	await deployTestToken(
		ctx,
		release(ctx.local, ctx.target),
		values.holder ? address("holder") : zeroAddress,
	);
	save(ctx);
}
