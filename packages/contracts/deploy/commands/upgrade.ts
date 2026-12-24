import { createWalletClient, http } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { gianoPaymasterAbi } from "../../generated";
import { waitForReceipt } from "../../receipt";
import { formatDuration, safeTransactionBatch } from "../../timelock";
import { classDeployer } from "../config";
import {
	deployUpgradeTarget,
	paymasterUpgradeCalldata,
	paymasterUpgradeProposal,
} from "../deploy";
import { placementOf } from "../plan";
import { paymasterParamsOutOfBounds } from "../profiles";
import { signedHttp } from "../signed-rpc";
import type { Cli } from "./context";

/**
 * `upgrade`: deploys the upgrade target, then prints the upgrade call, proposes it to the timelock,
 * or sends it (`--execute`). The header of deploy/cli.ts documents the
 * command and its flags; the order of the checks below is deliberate.
 */
export async function run(cli: Cli): Promise<void> {
	const {
		values,
		log,
		required,
		address,
		paymasterProxy,
		writeSafeJson,
		rpcSigner,
		upgraderPrivateKey,
		deployerContext,
		upgradeSignerGuard,
		release,
		save,
	} = cli;
	const which = required("contract");
	if (which !== "paymaster" && which !== "wallet")
		throw new Error("--contract is paymaster or wallet");
	// The upgrader sends upgradeToAndCall itself, and the RPC keeps `from` only for the key
	// that signed the request. Its key is checked before deployerContext() connects, so a
	// missing key stops the run before the upgrade target is deployed.
	const executes = which === "paymaster" && values.execute && !values.timelock;
	// The key is parsed first, so a malformed key gets this command's message, not viem's.
	const upgraderKey = executes ? upgraderPrivateKey() : undefined;
	const upgraderSigner = executes
		? rpcSigner("UPGRADER_PRIVATE_KEY")
		: undefined;
	const ctx = await deployerContext();
	const of =
		which === "paymaster" ? "paymasterImplementation" : "walletImplementation";
	// An upgrade moves past the profile's release: the latest unless --release says otherwise.
	const selected = release(ctx.local);
	upgradeSignerGuard(ctx, selected, of);
	const target = await deployUpgradeTarget(ctx, selected, of);
	save(ctx);
	if (which === "wallet") {
		log(
			`Accounts move to ${target.address} through their own UUPS upgrade (upgradeToAndCall, signed by an owner).`,
		);
		return;
	}
	const proxy = await paymasterProxy(ctx.publicClient, ctx.record, ctx.target);
	// The upgrade keeps the proxy's storage, and from release v4 on the paymaster refuses
	// overhead parameters outside its bounds only when they are set: a value set earlier stays.
	const [allowance, penalty] = await Promise.all([
		ctx.publicClient.readContract({
			address: proxy,
			abi: gianoPaymasterAbi,
			functionName: "postOpGasAllowance",
		}),
		ctx.publicClient.readContract({
			address: proxy,
			abi: gianoPaymasterAbi,
			functionName: "penaltyBps",
		}),
	]);
	for (const problem of paymasterParamsOutOfBounds({
		postOpGasAllowance: allowance,
		penaltyBps: penalty,
	}))
		log(`  ⚠ ${problem}`);
	const calldata = paymasterUpgradeCalldata(target.address);
	if (values.timelock) {
		const proposal = await paymasterUpgradeProposal(
			ctx.publicClient,
			address("timelock"),
			proxy,
			target.address,
			values.salt as `0x${string}` | undefined,
		);
		log(
			`Timelock proposal ${proposal.id} (delay ${formatDuration(proposal.delay)}):\n  1. a proposer sends to ${proposal.timelock}:\n     ${proposal.schedule}\n  2. after the delay, an executor sends to ${proposal.timelock}:\n     ${proposal.execute}\n  To cancel while it is pending, a canceller sends:\n     ${proposal.cancel}`,
		);
		writeSafeJson(
			safeTransactionBatch(proposal, {
				chainId: ctx.chainId,
				step: "schedule",
				description: `Upgrade the Giano paymaster ${proxy} to ${target.address}`,
			}),
		);
		return;
	}
	if (!upgraderKey) {
		log(
			`To upgrade, the UPGRADER_ROLE holder sends to ${proxy}:\n  ${calldata}`,
		);
		return;
	}
	const upgrader = createWalletClient({
		chain: ctx.chain,
		transport: upgraderSigner
			? signedHttp(required("rpc"), {
					chainId: ctx.chainId,
					signer: upgraderSigner,
				})
			: http(required("rpc")),
		account: privateKeyToAccount(upgraderKey),
	});
	const role = await ctx.publicClient.readContract({
		address: proxy,
		abi: gianoPaymasterAbi,
		functionName: "UPGRADER_ROLE",
	});
	const allowed = await ctx.publicClient.readContract({
		address: proxy,
		abi: gianoPaymasterAbi,
		functionName: "hasRole",
		args: [role, upgrader.account.address],
	});
	if (!allowed)
		throw new Error(
			`${upgrader.account.address} does not hold UPGRADER_ROLE on ${proxy}`,
		);
	const hash = await upgrader.sendTransaction({
		to: proxy,
		data: calldata,
	});
	const receipt = await waitForReceipt(ctx.publicClient, {
		hash,
	});
	if (receipt.status !== "success")
		throw new Error(`upgradeToAndCall reverted (${hash})`);
	// Recorded with its placement: at CREATE3(Canonical Deployer, versioned label) the upgrade is
	// deterministic, and planCore and doctor read it as expected, not as a deviation.
	ctx.record.contracts.paymasterImplementation = {
		...target,
		...placementOf(
			"paymasterImplementation",
			target.address,
			classDeployer(ctx.network),
			ctx.record.upgrades,
		),
	};
	save(ctx);
	log(`Upgraded ${proxy} to ${target.address} (${hash})`);
}
