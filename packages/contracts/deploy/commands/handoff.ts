import { getAddress } from "viem";
import { gianoTimelockAbi } from "../../generated";
import { waitForReceipt } from "../../receipt";
import type { TimelockDelays } from "../../timelock";
import { planHandOff } from "../deploy";
import { KEY_ENV } from "../keys";
import {
	handOffProblems,
	handOffScanStart,
	scanStartProblem,
	timelockMismatch,
} from "../preflight";
import type { Cli } from "./context";

/**
 * `handoff`: gives the timelock every timelocked role; plans it, or sends it (`--execute`). The header of deploy/cli.ts documents the
 * command and its flags; the order of the checks below is deliberate.
 */
export async function run(cli: Cli): Promise<void> {
	const {
		values,
		log,
		address,
		roleAdminClient,
		paymasterProxy,
		resolveNetwork,
		chainRecord,
		writeSafeJson,
		rpcSigner,
		connect,
	} = cli;
	// Only --execute sends from ROLE_ADMIN. The plan only reads, so it needs no key and goes
	// unsigned: ROLE_ADMIN may be a Safe, which has none.
	if (values["signed-rpc"] && !values.execute)
		log(
			"--signed-rpc: the plan only reads, so its requests go unsigned; --execute signs with ROLE_ADMIN_PRIVATE_KEY",
		);
	const { chainId, chain, transport, publicClient, local } = await connect(
		values.execute ? rpcSigner(KEY_ENV.roleAdmin) : undefined,
	);
	const target = resolveNetwork(chainId, local);
	const record = chainRecord(chainId, target);
	const proxy = await paymasterProxy(publicClient, record, target);
	const timelock = address("timelock");
	// A typo here would hand the paymaster to an address nobody controls, irreversibly.
	try {
		await publicClient.readContract({
			address: timelock,
			abi: gianoTimelockAbi,
			functionName: "getEffectiveDelay",
			args: [proxy, "0x00000000"],
		});
	} catch {
		throw new Error(
			`${timelock} is not a GianoTimelock on chain ${chainId}; refusing to hand it the paymaster`,
		);
	}
	// The hand-off renounces ROLE_ADMIN and cannot be undone. Only the published timelock may
	// receive the roles: a second one with the same proposers and delays would pass every check
	// below and leave the timelock that doctor and tenants rely on holding nothing.
	const mismatch = timelockMismatch(timelock, {
		profile: target.profile?.timelock?.address ?? undefined,
		record: record.timelock?.address,
	});
	if (mismatch)
		throw new Error(
			`${mismatch} on chain ${chainId}; refusing to hand it the paymaster`,
		);
	// Then check it against what was published (the profile's timelock section, else the
	// record's) before planning a call.
	const recorded =
		record.timelock &&
		getAddress(record.timelock.address) === getAddress(timelock)
			? record.timelock
			: undefined;
	const published = target.profile?.timelock ?? recorded;
	if (!published)
		throw new Error(
			`no published timelock configuration for chain ${chainId} (a profile's timelock section, or the record of \`deploy:cli timelock\`); refusing to hand off to an unverified timelock`,
		);
	const deployedIn = handOffScanStart({
		recordedTransaction: Boolean(recorded?.transactionHash),
		deployedAt: recorded?.transactionHash
			? (
					await publicClient
						.getTransactionReceipt({ hash: recorded.transactionHash })
						.catch(() => undefined)
				)?.blockNumber
			: undefined,
		fromBlock: values["from-block"],
	});
	// A --from-block start is checked against the chain itself: the timelock had no code before
	// it. With only the profile naming the timelock, nothing else bounds it.
	const startProblem =
		values["from-block"] !== undefined && deployedIn !== undefined
			? await scanStartProblem(publicClient, timelock, deployedIn)
			: undefined;
	const problems = [
		...(startProblem ? [startProblem] : []),
		...(await handOffProblems(publicClient, {
			network: target.network,
			proxy,
			timelock,
			published: {
				proposers: published.proposers,
				executors: published.executors,
				delays: published.delays as Partial<TimelockDelays>,
				fromBlock: deployedIn,
				recordedTransaction: Boolean(recorded?.transactionHash),
			},
		})),
	];
	if (problems.length)
		throw new Error(
			`refusing to hand ${proxy} to ${timelock}:\n  ${problems.join("\n  ")}`,
		);
	log(
		`  ✓ ${timelock} is a release GianoTimelock with the published proposers, executors and delays`,
	);
	const walletClient =
		values.execute || values.impersonate
			? await roleAdminClient(chain, transport, local)
			: undefined;
	const from = walletClient
		? walletClient.account.address
		: address("role-admin");
	const calls = await planHandOff(publicClient, proxy, timelock, from);
	if (calls.length === 0) {
		log(`nothing to do: ${timelock} already holds every timelocked role alone`);
		return;
	}
	log(`hand-off of ${proxy} to ${timelock}, sent by ${from}:`);
	for (const [i, call] of calls.entries())
		log(`  ${i + 1}. ${call.description}\n     ${call.data}`);
	writeSafeJson({
		version: "1.0",
		chainId: String(chainId),
		createdAt: Date.now(),
		meta: {
			name: "Giano paymaster timelock hand-off",
			description: `Give ${timelock} every timelocked role on ${proxy}; the sender renounces ROLE_ADMIN last.`,
		},
		transactions: calls.map((call) => ({
			to: proxy,
			value: "0",
			data: call.data,
		})),
	});
	if (!values.execute || !walletClient) {
		log(
			"Not sent. Rerun with --execute to send these from ROLE_ADMIN_PRIVATE_KEY.",
		);
		return;
	}
	for (const call of calls) {
		const hash = await walletClient.sendTransaction({
			to: proxy,
			data: call.data,
		});
		const receipt = await waitForReceipt(publicClient, { hash });
		if (receipt.status !== "success")
			throw new Error(`${call.description} reverted (${hash})`);
		log(`  + ${call.description}  ${hash}`);
	}
	const remaining = await planHandOff(publicClient, proxy, timelock, from);
	if (remaining.length)
		throw new Error(
			`the hand-off did not complete: ${remaining.map((c) => c.description).join("; ")}`,
		);
	log(
		`${timelock} now holds every timelocked role alone. Verify with doctor chain --timelock ${timelock}.`,
	);
}
