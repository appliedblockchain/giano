import { getAddress } from "viem";
import { formatDuration, TIMELOCKED_FUNCTION_NAMES } from "../../timelock";
import { deployTimelock } from "../deploy";
import { KEY_ENV } from "../keys";
import { isContractAccount } from "../preflight";
import { writeRecord } from "../records";
import type { Cli } from "./context";

/**
 * `timelock`: deploys the GianoTimelock with one delay per timelocked paymaster function. The header of deploy/cli.ts documents the
 * command and its flags; the order of the checks below is deliberate.
 */
export async function run(cli: Cli): Promise<void> {
	const {
		values,
		log,
		timelockDelays,
		roleAdminClient,
		paymasterProxy,
		resolveNetwork,
		chainRecord,
		rpcSigner,
		connect,
		release,
	} = cli;
	const { chainId, chain, transport, publicClient, local } = await connect(
		rpcSigner(KEY_ENV.roleAdmin),
	);
	const walletClient = await roleAdminClient(chain, transport, local);
	const target = resolveNetwork(chainId, local);
	const record = chainRecord(chainId, target);
	const params = {
		paymaster: await paymasterProxy(publicClient, record, target),
		proposers: (values.proposer ?? []).map((p) => getAddress(p)),
		executors: (values.executor ?? []).map((e) => getAddress(e)),
		delays: timelockDelays(),
	};
	for (const proposer of params.proposers)
		if (!isContractAccount(await publicClient.getCode({ address: proposer })))
			log(
				`  ⚠ proposer ${proposer} is a key (no code, or only an EIP-7702 delegation): one key can queue anything. Use a Safe outside local testing (G9 R3); the hand-off refuses it on a mainnet.`,
			);
	log(
		`timelock for ${params.paymaster}: minDelay ${formatDuration(params.delays.minDelay)}; ${TIMELOCKED_FUNCTION_NAMES.map((n) => `${n} ${formatDuration(params.delays[n])}`).join(", ")}`,
	);
	const deployed = await deployTimelock(
		{ publicClient, walletClient, log },
		release(local),
		params,
	);
	record.timelock = {
		...deployed,
		proposers: params.proposers,
		executors: params.executors,
		delays: params.delays,
	};
	log(`recorded in ${writeRecord(record, values["record-dir"])}`);
	log(
		`Next: \`handoff --timelock ${deployed.address}\` gives it the timelocked roles; then run doctor chain --timelock ${deployed.address}.`,
	);
}
