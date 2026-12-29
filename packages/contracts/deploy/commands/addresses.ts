import { classDeployer, LABELS, type LabelKey } from "../config";
import { create3Address } from "../create3";
import type { Cli } from "./context";

/**
 * `addresses`: the deterministic CREATE3 addresses of every class whose canonical deployer is
 * configured. No request is sent. The header of deploy/cli.ts documents the
 * command and its flags; the order of the checks below is deliberate.
 */
export async function run(cli: Cli): Promise<void> {
	const { log } = cli;
	for (const network of ["mainnet", "testnet", "local"] as const) {
		const deployer = classDeployer(network);
		log(`${network}: canonical deployer ${deployer ?? "NOT CONFIGURED"}`);
		if (!deployer) continue;
		for (const [key, label] of Object.entries(LABELS) as [LabelKey, string][]) {
			log(`  ${key.padEnd(24)} ${create3Address(deployer, label)}  (${label})`);
		}
	}
	log(
		"These are the deterministic addresses; a chain profile may override single contracts (deploy/chains/).",
	);
}
