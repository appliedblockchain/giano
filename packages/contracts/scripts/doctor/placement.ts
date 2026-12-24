/** Where each contract sits against the addresses its chain profile and record expect. */
import { classDeployer, type NetworkClass } from "../../deploy/config";
import { placements, undeclaredDeviations } from "../../deploy/plan";
import type { ChainProfile } from "../../deploy/profiles";
import { readRecord } from "../../deploy/records";
import { inUse } from "./contracts";
import { report, section } from "./report";

/**
 * Whether each address in use is the deterministic one. Without a profile this is information for
 * every configured class; with one, a mainnet address that is neither deterministic nor a
 * deviation the record lists fails the run.
 */
export function reportPlacement(
	chainId: number,
	profile: ChainProfile | undefined,
): void {
	section("Address placement");
	const classes: NetworkClass[] = profile
		? [profile.network]
		: ["mainnet", "testnet", "local"];
	const record = readRecord(chainId);
	for (const network of classes) {
		const deployer = classDeployer(network);
		if (!deployer) {
			report(
				"info",
				`${network} class`,
				"canonical deployer not configured; no deterministic addresses to compare with",
			);
			continue;
		}
		const inUsePlacements = placements(inUse, deployer, record.upgrades);
		for (const p of inUsePlacements)
			report(
				"info",
				`${p.key} is ${p.deterministic ? "" : "NOT "}the ${network} deterministic address`,
				p.deterministic
					? p.address
					: `${p.address}, deterministic ${p.expected}`,
			);
		if (profile) {
			const undeclared = undeclaredDeviations(inUsePlacements, record, {
				confirmedOnly: network === "mainnet",
			});
			for (const p of undeclared)
				report(
					network === "mainnet" ? "fail" : "warn",
					`undeclared ${network} deviation: ${p.key}`,
					`${p.address} is not the deterministic ${p.expected}, and deployments/${chainId}.json lists no ${network === "mainnet" ? "confirmed " : ""}deviation for it`,
				);
			if (!undeclared.length)
				report("ok", "every non-deterministic address is a recorded deviation");
		}
	}
}
