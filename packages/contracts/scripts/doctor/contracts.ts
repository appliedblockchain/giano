/** On-chain code: whether an address has any, which release it is, and the P-256 verifier. */
import { concat, type JsonRpcProvider, keccak256, toBeHex } from "ethers";
import { P256_VERIFIER_ADDRESS } from "../../deploy/p256";
import type { CoreKey } from "../../deploy/plan";
import { type ReleaseContractName, releaseOf } from "../../release-code";

import { report } from "./report";

export const RIP7212_PRECOMPILE = "0x0000000000000000000000000000000000000100";

/** First valid Wycheproof P-256 vector (from lib/p256-verifier/test/P256Verifier.t.sol). */
export const P256_VECTOR = {
	hash: "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023",
	r: 19738613187745101558623338726804762177711919211234071563652772152683725073944n,
	s: 34753961278895633991577816754222591531863837041401341770838584739693604822390n,
	x: 18614955573315897657680976650685450080931919913269223958732452353593824192568n,
	y: 90223116347859880166570198725387569567414254547569925327988539833150573990206n,
};

export async function hasCode(
	provider: JsonRpcProvider,
	address: string,
): Promise<boolean> {
	const code = await provider.getCode(address);
	return code !== undefined && code !== "0x";
}

/** The core contract addresses this run found in use, for the placement report. */
export const inUse: Partial<Record<CoreKey, `0x${string}`>> = {};

/**
 * An address does not commit to code: the code there must be a release's `contract`, matched by
 * its release fingerprint (releaseOf) wherever it sits. Returns whether it is.
 */
export async function reportReleaseCode(
	provider: JsonRpcProvider,
	address: string,
	contract: ReleaseContractName,
	what: string,
): Promise<boolean> {
	const code = (await provider.getCode(address)) as `0x${string}`;
	if (!code || code === "0x") return false;
	const match = releaseOf(contract, code, address as `0x${string}`);
	if (match)
		report("ok", `${what} runs release code`, `${contract} ${match.release}`);
	else
		report(
			"fail",
			`${what} does NOT run release code`,
			`codehash ${keccak256(code)} at ${address} matches no release's ${contract} (MC-19)`,
		);
	return Boolean(match);
}

/** Returns 'precompile' | 'verifier' | 'none' — how (if at all) this chain can verify P-256 sigs. */
export async function checkP256(
	provider: JsonRpcProvider,
): Promise<"precompile" | "verifier" | "none"> {
	const input = concat([
		P256_VECTOR.hash,
		toBeHex(P256_VECTOR.r, 32),
		toBeHex(P256_VECTOR.s, 32),
		toBeHex(P256_VECTOR.x, 32),
		toBeHex(P256_VECTOR.y, 32),
	]);
	const returnsOne = (result: string) => /^0x0{63}1$/.test(result);

	try {
		const precompileResult = await provider.call({
			to: RIP7212_PRECOMPILE,
			data: input,
		});
		if (returnsOne(precompileResult)) return "precompile";
	} catch {
		/* precompile absent — fall through */
	}
	try {
		if (await hasCode(provider, P256_VERIFIER_ADDRESS)) {
			const verifierResult = await provider.call({
				to: P256_VERIFIER_ADDRESS,
				data: input,
			});
			if (returnsOne(verifierResult)) return "verifier";
		}
	} catch {
		/* verifier absent */
	}
	return "none";
}
