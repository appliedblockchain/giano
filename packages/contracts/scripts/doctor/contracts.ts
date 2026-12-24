/** On-chain code: whether an address has any, which release it is, and the P-256 verifier. */
import {
	type Address,
	concat,
	type Hex,
	keccak256,
	numberToHex,
	type PublicClient,
} from "viem";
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

/** The runtime code at `address`, `0x` when there is none. */
export async function codeAt(
	client: PublicClient,
	address: Address,
): Promise<Hex> {
	return (await client.getCode({ address })) ?? "0x";
}

export async function hasCode(
	client: PublicClient,
	address: Address,
): Promise<boolean> {
	return (await codeAt(client, address)) !== "0x";
}

/** The core contract addresses this run found in use, for the placement report. */
export const inUse: Partial<Record<CoreKey, `0x${string}`>> = {};

/**
 * An address does not commit to code: the code there must be a release's `contract`, matched by
 * its release fingerprint (releaseOf) wherever it sits. Returns whether it is.
 */
export async function reportReleaseCode(
	client: PublicClient,
	address: Address,
	contract: ReleaseContractName,
	what: string,
): Promise<boolean> {
	const code = await codeAt(client, address);
	if (code === "0x") return false;
	const match = releaseOf(contract, code, address);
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
	client: PublicClient,
): Promise<"precompile" | "verifier" | "none"> {
	const word = (value: bigint) => numberToHex(value, { size: 32 });
	const input = concat([
		P256_VECTOR.hash as Hex,
		word(P256_VECTOR.r),
		word(P256_VECTOR.s),
		word(P256_VECTOR.x),
		word(P256_VECTOR.y),
	]);
	const returnsOne = (result: Hex | undefined) =>
		/^0x0{63}1$/.test(result ?? "0x");

	try {
		const precompileResult = await client.call({
			to: RIP7212_PRECOMPILE,
			data: input,
		});
		if (returnsOne(precompileResult.data)) return "precompile";
	} catch {
		/* precompile absent — fall through */
	}
	try {
		if (await hasCode(client, P256_VERIFIER_ADDRESS)) {
			const verifierResult = await client.call({
				to: P256_VERIFIER_ADDRESS,
				data: input,
			});
			if (returnsOne(verifierResult.data)) return "verifier";
		}
	} catch {
		/* verifier absent */
	}
	return "none";
}
