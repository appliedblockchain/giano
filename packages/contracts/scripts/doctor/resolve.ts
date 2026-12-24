/** What doctor is pointed at: its flags, the deployment they and the registry name, the chain
 * profile, and the connection. */
import { getAddress, isAddress, JsonRpcProvider } from "ethers";
import {
	ENTRYPOINT_V09_ADDRESS,
	type GianoDeployment,
	getGianoDeployment,
} from "../../addresses";
import { activateRehearsal, redactRpcUrl } from "../../deploy/config";
import { type ChainProfile, loadProfile } from "../../deploy/profiles";
import { proxyDeployBlock } from "../../erc1967";

import { report, section, setRpcInUse } from "./report";

export function parseArgs(argv: string[]): {
	cmd?: string;
	flags: Record<string, string>;
} {
	const [cmd, ...rest] = argv;
	const flags: Record<string, string> = {};
	for (let i = 0; i < rest.length; i++) {
		const token = rest[i];
		if (token.startsWith("--")) {
			const key = token.slice(2);
			const next = rest[i + 1];
			if (next && !next.startsWith("--")) {
				flags[key] = next;
				i++;
			} else {
				flags[key] = "true";
			}
		}
	}
	return { cmd, flags };
}

export function requireAddress(
	value: string | undefined,
	name: string,
): `0x${string}` {
	if (!value || !isAddress(value)) {
		throw new Error(
			`${name} is required and must be a 0x-prefixed 20-byte address (got: ${value ?? "unset"})`,
		);
	}
	return getAddress(value) as `0x${string}`;
}

/**
 * The deployment giano-doctor checks: the registry's fields, from flags/env where given, and the
 * paymaster's deployment block, which applies only to the paymaster it was recorded for.
 */
export type ResolvedDeployment = Omit<
	Partial<GianoDeployment>,
	"sponsorshipPaymasterDeployBlock"
> & { sponsorshipPaymasterDeployBlock?: bigint };

/** Resolve the deployment addresses from flags/env, defaulting to the registry for known chains. */
export function resolveDeployment(
	chainId: number,
	flags: Record<string, string>,
): ResolvedDeployment {
	let registry: GianoDeployment | undefined;
	try {
		registry = getGianoDeployment(chainId);
	} catch {
		registry = undefined;
	}
	const pick = (flag: string, env: string, fallback?: `0x${string}`) =>
		(flags[flag] ?? process.env[env] ?? fallback) as `0x${string}` | undefined;
	const sponsorshipPaymaster = pick(
		"sponsorship-paymaster",
		"SPONSORSHIP_PAYMASTER_ADDRESS",
		registry?.sponsorshipPaymaster,
	);
	return {
		entryPoint: pick(
			"entrypoint",
			"ENTRYPOINT_ADDRESS",
			registry?.entryPoint ?? ENTRYPOINT_V09_ADDRESS,
		),
		factory: pick("factory", "FACTORY_ADDRESS", registry?.factory),
		implementation: registry?.implementation,
		sponsorshipPaymaster,
		sponsorshipPaymasterImplementation:
			registry?.sponsorshipPaymasterImplementation,
		// The registry's deployment block belongs to the registry's proxy only.
		sponsorshipPaymasterDeployBlock: proxyDeployBlock(sponsorshipPaymaster, {
			address: registry?.sponsorshipPaymaster,
			blockNumber: registry?.sponsorshipPaymasterDeployBlock,
		}),
		testPaymaster: pick(
			"test-paymaster",
			"PAYMASTER_ADDRESS",
			registry?.testPaymaster,
		),
	};
}

/**
 * The chain profile named by --profile or GIANO_PROFILE: a deploy/chains name or a file. doctorChain
 * loads it once, before any check, so an invalid profile fails the run up front.
 */
export function selectedProfile(
	flags: Record<string, string>,
	chainId: number,
): ChainProfile | undefined {
	const value = flags.profile ?? process.env.GIANO_PROFILE;
	if (!value) return undefined;
	const { profile } = /[/\\]|\.json$/.test(value)
		? loadProfile({ config: value })
		: loadProfile({ chain: value });
	if (profile.chainId !== chainId)
		throw new Error(
			`--profile is chain ${profile.chainId}, but this run checks chain ${chainId}`,
		);
	return profile;
}

export async function connect(
	flags: Record<string, string>,
): Promise<{ provider: JsonRpcProvider; chainId: number }> {
	const rpc = flags.rpc ?? process.env.RPC_URL;
	if (!rpc) throw new Error("--rpc <url> is required (or set RPC_URL)");
	const expectedChainId = Number(flags["chain-id"] ?? process.env.CHAIN_ID);
	if (!expectedChainId)
		throw new Error("--chain-id <id> is required (or set CHAIN_ID)");

	const provider = new JsonRpcProvider(rpc);
	setRpcInUse(rpc);
	section(`Giano doctor — ${redactRpcUrl(rpc)}`);
	let onChainId: number;
	try {
		onChainId = Number((await provider.getNetwork()).chainId);
	} catch (error) {
		report("fail", "RPC reachable", (error as Error).message);
		throw new Error("cannot reach the RPC endpoint");
	}
	report("ok", "RPC reachable");
	if (onChainId === expectedChainId) {
		report("ok", "chain id matches", String(onChainId));
	} else {
		report(
			"fail",
			"chain id mismatch",
			`RPC reports ${onChainId}, expected ${expectedChainId}`,
		);
	}
	// A rehearsal's stand-in deployer is the Canonical Deployer only on an anvil fork.
	const rehearsal = await activateRehearsal({
		request: ({ method, params }: { method: string; params?: unknown }) =>
			provider.send(method, (params as unknown[] | undefined) ?? []),
	});
	if (rehearsal)
		report(
			"info",
			"rehearsal",
			`anvil fork; stand-in deployer ${rehearsal} answers for the canonical deployer`,
		);
	return { provider, chainId: expectedChainId };
}
