/** What doctor is pointed at: its flags, the deployment they and the registry name, the chain
 * profile, and the connection. */
import { getAddress, isAddress, JsonRpcProvider } from "ethers";
import {
	ENTRYPOINT_V09_ADDRESS,
	type GianoDeployment,
	getGianoDeployment,
} from "../../addresses";
import { activateRehearsal, redactRpcUrl } from "../../deploy/config";
import {
	type ChainProfile,
	formerProfileSelectionProblem,
	loadProfile,
} from "../../deploy/profiles";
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
 * The chain profile named by --chain <name> (deploy/chains/) or --chain-config <file>, loaded
 * before anything else, so an invalid profile fails the run up front. The former --profile and
 * --config, and GIANO_PROFILE, are refused by name. Undefined for a chain without a profile (a
 * local chain, the test chain), which names its chain with --chain-id.
 */
export function selectedProfile(
	flags: Record<string, string>,
): ChainProfile | undefined {
	const former = formerProfileSelectionProblem(flags);
	if (former) throw new Error(former);
	const chain = flags.chain;
	const chainConfig = flags["chain-config"];
	if (!chain && !chainConfig) return undefined;
	for (const [flag, value] of [
		["--chain", chain],
		["--chain-config", chainConfig],
	])
		if (value === "true")
			throw new Error(
				`${flag} needs a value: --chain <name> (a profile under deploy/chains/) or --chain-config <file>`,
			);
	return loadProfile({ chain, chainConfig }).profile;
}

/**
 * The chain id this run checks: the profile's, else --chain-id or CHAIN_ID. Beside a profile,
 * --chain-id is not needed; one that names another chain stops the run.
 */
export function expectedChain(
	flags: Record<string, string>,
	profile: ChainProfile | undefined,
): number {
	const given = flags["chain-id"] ?? process.env.CHAIN_ID;
	if (profile) {
		if (given && Number(given) !== profile.chainId)
			throw new Error(
				`${flags["chain-id"] ? "--chain-id" : "CHAIN_ID"} is ${given}, but the chain profile is chain ${profile.chainId}: drop it, the profile gives the chain id`,
			);
		return profile.chainId;
	}
	const chainId = Number(given);
	if (!chainId)
		throw new Error(
			"--chain <name> or --chain-config <file> is required, or --chain-id <id> (CHAIN_ID) for a chain without a profile",
		);
	return chainId;
}

export async function connect(
	flags: Record<string, string>,
	profile?: ChainProfile,
): Promise<{ provider: JsonRpcProvider; chainId: number }> {
	const rpc = flags.rpc ?? process.env.RPC_URL;
	if (!rpc) throw new Error("--rpc <url> is required (or set RPC_URL)");
	const expectedChainId = expectedChain(flags, profile);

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
		// A profile names its chain: every check below would compare another chain with it.
		if (profile)
			throw new Error(
				`the RPC is chain ${onChainId}, but the chain profile is chain ${profile.chainId}; nothing was checked`,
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
