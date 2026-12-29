/** Persisted public chain configuration. Secrets are supplied through environment references only. */
import {
	existsSync,
	readdirSync,
	readFileSync,
	renameSync,
	writeFileSync,
} from "node:fs";
import { basename, resolve } from "node:path";
import { getAddress, parseEther, zeroAddress } from "viem";
import { z } from "zod";
import {
	assertNetworkClass,
	isProductionChain,
	OVERRIDE_KEYS,
	PROFILE_NETWORKS,
} from "./config";

export const REPO_ROOT = resolve(import.meta.dirname, "../../..");
export const PROFILES_DIR = resolve(REPO_ROOT, "deploy/chains");

const decimal = z.string().regex(/^\d+(\.\d{1,18})?$/);
const uint128 = z
	.string()
	.regex(/^\d+$/)
	.refine((value) => {
		try {
			return BigInt(value) >= 0n && BigInt(value) < 2n ** 128n;
		} catch {
			return false;
		}
	});
const nonzeroAddress = z.string().refine((value) => {
	try {
		return getAddress(value) !== zeroAddress;
	} catch {
		return false;
	}
});
const seconds = z.number().int().min(0);

/**
 * The values `GianoPaymaster` accepts for its overhead parameters, from release v4 on: `initialize`,
 * `setPostOpGasAllowance` and `setPenaltyBps` refuse anything outside them (MIN_/MAX_POST_OP_GAS_ALLOWANCE,
 * MIN_/MAX_PENALTY_BPS in src/paymaster/GianoPaymaster.sol). Keep the two in step.
 */
export const PAYMASTER_PARAM_BOUNDS = {
	postOpGasAllowance: { min: 20_000, max: 200_000 },
	penaltyBps: { min: 1000, max: 5000 },
} as const;

/**
 * One line per overhead parameter outside {@link PAYMASTER_PARAM_BOUNDS}, naming the setter that brings
 * it back in range; empty when both are in range.
 */
export function paymasterParamsOutOfBounds(params: {
	postOpGasAllowance: number | bigint;
	penaltyBps: number | bigint;
}): string[] {
	const problems: string[] = [];
	for (const [name, setter] of [
		["postOpGasAllowance", "setPostOpGasAllowance"],
		["penaltyBps", "setPenaltyBps"],
	] as const) {
		const { min, max } = PAYMASTER_PARAM_BOUNDS[name];
		const value = BigInt(params[name]);
		if (value < BigInt(min) || value > BigInt(max))
			problems.push(
				`paymaster ${name} is ${value}, outside [${min}, ${max}], which the paymaster refuses from release v4 on; PARAM_ADMIN_ROLE should ${setter} to a value in range`,
			);
	}
	return problems;
}
/**
 * The paymaster timelock this chain publishes (G9 R2): its address once deployed, its proposers (a
 * Safe in production), its executors (empty: anyone may execute a ready operation) and one delay
 * per timelocked function, in seconds. These delays are a promise to tenants.
 */
const timelockSchema = z
	.object({
		address: nonzeroAddress.nullable(),
		proposers: z.array(nonzeroAddress),
		executors: z.array(nonzeroAddress),
		delays: z
			.object({
				minDelay: seconds,
				upgradeToAndCall: seconds,
				grantRole: seconds,
				revokeRole: seconds,
				renounceRole: seconds,
				setTenantWithdrawAddress: seconds,
				setDefaultFee: seconds,
				setTenantFee: seconds,
			})
			.strict(),
	})
	.strict();
/**
 * Contracts that already exist on this chain at an address other than the class's deterministic
 * one. An override is verified (release code, immutables) and recorded, never deployed; contracts
 * that depend on it use it. On a mainnet every override is a deviation that needs confirming.
 */
const overridesSchema = z
	.object(
		Object.fromEntries(
			OVERRIDE_KEYS.map((key) => [key, nonzeroAddress.optional()]),
		) as Record<
			(typeof OVERRIDE_KEYS)[number],
			z.ZodOptional<typeof nonzeroAddress>
		>,
	)
	.strict();
export const profileSchema = z
	.object({
		chainId: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
		/** The network class: which canonical deployer, and so which deterministic addresses, apply. */
		network: z.enum(PROFILE_NETWORKS),
		name: z
			.string()
			.min(1)
			.regex(/^[\p{L}\p{N} ._()-]+$/u),
		// Store a public fallback here. Keyed URLs belong in the environment variable below.
		rpcUrl: z
			.string()
			.url()
			.refine((value) => {
				try {
					const url = new URL(value);
					return (
						["https:", "http:"].includes(url.protocol) &&
						!url.username &&
						!url.password &&
						!url.search &&
						!url.hash
					);
				} catch {
					return false;
				}
			}),
		rpcUrlEnv: z.string().regex(/^[A-Z][A-Z0-9_]*$/),
		release: z.string().regex(/^v\d+$/),
		roleAdmin: z
			.string()
			.refine((value) => {
				try {
					return getAddress(value) !== zeroAddress;
				} catch {
					return false;
				}
			})
			.nullable(),
		minDeployerBalanceEth: decimal.refine((value) => {
			try {
				return parseEther(value) > 0n;
			} catch {
				return false;
			}
		}),
		paymaster: z
			.object({
				defaultFeeWei: uint128,
				postOpGasAllowance: z
					.number()
					.int()
					.min(PAYMASTER_PARAM_BOUNDS.postOpGasAllowance.min)
					.max(PAYMASTER_PARAM_BOUNDS.postOpGasAllowance.max),
				penaltyBps: z
					.number()
					.int()
					.min(PAYMASTER_PARAM_BOUNDS.penaltyBps.min)
					.max(PAYMASTER_PARAM_BOUNDS.penaltyBps.max),
			})
			.strict(),
		timelock: timelockSchema.optional(),
		addresses: overridesSchema.optional(),
		/**
		 * Opt in to the private test token (GianoTestPrivateErc20) in `deploy:cli private-test-token`
		 * and `deploy:cli testing`. Set it only
		 * where the RPC enforces private reads (Silent Data): elsewhere anyone can read the token's
		 * storage, and a "private" token would mislead. Never on a production chain (R-29): a mainnet,
		 * or a chain `isProductionChain` lists, as `testing` refuses.
		 */
		privateTestErc20: z.boolean().optional(),
	})
	.strict()
	.refine(
		(profile) =>
			!(
				profile.privateTestErc20 &&
				isProductionChain(profile.chainId, profile.network)
			),
		{
			message:
				"a production chain's profile (a mainnet, Base Sepolia or Sepolia) cannot enable privateTestErc20 (R-29)",
		},
	);
export type ChainProfile = z.infer<typeof profileSchema>;
export type ProfileFile = { file: string; id: string; profile: ChainProfile };

export function listProfiles(): string[] {
	// The deployer image ships no profiles; it passes --network instead.
	if (!existsSync(PROFILES_DIR)) return [];
	return readdirSync(PROFILES_DIR)
		.filter((name) => /^[a-z0-9][a-z0-9-]*\.json$/.test(name))
		.map((name) => name.slice(0, -5))
		.sort();
}
/**
 * Why the run must stop: a former way to select a chain profile was used. Every contract tool takes
 * `--chain <name>` or `--chain-config <file>` (openspec operator-tool-conventions); `--config`,
 * `--profile` and `GIANO_PROFILE` are refused by name, never ignored. Undefined when none is used.
 */
export function formerProfileSelectionProblem(
	flags: { config?: unknown; profile?: unknown },
	env: NodeJS.ProcessEnv = process.env,
): string | undefined {
	const former = [
		...(flags.config !== undefined ? ["--config"] : []),
		...(flags.profile !== undefined ? ["--profile"] : []),
		...(env.GIANO_PROFILE?.trim() ? ["GIANO_PROFILE"] : []),
	];
	if (!former.length) return undefined;
	return `${former.join(" and ")} ${former.length === 1 ? "is" : "are"} no longer accepted: select the chain profile with --chain <name> (a profile under deploy/chains/) or --chain-config <file>.`;
}

/** The profile `--chain <name>` (deploy/chains/) or `--chain-config <file>` selects. */
export function loadProfile(options: {
	chain?: string;
	chainConfig?: string;
}): ProfileFile {
	if (Boolean(options.chain) === Boolean(options.chainConfig))
		throw new Error(
			"Choose exactly one of --chain <profile> or --chain-config <file>.",
		);
	if (options.chain && !/^[a-z0-9][a-z0-9-]*$/.test(options.chain))
		throw new Error(
			"Use a profile name listed in deploy/chains/, without a file path.",
		);
	const file = options.chainConfig
		? resolve(REPO_ROOT, options.chainConfig)
		: resolve(PROFILES_DIR, `${options.chain}.json`);
	let profile: ChainProfile;
	try {
		profile = profileSchema.parse(JSON.parse(readFileSync(file, "utf8")));
	} catch {
		// Do not print parser errors: an operator may accidentally paste a credential into a field.
		throw new Error(
			`Cannot read chain profile. Provide valid JSON matching deploy/chains/*.json: chainId, network (${PROFILE_NETWORKS.join(" or ")}), name, public rpcUrl, rpcUrlEnv, release, roleAdmin, minimum balance, paymaster parameters, and optionally the timelock, the address overrides (${OVERRIDE_KEYS.join(", ")}) and privateTestErc20 (not on a production chain). Unknown/secret fields are refused.`,
		);
	}
	// Outside the parse's catch: this refusal names the chain, never a field's content.
	assertNetworkClass(profile.chainId, profile.network);
	return { file, id: basename(file, ".json"), profile };
}

/** Only public choices are persisted; a runtime --rpc or environment override is never copied. */
export function savePublicChoices(
	selected: ProfileFile,
	admin: string,
	release: string,
): void {
	const profile = profileSchema.parse({
		...selected.profile,
		roleAdmin: getAddress(admin),
		release,
	});
	const temporary = `${selected.file}.${process.pid}.tmp`;
	writeFileSync(temporary, `${JSON.stringify(profile, null, "\t")}\n`, {
		flag: "wx",
	});
	renameSync(temporary, selected.file);
}
/** Persists the deployed timelock's address (a public value) into the profile. */
export function saveTimelockAddress(
	selected: ProfileFile,
	address: string,
): void {
	if (!selected.profile.timelock)
		throw new Error(
			"the profile has no timelock section to record the address in",
		);
	const profile = profileSchema.parse({
		...selected.profile,
		timelock: { ...selected.profile.timelock, address: getAddress(address) },
	});
	const temporary = `${selected.file}.${process.pid}.tmp`;
	writeFileSync(temporary, `${JSON.stringify(profile, null, "\t")}\n`, {
		flag: "wx",
	});
	renameSync(temporary, selected.file);
}

export function paymasterParams(profile: ChainProfile) {
	return {
		...profile.paymaster,
		defaultFeeWei: BigInt(profile.paymaster.defaultFeeWei),
	};
}

/** The committed profile for `chainId`, if deploy/chains/ has one. */
export function profileForChain(chainId: number): ProfileFile | undefined {
	for (const id of listProfiles()) {
		const selected = loadProfile({ chain: id });
		if (selected.profile.chainId === chainId) return selected;
	}
	return undefined;
}
