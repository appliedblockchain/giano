/**
 * giano-deploy — deploys the Giano contracts with CREATE3 through CreateX.
 *
 *   pnpm deploy:cli addresses
 *   pnpm deploy:cli core     --rpc <url> --role-admin <0x…> [--release vN] [paymaster options]
 *                            [--chain <profile> | --chain-config <file> | --network mainnet|testnet]
 *                            [--signed-rpc]   (sign every request with DEPLOYER_PRIVATE_KEY)
 *                            [--accept-unverified-implementation] [--self-hosted]
 *   pnpm deploy:cli testing  --rpc <url> --holder <0x…> --owner <0x…> [--fund-eth <n>]
 *   pnpm deploy:cli test-token --rpc <url> [--holder <0x…>]      (--holder required to deploy)
 *       The test ERC-20 alone, for the reference dApp: allowed on the served testnets, never on a
 *       mainnet, and only from the class's canonical deployer (R-29 keeps `testing` off both).
 *   pnpm deploy:cli private-test-token --rpc <url> --chain <profile> [--signed-rpc]
 *       The private test token alone (GianoTestPrivateErc20), for the demo on a Silent Data chain:
 *       only where the profile sets `privateTestErc20: true`, never on a production chain, and only
 *       from the class's canonical deployer. Unlike `testing`, no permissive paymaster.
 *   pnpm deploy:cli upgrade  --rpc <url> --contract paymaster|wallet [--release vN] [--execute]
 *                            [--timelock <0x…> [--salt <0x…>] [--safe-json <file>]]
 *   pnpm deploy:cli timelock --rpc <url> --proposer <safe> [--proposer …] [--executor <0x…> …]
 *                            --min-delay <dur> --delay <function>=<dur> … [--release vN]
 *   pnpm deploy:cli handoff  --rpc <url> --timelock <0x…> [--execute] [--safe-json <file>]
 *   --signed-rpc (core, testing, private-test-token, upgrade, p256, timelock, handoff) signs every request after the
 *       chain id read with the key the command sends from: DEPLOYER_PRIVATE_KEY, and for
 *       `upgrade --execute` also UPGRADER_PRIVATE_KEY for the upgrader's own requests;
 *       ROLE_ADMIN_PRIVATE_KEY for `timelock` and `handoff --execute`. A `handoff` plan only reads,
 *       so it goes unsigned and needs no key. It is for an RPC that replaces `from` on an unsigned
 *       eth_call or eth_estimateGas (Silent Data). A missing key is refused before any request is
 *       sent. `upgrade --execute` checks UPGRADER_PRIVATE_KEY before any request, with or without
 *       the flag.
 *   pnpm deploy:cli p256     --rpc <url>     (optional: a gas optimisation, never a requirement)
 *       The wallet verifies passkeys with FreshCryptoLib built into its own code, so a chain without
 *       the RIP-7212 precompile works without this verifier. It funds the Arachnid signer with 0.1 ETH
 *       and then broadcasts a presigned pre-EIP-155 transaction, which many public RPCs reject. Check
 *       that the RPC accepts one before funding, or the 0.1 ETH is stranded.
 *   pnpm deploy:cli install-createx | install-entrypoint --rpc <url>      (local chains only)
 *
 * Network class: local chains (31337/31338/31339) are `local`. Any other chain takes its class, and any
 * address overrides, from --chain <profile> (deploy/chains/) or --chain-config <file>, else from the
 * committed profile with its chain id, else from --network. A profile always wins: --network may
 * restate its class but never change it. The class picks the canonical deployer whose CREATE3 addresses
 * are expected (deploy/config.ts DEPLOYERS); a class whose deployer is not configured yet is
 * planned but never signed for.
 *
 * Signing: DEPLOYER_PRIVATE_KEY, or --impersonate on a local chain. A key that is not the class's
 * canonical deployer deploys at its own CREATE3 addresses: every such contract is a deviation. On a
 * mainnet `core` always refuses a deviation (an override, another key, a contract recorded
 * elsewhere): this command has no prompt, and nothing skips the typed confirmation, so a deviating
 * mainnet deployment goes through the guided wizard (deploy/guided.ts), which shows the deviations
 * and asks for it. `--self-hosted` is for an operator who deploys their own Giano for the one chain
 * their install serves: DEPLOYER_PRIVATE_KEY becomes this chain's canonical deployer for the run
 * (deploy/config.ts activateSelfHosted), so its own addresses are expected and no wizard is needed,
 * on a mainnet too. Overrides and contracts recorded elsewhere are still deviations. The run marks the
 * deployment record self-hosted (`selfHosted: true`, the key as `deployer`), and refuses a record
 * another deployer wrote, or one with no deployer that lists contracts away from the key's addresses.
 * Later `core` and `upgrade` runs need no flag: a marked record makes its deployer the chain's
 * canonical deployer (records.ts activateRecordedSelfHosted), so `core` signs only with that key,
 * `upgrade` signs with it, and a verify-only `core` checks its addresses. `timelock` and
 * `handoff` need no flag: they read the contracts from the record. On a non-local chain
 * `--role-admin` must not be a deployer key. Without a key,
 * `core` and `testing` only verify: every contract must already be in place with a release's code,
 * and nothing is sent. An existing paymaster proxy must already be configured as `core` would
 * deploy it (implementation, ROLE_ADMIN, EntryPoint, no deployer holding ROLE_ADMIN); fees that
 * differ from the paymaster flags, else the profile's, are only reported. On an RPC that refuses
 * eth_getStorageAt (Silent Data), the paymaster implementation can only be read from the proxy's
 * Upgraded logs, which the code it delegates to can forge: `core` refuses it unless
 * --accept-unverified-implementation, and then warns. The release is --release,
 * else the profile's, else the latest; a verify-only run accepts existing code of any release. A deployment record that states another network
 * class than the one resolved here is refused: a chain's class never changes. The canonical deployer keys are development-team keys kept in 1Password
 * (docs/key-ceremony.md): load one into this shell's environment only, never into a file or a
 * client's configuration.
 * `upgrade --execute` sends the paymaster's upgradeToAndCall from UPGRADER_PRIVATE_KEY;
 * without --execute it prints the calldata for whoever holds UPGRADER_ROLE. With --timelock it
 * prints the timelock proposal instead (schedule / execute / cancel calldata, and with --safe-json
 * a Safe Transaction Builder file for the proposer Safe).
 *
 * Timelock (G9): `timelock` deploys a GianoTimelock with one delay per timelocked paymaster
 * function (timelock.ts lists them; durations like 7d or 12h). It signs with
 * ROLE_ADMIN_PRIVATE_KEY, or --impersonate --role-admin <0x…> on a local chain. `handoff` gives the
 * timelock every timelocked role and takes them from every other holder, renouncing the sender's
 * ROLE_ADMIN last. Without --execute it prints the calls (with --safe-json it also writes them as
 * a Safe batch, for a ROLE_ADMIN that is itself a Safe); with --execute it sends them from
 * ROLE_ADMIN_PRIVATE_KEY. Only the timelock can undo the hand-off.
 *
 * Test fixtures: `testing` deploys PrivateERC20 and PermissivePaymaster, never on a production chain
 * (R-29). It also deploys the private test token GianoTestPrivateErc20 (`giano.test.private-erc20`)
 * where the chain's profile sets `privateTestErc20: true`, which only a chain whose RPC enforces
 * private reads should do, and on every local chain. The token comes from its committed artifact
 * (fixtures/, deploy/fixtures.ts), not from the release. On a remote chain that the platform serves,
 * use `private-test-token` instead: it deploys that token alone.
 *
 * Every run records what it found and deployed in deployments/<chainId>.json (or --record-dir).
 * Commit that file for any chain other than 31337/31338/31339.
 */

import { writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import {
	type Account,
	type Address,
	type Chain,
	createPublicClient,
	createTestClient,
	createWalletClient,
	defineChain,
	getAddress,
	http,
	type LocalAccount,
	type PublicClient,
	parseEther,
	type Transport,
	type WalletClient,
	zeroAddress,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { gianoPaymasterAbi, gianoTimelockAbi } from "../generated";
import { waitForReceipt } from "../receipt";
import {
	formatDuration,
	parseDuration,
	safeTransactionBatch,
	TIMELOCKED_FUNCTION_NAMES,
	type TimelockDelays,
	type TimelockedFunctionName,
} from "../timelock";
import {
	activateRehearsal,
	activateSelfHosted,
	assertNetworkClass,
	classDeployer,
	DEPLOYERS,
	ENTRY_POINT_V09,
	LABELS,
	type LabelKey,
	LOCAL_CHAIN_IDS,
	type NetworkClass,
	type OverrideKey,
	PROFILE_NETWORKS,
	redactRpcUrl,
	redactRpcUrls,
} from "./config";
import { create3Address } from "./create3";
import {
	type DeployContext,
	deployCore,
	deployPrivateTestToken,
	deployTesting,
	deployTestToken,
	deployTimelock,
	deployUpgradeTarget,
	paymasterUpgradeCalldata,
	paymasterUpgradeProposal,
	planHandOff,
	privateTestErc20Wanted,
	type UpgradeOf,
	upgradeTargetLabel,
} from "./deploy";
import { impersonate, installCreateX, installEntryPoint } from "./local";
import { deployP256Verifier } from "./p256";
import {
	deviationGate,
	fixedAddresses,
	formatPlan,
	type Plan,
	placementOf,
	planCore,
	reconcileRecord,
	upgradeDeviation,
} from "./plan";
import {
	assertRoleAdminNotDeployer,
	type CoreConfig,
	chainPrerequisites,
	handOffProblems,
	handOffScanStart,
	isContractAccount,
	privateTestTokenProblem,
	scanStartProblem,
	selfHostedProblem,
	selfHostedRecordProblem,
	testingProblem,
	testTokenProblem,
	timelockMismatch,
	verifyCoreState,
} from "./preflight";
import {
	type ChainProfile,
	loadProfile,
	paymasterParams,
	paymasterParamsOutOfBounds,
	profileForChain,
} from "./profiles";
import {
	activateRecordedSelfHosted,
	type DeploymentRecord,
	deploymentsDir,
	readRecord,
	recordDeviations,
	recordPath,
	writeRecord,
} from "./records";
import {
	DEV_RELEASE,
	latestRelease,
	loadRelease,
	type Release,
} from "./release";
import { signedHttp } from "./signed-rpc";

const { positionals, values } = parseArgs({
	allowPositionals: true,
	options: {
		rpc: { type: "string" },
		release: { type: "string" },
		impersonate: { type: "boolean", default: false },
		/**
		 * Sign every RPC request with the command's key (rpcSigner), for an RPC that replaces `from`
		 * on an unsigned eth_call or eth_estimateGas (Silent Data). Without it the CreateX simulation
		 * runs from a random address, and role-gated estimates fail.
		 */
		"signed-rpc": { type: "boolean", default: false },
		"record-dir": { type: "string" },
		// network class: a committed profile, or the class alone
		chain: { type: "string" },
		/** A profile file outside deploy/chains/ (the operator workflows pass the one they selected). */
		"chain-config": { type: "string" },
		network: { type: "string" },
		// core
		"role-admin": { type: "string" },
		"entry-point": { type: "string", default: ENTRY_POINT_V09 },
		// The paymaster parameters: these flags, else the chain profile's, else PAYMASTER_DEFAULTS.
		"default-fee-wei": { type: "string" },
		"post-op-gas-allowance": { type: "string" },
		"penalty-bps": { type: "string" },
		/** Accept a paymaster implementation read from Upgraded logs (header; deploy/plan.ts). */
		"accept-unverified-implementation": { type: "boolean", default: false },
		/** The signing key is this chain's own deployer: a single-chain, self-hosted install (deploy/config.ts activateSelfHosted). */
		"self-hosted": { type: "boolean", default: false },
		// testing
		holder: { type: "string" },
		owner: { type: "string" },
		"fund-eth": { type: "string", default: "0" },
		// upgrade
		contract: { type: "string" },
		execute: { type: "boolean", default: false },
		// timelock / handoff
		timelock: { type: "string" },
		salt: { type: "string" },
		"safe-json": { type: "string" },
		/** handoff: the timelock's deployment block, when its record has no deployment transaction (never later than a recorded one). */
		"from-block": { type: "string" },
		proposer: { type: "string", multiple: true },
		executor: { type: "string", multiple: true },
		"min-delay": { type: "string" },
		delay: { type: "string", multiple: true },
	},
});

const log = (line: string) => console.log(line);

const PAYMASTER_DEFAULTS = {
	defaultFeeWei: "100000000000000", // 0.0001 ETH per sponsored op
	// Gas units charged for settlement's own gas: ~9.7k warm, ~49k cold (test/GianoPaymaster/Gas.t.sol).
	postOpGasAllowance: "40000",
	// Basis points of the execution gas limits charged against the EntryPoint's unused-gas penalty.
	penaltyBps: "1000",
};
const [command] = positionals;

function required(name: keyof typeof values): string {
	const value = values[name];
	if (typeof value !== "string" || value === "")
		throw new Error(`--${name} is required for \`${command}\``);
	return value;
}

function address(name: keyof typeof values): Address {
	return getAddress(required(name));
}

/** `--min-delay` and one `--delay <function>=<duration>` per timelocked paymaster function. */
function timelockDelays(): TimelockDelays {
	const delays: Partial<TimelockDelays> = {
		minDelay: parseDuration(required("min-delay")),
	};
	for (const entry of values.delay ?? []) {
		const [name, duration] = entry.split("=");
		if (!TIMELOCKED_FUNCTION_NAMES.includes(name as TimelockedFunctionName))
			throw new Error(
				`--delay ${entry}: the timelocked functions are ${TIMELOCKED_FUNCTION_NAMES.join(", ")}`,
			);
		delays[name as TimelockedFunctionName] = parseDuration(duration ?? "");
	}
	const missing = TIMELOCKED_FUNCTION_NAMES.filter(
		(name) => delays[name] === undefined,
	);
	if (missing.length)
		throw new Error(
			`every timelocked function needs its own delay; missing --delay for ${missing.join(", ")}`,
		);
	return delays as TimelockDelays;
}

/**
 * The account that holds ROLE_ADMIN before the hand-off: ROLE_ADMIN_PRIVATE_KEY, or on a local
 * chain --impersonate with --role-admin.
 */
async function roleAdminClient(
	chain: Chain,
	transport: Transport,
	local: boolean,
): Promise<WalletClient<Transport, Chain, Account>> {
	if (values.impersonate) {
		localOnly(local, "--impersonate");
		const admin = address("role-admin");
		await impersonate(
			createTestClient({ chain, transport, mode: "anvil" }),
			admin,
		);
		return createWalletClient({ chain, transport, account: admin });
	}
	const key = process.env.ROLE_ADMIN_PRIVATE_KEY;
	if (!key)
		throw new Error(
			"set ROLE_ADMIN_PRIVATE_KEY (the paymaster's current ROLE_ADMIN), or pass --impersonate --role-admin <0x…> on a local chain",
		);
	return createWalletClient({
		chain,
		transport,
		account: privateKeyToAccount(key as `0x${string}`),
	});
}

/**
 * The paymaster proxy `core` checked: planCore's resolution (override, then record, then the class's
 * deterministic address), so `upgrade`, `timelock` and `handoff` act on the same proxy.
 */
async function paymasterProxy(
	client: PublicClient,
	record: DeploymentRecord | undefined,
	target: Network,
): Promise<Address> {
	const plan = await planCore(client, {
		network: target.network,
		signer: null,
		overrides: target.overrides,
		record,
		verifyOnly: true,
	});
	const proxy = plan.contracts.find((c) => c.key === "paymasterProxy")?.actual;
	if (!proxy)
		throw new Error(
			`no paymaster proxy is recorded for this chain and the ${target.network} canonical deployer is not configured; pass the chain's record (--record-dir)`,
		);
	return proxy;
}

type Network = {
	network: NetworkClass;
	/** The committed profile's id, when the class came from one. */
	profileId?: string;
	/** The profile itself, when the class came from one. */
	profile?: ChainProfile;
	overrides: Partial<Record<OverrideKey, string>>;
};

/** The chain's network class and overrides (see the header). */
function resolveNetwork(chainId: number, local: boolean): Network {
	if (local) {
		if (values.chain || values["chain-config"] || values.network)
			throw new Error(
				`chain ${chainId} is a local chain; it is always the local class (no --chain, --chain-config or --network)`,
			);
		return { network: "local", overrides: {} };
	}
	if (values.chain && values["chain-config"])
		throw new Error(
			"pass --chain <profile> or --chain-config <file>, not both",
		);
	// A committed profile always applies, even with --network: the flag must never move a chain out
	// of the class (and the overrides) its profile declares, e.g. a mainnet out of the deviation gate.
	const selected = values.chain
		? loadProfile({ chain: values.chain })
		: values["chain-config"]
			? loadProfile({ config: values["chain-config"] })
			: profileForChain(chainId);
	if (selected) {
		if (selected.profile.chainId !== chainId)
			throw new Error(
				`profile ${selected.id} is chain ${selected.profile.chainId}, but the RPC is chain ${chainId}`,
			);
		if (values.network && values.network !== selected.profile.network)
			throw new Error(
				`--network ${values.network} conflicts with profile ${selected.id}, which declares chain ${chainId} ${selected.profile.network}`,
			);
		return {
			network: selected.profile.network,
			profileId: selected.id,
			profile: selected.profile,
			overrides: selected.profile.addresses ?? {},
		};
	}
	if (!values.network)
		throw new Error(
			`chain ${chainId} has no committed profile; pass --chain <profile> or --network ${PROFILE_NETWORKS.join("|")}`,
		);
	if (!(PROFILE_NETWORKS as readonly string[]).includes(values.network))
		throw new Error(
			`--network is ${PROFILE_NETWORKS.join(" or ")}, not ${values.network}`,
		);
	assertNetworkClass(chainId, values.network as NetworkClass);
	return { network: values.network as NetworkClass, overrides: {} };
}

/**
 * The chain's deployment record. A record that states another network class than this run resolved
 * is refused: a chain's class never changes, and `--network testnet` on a chain recorded as mainnet
 * would otherwise skip the mainnet deviation gate and the R-29 test-fixture refusal.
 */
function chainRecord(chainId: number, target: Network): DeploymentRecord {
	const dir = values["record-dir"] ?? deploymentsDir();
	const record = readRecord(chainId, undefined, dir);
	if (record.network && record.network !== target.network)
		throw new Error(
			`the deployment record ${recordPath(chainId, dir)} states chain ${chainId} is ${record.network}, but this run resolved it as ${target.network}${target.profileId ? ` (profile ${target.profileId})` : " (--network)"}. A chain's network class never changes; pass --network ${record.network}, or fix the profile.`,
		);
	return record;
}

/** The paymaster parameters: the flags, else the chain profile's, else PAYMASTER_DEFAULTS. */
function paymasterConfig(target: Network): CoreConfig {
	const profile = target.profile ? paymasterParams(target.profile) : undefined;
	// The wallet implementation hardcodes the canonical EntryPoint v0.9: a paymaster bound to another
	// one could never sponsor a Giano account. Only a local chain may point elsewhere.
	if (
		target.network !== "local" &&
		getAddress(values["entry-point"] ?? ENTRY_POINT_V09) !==
			getAddress(ENTRY_POINT_V09)
	)
		throw new Error(
			`--entry-point is for local chains only: the wallet implementation is bound to the canonical EntryPoint v0.9 (${ENTRY_POINT_V09})`,
		);
	return {
		entryPoint: address("entry-point"),
		defaultFeeWei: BigInt(
			values["default-fee-wei"] ??
				profile?.defaultFeeWei ??
				PAYMASTER_DEFAULTS.defaultFeeWei,
		),
		postOpGasAllowance: Number(
			values["post-op-gas-allowance"] ??
				profile?.postOpGasAllowance ??
				PAYMASTER_DEFAULTS.postOpGasAllowance,
		),
		penaltyBps: Number(
			values["penalty-bps"] ??
				profile?.penaltyBps ??
				PAYMASTER_DEFAULTS.penaltyBps,
		),
	};
}

function writeSafeJson(contents: unknown): void {
	const file = values["safe-json"];
	if (!file) return;
	writeFileSync(file, `${JSON.stringify(contents, null, 2)}\n`);
	log(`wrote the Safe Transaction Builder batch to ${file}`);
}

/**
 * With --signed-rpc, the account that signs this command's requests, from the environment variable
 * `keyEnv`. Called before connect(), so a missing key is refused before any request is sent.
 */
function rpcSigner(keyEnv: string): LocalAccount | undefined {
	if (!values["signed-rpc"]) return undefined;
	if (values.impersonate)
		throw new Error("--signed-rpc signs with a key; drop --impersonate");
	const key = process.env[keyEnv];
	if (!key) throw new Error(`--signed-rpc needs ${keyEnv} to sign with`);
	return privateKeyToAccount(key as `0x${string}`);
}

/**
 * UPGRADER_PRIVATE_KEY, for `upgrade --execute`: an account holding UPGRADER_ROLE. Parsed here, so a
 * malformed key stops the run before the upgrade target is deployed.
 */
function upgraderPrivateKey(): `0x${string}` {
	const key = process.env.UPGRADER_PRIVATE_KEY;
	if (!key)
		throw new Error(
			"--execute needs UPGRADER_PRIVATE_KEY (an account holding UPGRADER_ROLE)",
		);
	try {
		privateKeyToAccount(key as `0x${string}`);
	} catch {
		throw new Error("UPGRADER_PRIVATE_KEY is not a valid private key");
	}
	return key as `0x${string}`;
}

/**
 * `signer` (from rpcSigner) signs every request after the chain id read: the signature covers the
 * chain id, so the first eth_chainId goes unsigned.
 */
async function connect(signer?: LocalAccount): Promise<{
	chainId: number;
	chain: Chain;
	transport: Transport;
	publicClient: PublicClient;
	local: boolean;
}> {
	const url = required("rpc");
	const chainId = await createPublicClient({
		transport: http(url),
	}).getChainId();
	const transport = signer ? signedHttp(url, { chainId, signer }) : http(url);
	const probe = createPublicClient({ transport });
	// Before any address is derived: a rehearsal's stand-in deployer only ever answers on a fork.
	const rehearsal = await activateRehearsal(probe);
	if (rehearsal)
		log(
			`REHEARSAL on an anvil fork: stand-in deployer ${rehearsal}; records go to ${deploymentsDir()}`,
		);
	const chain = defineChain({
		id: chainId,
		name: `chain-${chainId}`,
		nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
		rpcUrls: { default: { http: [url] } },
	});
	const publicClient = createPublicClient({ chain, transport }) as PublicClient;
	const local = (LOCAL_CHAIN_IDS as readonly number[]).includes(chainId);
	log(`chain ${chainId} via ${redactRpcUrl(url)}${local ? " (local)" : ""}`);
	return { chainId, chain, transport, publicClient, local };
}

function localOnly(local: boolean, what: string): void {
	if (!local)
		throw new Error(
			`${what} is for local chains (${LOCAL_CHAIN_IDS.join(", ")}) only`,
		);
}

/** `verifyOnly`: without a key, run with no signer instead of failing (`core`, `testing`). */
async function deployerContext({
	verifyOnly = false,
}: {
	verifyOnly?: boolean;
} = {}): Promise<
	DeployContext & {
		chainId: number;
		chain: Chain;
		local: boolean;
		target: Network;
	}
> {
	const { chainId, chain, transport, publicClient, local } = await connect(
		rpcSigner("DEPLOYER_PRIVATE_KEY"),
	);
	const target = resolveNetwork(chainId, local);
	// Before anything else: a record of another class means this run resolved the class wrongly.
	const record = chainRecord(chainId, target);
	// A chain whose record `core --self-hosted` marked: its own deployer stands in for the class's
	// canonical deployer, before any address is derived. With the flag, `core` checks the record below.
	const recorded =
		!values["self-hosted"] && (command === "core" || command === "upgrade")
			? activateRecordedSelfHosted(record)
			: null;
	if (recorded)
		log(
			`self-hosted: the deployment record names ${recorded} as this chain's own deployer; its CREATE3 addresses are the expected ones`,
		);
	let walletClient: WalletClient<Transport, Chain, Account> | undefined;
	if (values.impersonate) {
		localOnly(local, "--impersonate");
		await impersonate(
			createTestClient({ chain, transport, mode: "anvil" }),
			DEPLOYERS.local,
		);
		walletClient = createWalletClient({
			chain,
			transport,
			account: DEPLOYERS.local,
		});
	} else {
		const key = process.env.DEPLOYER_PRIVATE_KEY;
		if (key)
			walletClient = createWalletClient({
				chain,
				transport,
				account: privateKeyToAccount(key as `0x${string}`),
			});
		else if (!verifyOnly)
			throw new Error(
				recorded
					? `set DEPLOYER_PRIVATE_KEY to the key of ${recorded}, this chain's self-hosted deployer, which the deployment record names`
					: `set DEPLOYER_PRIVATE_KEY (the ${target.network} canonical deployer, from its 1Password item), or pass --impersonate on a local chain`,
			);
	}
	// A marked record names the chain's own deployer. `core` signed by any other key would record that
	// key as the deployer of the marked record (planOrRefuse), so it refuses before planning; without a
	// key it only verifies. `upgrade` keeps its own signer rule (upgradeSignerGuard).
	if (
		recorded &&
		command === "core" &&
		walletClient &&
		getAddress(walletClient.account.address) !== getAddress(recorded)
	)
		throw new Error(
			`${recordPath(chainId, values["record-dir"] ?? deploymentsDir())} is marked self-hosted for deployer ${getAddress(recorded)}, not ${getAddress(walletClient.account.address)}. \`core\` signs on a self-hosted chain only with that key: set DEPLOYER_PRIVATE_KEY to it, or unset it to verify only`,
		);
	if (values["self-hosted"]) {
		const problem = selfHostedProblem({
			command,
			local,
			signer: walletClient?.account.address,
		});
		if (problem) throw new Error(problem);
		const own = walletClient?.account.address as Address;
		const conflict = selfHostedRecordProblem(
			record,
			own,
			recordPath(chainId, values["record-dir"] ?? deploymentsDir()),
			target.overrides,
		);
		if (conflict) throw new Error(conflict);
		activateSelfHosted(own);
		log(
			`self-hosted: ${own} is this chain's own deployer; its CREATE3 addresses are the expected ones`,
		);
	}
	const canonical = classDeployer(target.network);
	// Without a key, the class's canonical deployer is who the addresses are derived from.
	const deployer = walletClient?.account.address ?? canonical;
	log(
		`network ${target.network}${target.profileId ? ` (profile ${target.profileId})` : ""}; canonical deployer ${canonical ?? "NOT CONFIGURED"}; ${walletClient ? `signer ${walletClient.account.address}${values.impersonate ? " (impersonated)" : ""}` : "no key: verify only"}`,
	);
	if (!deployer)
		throw new Error(
			`the ${target.network} canonical deployer is not configured (DEPLOYERS.${target.network} in deploy/config.ts), so there are no addresses to verify`,
		);
	// `core` prints its plan first and refuses there (planOrRefuse); nothing else signs for a class
	// without a canonical deployer either.
	if (walletClient && !canonical && command !== "core")
		throw new Error(
			`the ${target.network} canonical deployer is not configured (DEPLOYERS.${target.network} in deploy/config.ts); refusing to sign for chain ${chainId}`,
		);
	return {
		publicClient,
		walletClient,
		deployer,
		network: target.network,
		record,
		log,
		chainId,
		chain,
		local,
		target,
	};
}

/**
 * Prints the plan and refuses what must not be signed: a blocker (an override without release
 * code, foreign code, a Canonical Deployer that is not configured), or, when signing, a mainnet
 * deviation the record does not already list as confirmed (see deviationGate). Returns the plan
 * and the addresses deployCore must use.
 */
async function planOrRefuse(
	ctx: Awaited<ReturnType<typeof deployerContext>>,
	selected: Release,
): Promise<{ plan: Plan; fixed: ReturnType<typeof fixedAddresses> }> {
	const plan = await planCore(ctx.publicClient, {
		network: ctx.network,
		signer: ctx.walletClient?.account.address ?? null,
		overrides: ctx.target.overrides,
		record: ctx.record,
		release: selected.version,
		verifyOnly: !ctx.walletClient,
		acceptUnverifiedImplementation: values["accept-unverified-implementation"],
	});
	for (const line of formatPlan(plan)) log(line);
	if (plan.blockers.length)
		throw new Error(`refusing to deploy:\n  ${plan.blockers.join("\n  ")}`);
	const gate = deviationGate(
		plan,
		ctx.target.profileId ?? `chain-${ctx.chainId}`,
		{ interactive: false, signs: Boolean(ctx.walletClient) },
	);
	if (gate.kind === "refuse") throw new Error(gate.reason);
	if (plan.deviations.length && ctx.walletClient)
		recordDeviations(ctx.record, plan.deviations, false);
	// An upgrade the chain executed (through the timelock, a Safe, or directly) that the record does
	// not show yet. Recorded before deployCore, so it verifies the upgrade target in place.
	if (reconcileRecord(ctx.record, plan))
		log("  recorded the paymaster implementation the proxy was upgraded to");
	// The record names the key that deployed; a run that only finds every contract in place deploys
	// nothing and leaves it.
	if (ctx.walletClient && plan.contracts.some((c) => c.code.state === "empty"))
		ctx.record.deployer = ctx.walletClient.account.address;
	// `core --self-hosted` marks the record, also when every contract was already in place, so a
	// rerun marks a record written before the marker existed. Every later run then takes this key as
	// the chain's deployer (records.ts activateRecordedSelfHosted). Written only when the run completes.
	if (values["self-hosted"] && ctx.walletClient) {
		ctx.record.deployer = ctx.walletClient.account.address;
		ctx.record.selfHosted = true;
	}
	return { plan, fixed: fixedAddresses(plan) };
}

/** Refuses or records a non-canonical upgrade signer (plan.ts upgradeDeviation) before deploying. */
function upgradeSignerGuard(
	ctx: Awaited<ReturnType<typeof deployerContext>>,
	selected: Release,
	of: UpgradeOf,
): void {
	const check = upgradeDeviation(
		ctx.network,
		classDeployer(ctx.network),
		signer(ctx).account.address,
		of,
		upgradeTargetLabel(selected, of),
	);
	if (check.kind === "refuse") throw new Error(check.reason);
	if (check.kind === "record") {
		log(`  ⚠ DEVIATION: ${check.message}. Recorded in the deployment record.`);
		recordDeviations(ctx.record, [check.deviation], false);
	}
}

function signer(ctx: DeployContext): WalletClient<Transport, Chain, Account> {
	if (!ctx.walletClient) throw new Error(`\`${command}\` needs a signer`);
	return ctx.walletClient;
}

/**
 * --release, else the chain profile's release, else the latest. `dev` — the working tree,
 * unreleased — only on a local chain.
 */
function release(local: boolean, target?: Network): Release {
	const version = values.release ?? target?.profile?.release ?? latestRelease();
	if (version === DEV_RELEASE) localOnly(local, "--release dev");
	const loaded = loadRelease(version);
	log(`release ${loaded.version}`);
	return loaded;
}

function save(ctx: DeployContext): void {
	log(`recorded in ${writeRecord(ctx.record, values["record-dir"])}`);
}

async function main(): Promise<void> {
	// Every command parses every option: refuse the flag here, or a command that never reaches
	// deployerContext would ignore it without a word.
	if (values["self-hosted"] && command !== "core")
		throw new Error(
			selfHostedProblem({ command, local: false }) ??
				"--self-hosted is for `core` only",
		);
	switch (command) {
		case "addresses": {
			for (const network of ["mainnet", "testnet", "local"] as const) {
				const deployer = classDeployer(network);
				log(`${network}: canonical deployer ${deployer ?? "NOT CONFIGURED"}`);
				if (!deployer) continue;
				for (const [key, label] of Object.entries(LABELS) as [
					LabelKey,
					string,
				][]) {
					log(
						`  ${key.padEnd(24)} ${create3Address(deployer, label)}  (${label})`,
					);
				}
			}
			log(
				"These are the deterministic addresses; a chain profile may override single contracts (deploy/chains/).",
			);
			return;
		}
		case "install-createx":
		case "install-entrypoint": {
			const { chain, transport, publicClient, local } = await connect();
			localOnly(local, command);
			const testClient = createTestClient({ chain, transport, mode: "anvil" });
			if (command === "install-createx")
				await installCreateX(publicClient, testClient, log);
			else
				await installEntryPoint(publicClient, testClient, DEPLOYERS.local, log);
			return;
		}
		case "p256": {
			const ctx = await deployerContext();
			await deployP256Verifier(ctx.publicClient, signer(ctx), log);
			return;
		}
		case "core": {
			const ctx = await deployerContext({ verifyOnly: true });
			// The guided wizard's prerequisite checks, here too: this low-level command signs as well.
			// Local chains install CreateX and the EntryPoint themselves (install-createx, install-entrypoint).
			if (!ctx.local) {
				const prerequisites = await chainPrerequisites(
					ctx.publicClient,
					ctx.chainId,
				);
				for (const p of prerequisites)
					log(`  ${p.ok ? "✓" : "✗"} ${p.name}: ${p.detail}`);
				const missing = prerequisites.filter((p) => !p.ok);
				if (missing.length)
					throw new Error(
						`refusing to deploy: the chain does not meet ${missing.map((p) => p.name).join(", ")}`,
					);
			}
			const admin = address("role-admin");
			assertRoleAdminNotDeployer(
				admin,
				ctx.walletClient?.account.address ?? null,
				ctx.local,
			);
			const selected = release(ctx.local, ctx.target);
			const config = paymasterConfig(ctx.target);
			const { plan, fixed } = await planOrRefuse(ctx, selected);
			// An existing proxy must already be configured as this run would deploy it (implementation,
			// ROLE_ADMIN, EntryPoint, no deployer holding ROLE_ADMIN) before anything is recorded: the
			// same check the guided wizard runs, here also for the verify-only Helm Job. Fees that were
			// tuned since are reported, not refused.
			for (const warning of await verifyCoreState(
				ctx.publicClient,
				admin,
				config,
				plan,
				{
					timelock: values.timelock
						? address("timelock")
						: ctx.target.profile?.timelock?.address,
					acceptUnverifiedImplementation:
						values["accept-unverified-implementation"],
					record: ctx.record,
				},
			))
				log(`  ⚠ ${warning}`);
			await deployCore(ctx, selected, { ...config, roleAdmin: admin }, fixed);
			save(ctx);
			return;
		}
		case "testing": {
			const ctx = await deployerContext({ verifyOnly: true });
			const problem = testingProblem(ctx.chainId, ctx.network);
			if (problem) throw new Error(problem);
			await deployTesting(ctx, release(ctx.local, ctx.target), {
				holder: address("holder"),
				owner: address("owner"),
				entryPoint: address("entry-point"),
				fundWei: parseEther(required("fund-eth")),
				privateTestErc20: privateTestErc20Wanted({
					local: ctx.local,
					optIn: ctx.target.profile?.privateTestErc20,
				}),
			});
			save(ctx);
			return;
		}
		case "test-token": {
			const ctx = await deployerContext({ verifyOnly: true });
			const problem = testTokenProblem({
				chainId: ctx.chainId,
				network: ctx.network,
				local: ctx.local,
				signer: ctx.walletClient?.account.address,
				canonical: classDeployer(ctx.network),
			});
			if (problem) throw new Error(problem);
			// The holder only receives the initial supply when the token is deployed: it is neither part
			// of the CREATE3 address nor of the runtime code, so a verify-only run does not need it, and
			// a rerun over an existing token cannot apply or check it.
			const existing = await ctx.publicClient.getCode({
				address: create3Address(ctx.deployer, LABELS.testErc20),
			});
			const deployed = Boolean(existing && existing !== "0x");
			if (deployed && values.holder)
				log(
					`  note: the test ERC-20 is already deployed; --holder ${getAddress(values.holder)} is ignored (only the deploying run mints the supply)`,
				);
			if (!deployed && ctx.walletClient && !values.holder)
				throw new Error(
					"--holder is required to deploy the test ERC-20 (it receives the initial supply)",
				);
			// The profile's release, as `core`: both chains must get the same bytecode at the same address.
			await deployTestToken(
				ctx,
				release(ctx.local, ctx.target),
				values.holder ? address("holder") : zeroAddress,
			);
			save(ctx);
			return;
		}
		case "private-test-token": {
			const ctx = await deployerContext({ verifyOnly: true });
			const problem = privateTestTokenProblem({
				chainId: ctx.chainId,
				network: ctx.network,
				local: ctx.local,
				optIn: ctx.target.profile?.privateTestErc20,
				signer: ctx.walletClient?.account.address,
				canonical: classDeployer(ctx.network),
			});
			if (problem) throw new Error(problem);
			await deployPrivateTestToken(ctx);
			save(ctx);
			return;
		}
		case "upgrade": {
			const which = required("contract");
			if (which !== "paymaster" && which !== "wallet")
				throw new Error("--contract is paymaster or wallet");
			// The upgrader sends upgradeToAndCall itself, and the RPC keeps `from` only for the key
			// that signed the request. Its key is checked before deployerContext() connects, so a
			// missing key stops the run before the upgrade target is deployed.
			const executes =
				which === "paymaster" && values.execute && !values.timelock;
			// The key is parsed first, so a malformed key gets this command's message, not viem's.
			const upgraderKey = executes ? upgraderPrivateKey() : undefined;
			const upgraderSigner = executes
				? rpcSigner("UPGRADER_PRIVATE_KEY")
				: undefined;
			const ctx = await deployerContext();
			const of =
				which === "paymaster"
					? "paymasterImplementation"
					: "walletImplementation";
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
			const proxy = await paymasterProxy(
				ctx.publicClient,
				ctx.record,
				ctx.target,
			);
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
			return;
		}
		case "timelock": {
			const { chainId, chain, transport, publicClient, local } = await connect(
				rpcSigner("ROLE_ADMIN_PRIVATE_KEY"),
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
				if (
					!isContractAccount(await publicClient.getCode({ address: proposer }))
				)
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
			return;
		}
		case "handoff": {
			// Only --execute sends from ROLE_ADMIN. The plan only reads, so it needs no key and goes
			// unsigned: ROLE_ADMIN may be a Safe, which has none.
			if (values["signed-rpc"] && !values.execute)
				log(
					"--signed-rpc: the plan only reads, so its requests go unsigned; --execute signs with ROLE_ADMIN_PRIVATE_KEY",
				);
			const { chainId, chain, transport, publicClient, local } = await connect(
				values.execute ? rpcSigner("ROLE_ADMIN_PRIVATE_KEY") : undefined,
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
				log(
					`nothing to do: ${timelock} already holds every timelocked role alone`,
				);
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
			return;
		}
		default:
			console.error(
				"usage: giano-deploy addresses | core | testing | test-token | private-test-token | upgrade | timelock | handoff | p256 | install-createx | install-entrypoint  (see deploy/cli.ts)",
			);
			process.exit(2);
	}
}

main().catch((error: unknown) => {
	const message = error instanceof Error ? error.message : String(error);
	// viem quotes the request URL in its errors ("URL: …"), and a provider key can sit in it.
	console.error(redactRpcUrls(message, [values.rpc]));
	process.exit(1);
});
