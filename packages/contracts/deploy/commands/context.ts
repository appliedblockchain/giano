/**
 * What every `deploy:cli` command shares: the parsed flags and the helpers that read them (the
 * connection, the network class, the deployment record, the signer). Built once per run by
 * `createCli`; each command module under deploy/commands/ takes it as its only argument.
 *
 * The order of the checks inside these helpers is deliberate: keys are read and refused before any
 * request is sent (rpcSigner, upgraderPrivateKey), and the record is checked before an address is
 * derived (deployerContext). deploy/cli.ts describes the commands and flags.
 */

import { writeFileSync } from "node:fs";
import {
	type Account,
	type Address,
	type Chain,
	createTestClient,
	createWalletClient,
	getAddress,
	type LocalAccount,
	type PublicClient,
	type Transport,
	type WalletClient,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { ENTRY_POINT_ADDRESS } from "../../entrypoint";
import {
	parseDuration,
	TIMELOCKED_FUNCTION_NAMES,
	type TimelockDelays,
	type TimelockedFunctionName,
} from "../../timelock";
import type { CliValues } from "../cli";
import {
	activateRehearsal,
	activateSelfHosted,
	assertNetworkClass,
	classDeployer,
	DEPLOYERS,
	LOCAL_CHAIN_IDS,
	type NetworkClass,
	type OverrideKey,
	PAYMASTER_DEFAULTS,
	PROFILE_NETWORKS,
	redactRpcUrl,
} from "../config";
import {
	type DeployContext,
	type UpgradeOf,
	upgradeTargetLabel,
} from "../deploy";
import { KEY_ENV } from "../keys";
import { impersonate } from "../local";
import {
	deviationGate,
	fixedAddresses,
	formatPlan,
	type Plan,
	planCore,
	reconcileRecord,
	upgradeDeviation,
} from "../plan";
import {
	type CoreConfig,
	selfHostedProblem,
	selfHostedRecordProblem,
} from "../preflight";
import {
	type ChainProfile,
	loadProfile,
	paymasterParams,
	profileForChain,
} from "../profiles";
import {
	activateRecordedSelfHosted,
	type DeploymentRecord,
	deploymentsDir,
	readRecord,
	recordDeviations,
	recordPath,
	writeRecord,
} from "../records";
import {
	DEV_RELEASE,
	latestRelease,
	loadRelease,
	type Release,
} from "../release";
import { type ChainSession, openChain } from "../session";

export type Network = {
	network: NetworkClass;
	/** The committed profile's id, when the class came from one. */
	profileId?: string;
	/** The profile itself, when the class came from one. */
	profile?: ChainProfile;
	overrides: Partial<Record<OverrideKey, string>>;
};

export type Cli = ReturnType<typeof createCli>;
/** What `deployerContext` resolves: the deploy context of a command that signs as the deployer. */
export type DeployerContext = Awaited<ReturnType<Cli["deployerContext"]>>;

export function createCli(values: CliValues, command: string) {
	const log = (line: string) => console.log(line);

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
		const key = process.env[KEY_ENV.roleAdmin];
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
		const proxy = plan.contracts.find(
			(c) => c.key === "paymasterProxy",
		)?.actual;
		if (!proxy)
			throw new Error(
				`no paymaster proxy is recorded for this chain and the ${target.network} canonical deployer is not configured; pass the chain's record (--record-dir)`,
			);
		return proxy;
	}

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
				? loadProfile({ chainConfig: values["chain-config"] })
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
		const profile = target.profile
			? paymasterParams(target.profile)
			: undefined;
		// The wallet implementation hardcodes the canonical EntryPoint v0.9: a paymaster bound to another
		// one could never sponsor a Giano account. Only a local chain may point elsewhere.
		if (
			target.network !== "local" &&
			getAddress(values["entry-point"] ?? ENTRY_POINT_ADDRESS) !==
				getAddress(ENTRY_POINT_ADDRESS)
		)
			throw new Error(
				`--entry-point is for local chains only: the wallet implementation is bound to the canonical EntryPoint v0.9 (${ENTRY_POINT_ADDRESS})`,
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
		const key = process.env[KEY_ENV.upgrader];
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
	async function connect(signer?: LocalAccount): Promise<ChainSession> {
		const session = await openChain(required("rpc"), { signer });
		// Before any address is derived: a rehearsal's stand-in deployer only ever answers on a fork.
		const rehearsal = await activateRehearsal(session.publicClient);
		if (rehearsal)
			log(
				`REHEARSAL on an anvil fork: stand-in deployer ${rehearsal}; records go to ${deploymentsDir()}`,
			);
		log(
			`chain ${session.chainId} via ${redactRpcUrl(session.url)}${session.local ? " (local)" : ""}`,
		);
		return session;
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
			rpcSigner(KEY_ENV.canonicalDeployer),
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
			const key = process.env[KEY_ENV.canonicalDeployer];
			if (key)
				walletClient = createWalletClient({
					chain,
					transport,
					account: privateKeyToAccount(key as `0x${string}`),
				});
			else if (!verifyOnly)
				throw new Error(
					recorded
						? `set CANONICAL_DEPLOYER_PRIVATE_KEY to the key of ${recorded}, this chain's self-hosted deployer, which the deployment record names`
						: `set CANONICAL_DEPLOYER_PRIVATE_KEY (the ${target.network} canonical deployer, from its 1Password item), or pass --impersonate on a local chain`,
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
				`${recordPath(chainId, values["record-dir"] ?? deploymentsDir())} is marked self-hosted for deployer ${getAddress(recorded)}, not ${getAddress(walletClient.account.address)}. \`core\` signs on a self-hosted chain only with that key: set CANONICAL_DEPLOYER_PRIVATE_KEY to it, or unset it to verify only`,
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
			acceptUnverifiedImplementation:
				values["accept-unverified-implementation"],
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
		if (
			ctx.walletClient &&
			plan.contracts.some((c) => c.code.state === "empty")
		)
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
			log(
				`  ⚠ DEVIATION: ${check.message}. Recorded in the deployment record.`,
			);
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
		const version =
			values.release ?? target?.profile?.release ?? latestRelease();
		if (version === DEV_RELEASE) localOnly(local, "--release dev");
		const loaded = loadRelease(version);
		log(`release ${loaded.version}`);
		return loaded;
	}

	function save(ctx: DeployContext): void {
		log(`recorded in ${writeRecord(ctx.record, values["record-dir"])}`);
	}

	return {
		values,
		command,
		log,
		required,
		address,
		timelockDelays,
		roleAdminClient,
		paymasterProxy,
		resolveNetwork,
		chainRecord,
		paymasterConfig,
		writeSafeJson,
		rpcSigner,
		upgraderPrivateKey,
		connect,
		localOnly,
		deployerContext,
		planOrRefuse,
		upgradeSignerGuard,
		signer,
		release,
		save,
	};
}
