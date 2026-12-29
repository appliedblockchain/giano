/**
 * The deployment plan: for every core contract, where its class says it should be (expected), where
 * this run will put or find it (actual), what code is there, and whether that is a deviation.
 *
 * The Deterministic Address is CREATE3(the chain's Canonical Deployer, the contract's label), or, for an
 * implementation the chain has been upgraded to, CREATE3 of its versioned label
 * (`giano.paymaster.impl@v2`, listed in the record's `upgrades`). The actual address is, in order:
 *   1. the profile's override (`addresses` in deploy/chains/<profile>.json);
 *   2. the address the chain's deployment record already lists, when that is not the expected one;
 *   3. the Deterministic Address, when a contract is already there;
 *   4. CREATE3(the signing key's address, the label): CreateX's permissioned salt binds the address
 *      to the sender, so a key other than the Canonical Deployer can never land on the Deterministic Address.
 *
 * Nothing here signs or sends. The guided wizard and `deploy:cli core` both build this plan, print it,
 * gate on its deviations (mainnet) and then hand the actual addresses to deployCore.
 */
import {
	type Address,
	getAddress,
	type Hex,
	keccak256,
	type PublicClient,
} from "viem";
import {
	implementationFromSlot,
	proxyImplementationWithSource,
	UPGRADED_LOG_CHUNK,
	UPGRADED_LOG_MAX_CHUNKS,
	UPGRADED_TOPIC,
} from "../erc1967";
import { gianoSmartWalletFactoryAbi } from "../generated";
import { type ReleaseContractName, releaseOf } from "../release-code";
import {
	CONTRACT_OF,
	classDeployer,
	LABELS,
	type LabelKey,
	type NetworkClass,
	OVERRIDE_KEYS,
	type OverrideKey,
	selfHostedDeployerAddress,
} from "./config";
import { create3Address } from "./create3";
import { type DeploymentRecord, paymasterProxyDeployBlock } from "./records";
import { DEV_RELEASE } from "./release";

/** The core contracts: the ones a chain profile may override (config.ts OVERRIDE_KEYS). */
export const CORE_KEYS: typeof OVERRIDE_KEYS = OVERRIDE_KEYS;
export type CoreKey = OverrideKey;

export { IMPLEMENTATION_SLOT } from "../erc1967";

export type DeviationReason =
	/** The profile overrides the contract's address. */
	| "override"
	/** The signing key is not the class's canonical deployer, so it deploys at its own addresses. */
	| "non-canonical-signer"
	/** The chain already has the contract, at an address other than the expected one. */
	| "existing-elsewhere";

export const DEVIATION_REASONS: Record<DeviationReason, string> = {
	override: "address overridden in the chain profile",
	"non-canonical-signer":
		"signed by a key that is not the class's canonical deployer",
	"existing-elsewhere":
		"already deployed at a non-deterministic address (deployment record)",
};

export type CodeState =
	| { state: "empty" }
	| { state: "release"; release: string }
	| { state: "foreign"; codehash: Hex };

export type PlannedContract = {
	key: CoreKey;
	/** The base label, or the versioned one of a canonical upgrade target the record lists. */
	label: string;
	contract: ReleaseContractName;
	/** CREATE3(Canonical Deployer, label); null when the Canonical Deployer is not configured, or for the timelock. */
	expected: Address | null;
	/** Where this run finds or deploys it; null when neither a key nor the Canonical Deployer is known. */
	actual: Address | null;
	source: "override" | "recorded" | "deterministic" | "signer" | "unknown";
	code: CodeState;
	deviation?: DeviationReason;
};

export type Deviation = {
	key: CoreKey;
	reason: DeviationReason;
	expected: Address | null;
	actual: Address | null;
	/**
	 * True when the deployment record already lists this contract at this address as a confirmed
	 * deviation (whatever reason a rerun now gives for it): an operator accepted it, so it is reported
	 * but not confirmed again.
	 */
	acknowledged: boolean;
};

export type Plan = {
	network: NetworkClass;
	/** The class's canonical deployer; null when not configured yet (the run must not sign). */
	classDeployer: Address | null;
	/** The address of the signing key; null for a run without a key (plan or verify only). */
	signer: Address | null;
	contracts: PlannedContract[];
	deviations: Deviation[];
	/** Reasons this plan must not be executed, whatever the operator confirms. */
	blockers: string[];
	/**
	 * Upgrades the chain executed that its record does not show yet: the paymaster proxy points at a
	 * recorded upgrade target holding release code, though the record still names the previous
	 * implementation. The plan already uses `to`; a run that saves the record writes it back
	 * ({@link reconcileRecord}).
	 */
	reconciled: Reconciliation[];
	/**
	 * What the plan relies on without having verified it, because the run accepted it
	 * (`acceptUnverifiedImplementation`). {@link formatPlan} prints each one.
	 */
	warnings: string[];
};

/** One executed upgrade the plan read from the chain rather than from the record. */
export type Reconciliation = {
	key: "paymasterImplementation";
	/** What the record names; null when it names nothing. */
	from: Address | null;
	to: Address;
};

export type PlanInput = {
	network: NetworkClass;
	signer: Address | null;
	overrides?: Partial<Record<OverrideKey, string>>;
	record?: DeploymentRecord;
	/**
	 * The release the run deploys. Existing code at a non-overridden address (deterministic or
	 * recorded) must be this release's; only an explicit override may hold any release.
	 */
	release?: string;
	/**
	 * A run that will deploy nothing (`deploy:cli core` without a key, e.g. the Helm Job): existing
	 * code may be any release's. A keyless `--plan` previews a deployment and keeps the check.
	 */
	verifyOnly?: boolean;
	/** For tests: the Canonical Deployer instead of deploy/config.ts. */
	deployer?: Address | null;
	/**
	 * Accept a paymaster implementation read from the proxy's `Upgraded` logs, because the RPC
	 * refuses `eth_getStorageAt` (`--accept-unverified-implementation`). The plan then relies on it
	 * and warns. Without it, such an implementation is a blocker and is never reconciled: the code
	 * the proxy delegates to can emit an `Upgraded` event that names another address.
	 */
	acceptUnverifiedImplementation?: boolean;
};

/**
 * Why the paymaster implementation the plan read is not proof of what the proxy at `proxy` runs:
 * it was read from the proxy's `Upgraded` logs, because the RPC refuses `eth_getStorageAt`. The
 * refusal when the run did not accept it, else the warning.
 */
export function unverifiedImplementation(
	proxy: Address,
	implementation: Address | null,
	accepted: boolean,
): string {
	return accepted
		? `paymaster proxy at ${proxy}: implementation ${implementation ?? "(none)"} read from Upgraded logs, not verified against the implementation slot (the RPC refuses eth_getStorageAt); accepted.`
		: `paymaster proxy at ${proxy}: the RPC refuses eth_getStorageAt, so its implementation ${implementation ?? "(none)"} was read from Upgraded logs and is not verified. The code the proxy delegates to can emit an Upgraded event that names another address. Check the implementation slot through an RPC that allows eth_getStorageAt, or rerun with --accept-unverified-implementation to accept it.`;
}

/** The code at `address`; when it is several releases' code, `release` (the run's) if one of them. */
async function codeAt(
	client: PublicClient,
	contract: ReleaseContractName,
	address: Address,
	release?: string,
): Promise<CodeState> {
	const code = await client.getCode({ address });
	if (!code || code === "0x") return { state: "empty" };
	const match = releaseOf(contract, code, address, release);
	return match
		? { state: "release", release: match.release }
		: { state: "foreign", codehash: keccak256(code) };
}

const same = (a: Address | null, b: Address | null) =>
	a !== null && b !== null && getAddress(a) === getAddress(b);

/**
 * The record's upgrade target for `key` at `address`, when it is the deterministic one: deployed by
 * `deployer` under its versioned label, so CREATE3(deployer, that label) is `address`. Such an
 * address is where every chain of the class has that upgrade, not a deviation.
 */
export function canonicalUpgrade(
	key: LabelKey,
	address: Address,
	deployer: Address | null,
	upgrades: DeploymentRecord["upgrades"] = [],
): DeploymentRecord["upgrades"][number] | undefined {
	if (!deployer) return undefined;
	return upgrades.find(
		(u) =>
			u.of === key &&
			same(u.address, address) &&
			same(create3Address(deployer, u.label), address),
	);
}

/**
 * Where `address`, recorded under `key`, sits for the Canonical Deployer: its Deterministic Address (the
 * versioned label's for a canonical upgrade target, else the base label's) and whether it is there.
 */
export function placementOf(
	key: LabelKey,
	address: Address,
	deployer: Address | null,
	upgrades: DeploymentRecord["upgrades"] = [],
): { expected: Address | null; deterministic: boolean } {
	const upgrade = canonicalUpgrade(key, address, deployer, upgrades);
	const expected = deployer
		? create3Address(deployer, upgrade?.label ?? LABELS[key])
		: null;
	return { expected, deterministic: same(address, expected) };
}

/** Builds the plan from the chain's state. Reads only. */
export async function planCore(
	client: PublicClient,
	input: PlanInput,
): Promise<Plan> {
	const deployer =
		input.deployer === undefined
			? classDeployer(input.network)
			: input.deployer;
	const signer = input.signer ? getAddress(input.signer) : null;
	const overrides = input.overrides ?? {};
	const blockers: string[] = [];
	const warnings: string[] = [];
	if (!deployer)
		blockers.push(
			`The ${input.network} canonical deployer is not configured (DEPLOYERS.${input.network} in packages/contracts/deploy/config.ts). Nothing can be signed for a ${input.network} chain until it is set.`,
		);

	// An upgrade can be executed by a timelock, a Safe or anyone holding the role, so the record is not
	// always told. The proxy's implementation slot is the truth; a recorded upgrade target there wins.
	const reconciled = await executedUpgrades(client, input, overrides);

	const contracts: PlannedContract[] = [];
	for (const key of CORE_KEYS) {
		const contract = CONTRACT_OF[key];
		const override = overrides[key] ? getAddress(overrides[key]) : null;
		const executed = reconciled.find((r) => r.key === key)?.to;
		const recorded = executed
			? executed
			: input.record?.contracts[key]?.address
				? getAddress(input.record.contracts[key].address)
				: null;
		// A recorded upgrade target at its own deterministic address (`upgrade --execute` records the
		// implementation the proxy now uses) is expected there; it may hold a newer release.
		const upgrade =
			recorded && !override
				? canonicalUpgrade(key, recorded, deployer, input.record?.upgrades)
				: undefined;
		const label = upgrade?.label ?? LABELS[key];
		const expected = deployer ? create3Address(deployer, label) : null;
		let actual: Address | null;
		let source: PlannedContract["source"];
		let code: CodeState = { state: "empty" };
		if (override) {
			actual = override;
			source = "override";
			code = await codeAt(client, contract, actual, input.release);
		} else if (recorded && (upgrade || !same(recorded, expected))) {
			actual = recorded;
			source = "recorded";
			code = await codeAt(client, contract, actual, input.release);
		} else {
			const atExpected = expected
				? await codeAt(client, contract, expected, input.release)
				: undefined;
			if (expected && atExpected && atExpected.state !== "empty") {
				actual = expected;
				source = "deterministic";
				code = atExpected;
			} else if (signer) {
				actual = create3Address(signer, label);
				source = same(actual, expected) ? "deterministic" : "signer";
				code = same(actual, expected)
					? (atExpected ?? { state: "empty" })
					: await codeAt(client, contract, actual, input.release);
			} else {
				actual = expected;
				source = expected ? "deterministic" : "unknown";
				code = atExpected ?? { state: "empty" };
			}
		}
		let deviation: DeviationReason | undefined;
		if (expected && !same(actual, expected))
			deviation =
				source === "override"
					? "override"
					: source === "recorded"
						? "existing-elsewhere"
						: "non-canonical-signer";
		contracts.push({
			key,
			label,
			contract,
			expected,
			actual,
			source,
			code,
			deviation,
		});

		const where = `${key} at ${actual}`;
		// A local `--release dev` run deploys unreleased code, which no fingerprint matches: on a rerun
		// that code is the run's own, not foreign (deployCore records it the same way). `dev` is no
		// published release either, so any release already on the local chain is accepted as is.
		const devCode = input.network === "local" && input.release === DEV_RELEASE;
		if (source === "override" || source === "recorded") {
			if (code.state === "empty")
				blockers.push(
					`${where} (${source}) has no code. An ${source === "override" ? "override" : "recorded address"} must already hold release code; it is never deployed.`,
				);
			else if (code.state === "foreign" && !devCode)
				blockers.push(
					`${where} (${source}) holds code ${code.codehash}, which matches no release's ${contract}.`,
				);
		} else if (code.state === "foreign" && !devCode)
			blockers.push(
				`${where} is occupied by code ${code.codehash} that matches no release's ${contract}. Stop and investigate; never overwrite the deployment record.`,
			);
		// A deployment mixes releases: it would deploy the missing contracts at the selected one next
		// to code of another. A verify-only run (the Helm Job) deploys nothing and accepts any release,
		// as deployCore does: a chain keeps the release it was adopted at.
		if (
			!input.verifyOnly &&
			source !== "override" &&
			!upgrade &&
			!devCode &&
			code.state === "release" &&
			input.release &&
			code.release !== input.release
		)
			blockers.push(
				`${where} already holds release ${code.release}, not the selected ${input.release}. Select ${code.release}, or use the upgrade procedure.`,
			);
	}

	blockers.push(
		...(await immutableProblems(
			client,
			contracts,
			input.acceptUnverifiedImplementation ?? false,
			warnings,
			input.record,
		)),
	);

	const deviations = contracts
		.filter((c) => c.deviation)
		.map(({ key, deviation, expected, actual }) => ({
			key,
			reason: deviation as DeviationReason,
			expected,
			actual,
			acknowledged: (input.record?.deviations ?? []).some(
				(d) => d.confirmed && d.contract === key && same(d.actual, actual),
			),
		}));
	return {
		network: input.network,
		classDeployer: deployer,
		signer,
		contracts,
		deviations,
		blockers,
		reconciled,
		warnings,
	};
}

/**
 * The paymaster upgrade the chain executed that the record does not show: the proxy points at an
 * implementation the record lists among its upgrade targets, and that implementation holds paymaster
 * release code. An implementation that is not a recorded target is left to the usual blocker. An
 * implementation read from the proxy's `Upgraded` logs is not reconciled unless the run accepts it
 * (`acceptUnverifiedImplementation`); immutableProblems refuses the plan then.
 */
async function executedUpgrades(
	client: PublicClient,
	input: PlanInput,
	overrides: Partial<Record<OverrideKey, string>>,
): Promise<Reconciliation[]> {
	const record = input.record;
	if (!record || overrides.paymasterImplementation) return [];
	const proxy =
		overrides.paymasterProxy ?? record.contracts.paymasterProxy?.address;
	if (!proxy) return [];
	const proxyCode = await client.getCode({ address: getAddress(proxy) });
	if (!proxyCode || proxyCode === "0x") return [];
	const read = await proxyImplementationWithSource(client, getAddress(proxy), {
		fromBlock: paymasterProxyDeployBlock(record, getAddress(proxy)),
	});
	if (read.source === "logs" && !input.acceptUnverifiedImplementation)
		return [];
	const current = read.implementation;
	if (!current) return [];
	const named = record.contracts.paymasterImplementation?.address ?? null;
	if (same(named, current)) return [];
	const target = record.upgrades.find(
		(u) => u.of === "paymasterImplementation" && same(u.address, current),
	);
	if (!target) return [];
	if ((await codeAt(client, "GianoPaymaster", current)).state !== "release")
		return [];
	return [
		{
			key: "paymasterImplementation",
			from: named ? getAddress(named) : null,
			to: getAddress(current),
		},
	];
}

/**
 * Writes the plan's reconciled upgrades into `record`, as `upgrade --execute` records its own: the
 * upgrade target, with its placement. Returns whether anything changed.
 */
export function reconcileRecord(record: DeploymentRecord, plan: Plan): boolean {
	let changed = false;
	for (const { key, to } of plan.reconciled) {
		const target = record.upgrades.find(
			(u) => u.of === key && same(u.address, to),
		);
		if (!target) continue;
		const { of: _of, ...deployed } = target;
		record.contracts[key] = {
			...deployed,
			...placementOf(key, to, plan.classDeployer, record.upgrades),
		};
		changed = true;
	}
	return changed;
}

/**
 * The semantic checks behind the masked immutables (deploy/immutable-checks.ts), for contracts that
 * already exist, overrides included: an existing factory must clone the planned wallet
 * implementation, and an existing paymaster proxy (itself release proxy code, which codeAt checked)
 * must point at the planned paymaster implementation, which must be paymaster release code. An
 * implementation read from the proxy's `Upgraded` logs is a problem unless `acceptUnverified`, and
 * then a line in `warnings`.
 */
async function immutableProblems(
	client: PublicClient,
	contracts: PlannedContract[],
	acceptUnverified: boolean,
	warnings: string[],
	record?: DeploymentRecord,
): Promise<string[]> {
	const problems: string[] = [];
	const find = (key: CoreKey) => contracts.find((c) => c.key === key);
	const factory = find("factory");
	const wallet = find("walletImplementation");
	if (factory?.actual && factory.code.state === "release") {
		const implementation = (await client.readContract({
			address: factory.actual,
			abi: gianoSmartWalletFactoryAbi,
			functionName: "implementation",
		})) as Address;
		if (!same(implementation, wallet?.actual ?? null))
			problems.push(
				`factory at ${factory.actual} clones the wallet implementation ${implementation}, not the planned ${wallet?.actual}. Override walletImplementation with ${implementation}, or investigate.`,
			);
	}
	const proxy = find("paymasterProxy");
	const paymaster = find("paymasterImplementation");
	if (proxy?.actual && proxy.code.state === "release") {
		const read = await proxyImplementationWithSource(client, proxy.actual, {
			fromBlock: paymasterProxyDeployBlock(record, proxy.actual),
		});
		const implementation = read.implementation;
		if (read.source === "logs") {
			if (!acceptUnverified) {
				problems.push(
					unverifiedImplementation(proxy.actual, implementation, false),
				);
				return problems;
			}
			warnings.push(
				unverifiedImplementation(proxy.actual, implementation, true),
			);
		}
		const code = implementation
			? await codeAt(client, "GianoPaymaster", implementation)
			: ({ state: "empty" } as const);
		if (code.state !== "release")
			problems.push(
				`paymaster proxy at ${proxy.actual} points at ${implementation ?? "nothing"}, which holds no paymaster release code.`,
			);
		else if (!same(implementation, paymaster?.actual ?? null))
			problems.push(
				`paymaster proxy at ${proxy.actual} points at ${implementation}, not the planned paymaster implementation ${paymaster?.actual}. Override paymasterImplementation with ${implementation}, or use the upgrade procedure.`,
			);
	}
	return problems;
}

/**
 * The addresses deployCore must use rather than derive from the signer: overrides, recorded
 * addresses, and anything already deployed (a non-canonical signer reuses a contract already at the
 * Deterministic Address instead of deploying its own).
 */
export function fixedAddresses(plan: Plan): Partial<Record<CoreKey, Address>> {
	const fixed: Partial<Record<CoreKey, Address>> = {};
	for (const c of plan.contracts) {
		if (!c.actual) continue;
		if (
			c.code.state !== "empty" ||
			c.source === "override" ||
			c.source === "recorded"
		)
			fixed[c.key] = c.actual;
	}
	return fixed;
}

/** True when `plan` deploys the paymaster proxy: it had no code when the plan was made. */
export function deploysPaymasterProxy(plan: Plan): boolean {
	return plan.contracts.some(
		(c) => c.key === "paymasterProxy" && c.code.state === "empty",
	);
}

/**
 * True when the proxy's only `Upgraded` event, from the deployment block to the head, is the one in
 * `transactionHash`, and it names `implementation`. The release proxy and the release paymaster
 * change the implementation slot only with an `Upgraded` event, so the slot then holds
 * `implementation`: on an RPC that refuses `eth_getStorageAt`, this proves what the slot would. False
 * when the transaction failed, holds no such event or more than one, a later `Upgraded` event exists,
 * or the deployment is more than {@link UPGRADED_LOG_MAX_CHUNKS} spans of
 * {@link UPGRADED_LOG_CHUNK} blocks behind the head.
 */
export async function onlyDeploymentUpgrade(
	client: PublicClient,
	proxy: Address,
	transactionHash: Hex,
	implementation: Address,
): Promise<boolean> {
	const receipt = await client.getTransactionReceipt({ hash: transactionHash });
	if (receipt.status !== "success") return false;
	const own = receipt.logs.filter(
		(log) =>
			same(log.address, proxy) &&
			log.topics[0]?.toLowerCase() === UPGRADED_TOPIC,
	);
	if (
		own.length !== 1 ||
		!same(implementationFromSlot(own[0].topics[1]), implementation)
	)
		return false;
	const head = await client.getBlockNumber({ cacheTime: 0 });
	if (
		head - receipt.blockNumber >=
		UPGRADED_LOG_CHUNK * BigInt(UPGRADED_LOG_MAX_CHUNKS)
	)
		return false;
	for (
		let from = receipt.blockNumber;
		from <= head;
		from += UPGRADED_LOG_CHUNK
	) {
		const last = from + UPGRADED_LOG_CHUNK - 1n;
		const logs = (await client.request({
			method: "eth_getLogs",
			params: [
				{
					address: proxy,
					topics: [UPGRADED_TOPIC],
					fromBlock: `0x${from.toString(16)}`,
					toBlock: `0x${(last < head ? last : head).toString(16)}`,
				},
			],
		})) as readonly { transactionHash: string | null }[];
		if (
			logs.some(
				(log) =>
					log.transactionHash?.toLowerCase() !== transactionHash.toLowerCase(),
			)
		)
			return false;
	}
	return true;
}

/**
 * Why the proxy's implementation, read from its `Upgraded` logs, cannot be accepted on the strength of
 * its deployment transaction; `undefined` when {@link onlyDeploymentUpgrade} proves it. The message
 * never includes the provider's error, which can carry the credential-bearing RPC URL.
 */
export async function deploymentProofFailure(
	client: PublicClient,
	proxy: Address | undefined,
	transactionHash: Hex,
	implementation: Address | undefined,
): Promise<string | undefined> {
	let failure = "its only Upgraded event is not the one in that transaction";
	const proven =
		!!proxy &&
		!!implementation &&
		(await onlyDeploymentUpgrade(
			client,
			proxy,
			transactionHash,
			implementation,
		).catch(() => {
			failure =
				"reading its receipt or logs failed (provider error details are suppressed to protect credentials)";
			return false;
		}));
	if (proven) return undefined;
	return `The paymaster proxy's implementation was read from its Upgraded logs and could not be checked against its deployment transaction ${transactionHash}: ${failure}. The deployment is recorded. Check the implementation slot through an RPC that allows eth_getStorageAt, or rerun with --accept-unverified-implementation to accept it.`;
}

function describeCode(code: CodeState): string {
	return code.state === "empty"
		? "empty; will deploy"
		: code.state === "release"
			? `release ${code.release}`
			: `FOREIGN code ${code.codehash}`;
}

/** One line per contract: expected, actual, code and deviation. */
export function formatPlan(plan: Plan): string[] {
	const lines = [
		`Network class: ${plan.network}; canonical deployer: ${plan.classDeployer ?? "NOT CONFIGURED"}; signer: ${plan.signer ?? "none (plan/verify only)"}`,
	];
	for (const c of plan.contracts) {
		const deviation = c.deviation
			? `  DEVIATION: ${DEVIATION_REASONS[c.deviation]}`
			: "";
		lines.push(
			`  ${c.key.padEnd(24)} expected ${c.expected ?? "(none)"}  actual ${c.actual ?? "(unknown)"}  [${c.actual ? describeCode(c.code) : "not checked: no deployer or key to derive the address from"}]${deviation}`,
		);
	}
	for (const r of plan.reconciled)
		lines.push(
			`  ${r.key} was upgraded on chain to ${r.to} (a recorded upgrade target); the record still names ${r.from ?? "nothing"} and is updated by the next run that saves it.`,
		);
	for (const warning of plan.warnings) lines.push(`  ⚠ ${warning}`);
	return lines;
}

/** The mainnet deviation warning: each deviation, and what it means for the chain. */
export function deviationWarning(plan: Plan, chainName: string): string[] {
	return [
		"",
		"!".repeat(78),
		`WARNING: this ${plan.network} deployment on ${chainName} deviates from the deterministic addresses.`,
		...plan.deviations.map(
			(d) =>
				`  - ${d.key}: expected ${d.expected ?? "(none)"}, actual ${d.actual ?? "(unknown)"} — ${DEVIATION_REASONS[d.reason]}${d.reason === "non-canonical-signer" ? ` (signer ${plan.signer}, canonical ${plan.classDeployer})` : ""}${d.acknowledged ? " (already confirmed in the deployment record)" : ""}`,
		),
		`Contract addresses on ${chainName} will differ from the other ${plan.network} chains, permanently.`,
		"The deployment record keeps every deviation, and giano-doctor reports it.",
		"!".repeat(78),
	];
}

export type DeviationGate =
	/** Nothing to confirm beyond the usual deployment confirmation. */
	| { kind: "none" }
	/** The operator must type `phrase` before anything is signed. */
	| { kind: "confirm"; phrase: string }
	/** The run must not sign: a mainnet deviation with no way to confirm it. */
	| { kind: "refuse"; reason: string };

/** The deviations no operator has confirmed yet: those the record does not already list as confirmed. */
export function unacknowledged(plan: Plan): Deviation[] {
	return plan.deviations.filter((d) => !d.acknowledged);
}

/**
 * What a plan's deviations require before signing. Only mainnets gate, and only a run that signs: a
 * plan or verify-only run reports the deviations and goes on. A deviation the record already lists as
 * confirmed needs no new confirmation. Otherwise an interactive run must type `deviate <profile>`, and
 * a non-interactive one (`deploy:cli core` with a key) refuses. Nothing skips the typed confirmation.
 * Testnets and local chains only report.
 */
export function deviationGate(
	plan: Plan,
	profileId: string,
	options: { interactive: boolean; signs: boolean },
): DeviationGate {
	const pending = unacknowledged(plan);
	if (plan.network !== "mainnet" || pending.length === 0 || !options.signs)
		return { kind: "none" };
	if (!options.interactive)
		return {
			kind: "refuse",
			reason: `A non-interactive run refuses a mainnet deployment that deviates (${pending.map((d) => `${d.key}: ${d.reason}`).join("; ")}). Run the guided wizard (pnpm deploy:guided) to review and confirm it, or fix the deviation.`,
		};
	return { kind: "confirm", phrase: `deviate ${profileId}` };
}

/** Where an address in use on a chain sits relative to the class's deterministic addresses. */
export type Placement = {
	key: CoreKey;
	address: Address;
	/** CREATE3(Canonical Deployer, label); null when the Canonical Deployer is not configured. */
	expected: Address | null;
	deterministic: boolean;
};

/**
 * For each contract address in use, whether it is the deterministic one for `deployer`. An upgrade
 * target deployed under a versioned label (`giano.paymaster.impl@v2`, listed in the record's
 * `upgrades`) is deterministic too: its Deterministic Address is CREATE3 of that label, not the base one.
 */
export function placements(
	addresses: Partial<Record<CoreKey, Address>>,
	deployer: Address | null,
	upgrades: DeploymentRecord["upgrades"] = [],
): Placement[] {
	return CORE_KEYS.flatMap((key) => {
		const address = addresses[key];
		if (!address) return [];
		return [
			{
				key,
				address: getAddress(address),
				...placementOf(key, address, deployer, upgrades),
			},
		];
	});
}

/**
 * Non-deterministic addresses the chain's record does not list as a deviation. On a mainnet every
 * such address must have been confirmed by an operator when it was deployed or adopted, so with
 * `confirmedOnly` (doctor passes it for a mainnet profile) a deviation that was only reported does
 * not count; on a testnet a recorded one is enough.
 */
export function undeclaredDeviations(
	inUse: Placement[],
	record: DeploymentRecord | undefined,
	{ confirmedOnly = false }: { confirmedOnly?: boolean } = {},
): Placement[] {
	return inUse.filter(
		(p) =>
			p.expected !== null &&
			!p.deterministic &&
			!(record?.deviations ?? []).some(
				(d) =>
					d.contract === p.key &&
					same(d.actual, p.address) &&
					(!confirmedOnly || d.confirmed),
			),
	);
}

/**
 * Whether deploying an upgrade target under `label` with `signer` deviates. The target lands at
 * CREATE3(signer, label), so only the class's canonical deployer puts it where every chain of the
 * class has it. Another key is refused on a mainnet (like `deploy:cli core`, the CLI cannot take the
 * typed confirmation) and recorded as a deviation elsewhere, before anything is deployed.
 */
export function upgradeDeviation(
	network: NetworkClass,
	canonical: Address | null,
	signer: Address,
	key: "paymasterImplementation" | "walletImplementation",
	label: string,
):
	| { kind: "none" }
	| { kind: "refuse"; reason: string }
	| {
			kind: "record";
			message: string;
			deviation: Omit<Deviation, "acknowledged">;
	  } {
	if (!canonical || same(signer, canonical)) return { kind: "none" };
	const deviation = {
		key,
		reason: "non-canonical-signer" as const,
		expected: create3Address(canonical, label),
		actual: create3Address(signer, label),
	};
	const message = `${label} would be deployed by ${signer}, not the ${network} canonical deployer ${canonical}: at ${deviation.actual} instead of ${deviation.expected}`;
	if (network === "mainnet") {
		// On a self-hosted chain the canonical deployer is the install's own key, which the deployment
		// record names (records.ts activateRecordedSelfHosted), not Giano's 1Password key.
		const selfHosted = selfHostedDeployerAddress();
		return {
			kind: "refuse",
			reason:
				selfHosted && same(selfHosted, canonical)
					? `refusing to upgrade: ${message}. This chain is self-hosted: load the key of ${canonical}, its own deployer, which the deployment record names, into CANONICAL_DEPLOYER_PRIVATE_KEY.`
					: `refusing to upgrade: ${message}. Load the mainnet canonical deployer key from its 1Password item into CANONICAL_DEPLOYER_PRIVATE_KEY.`,
		};
	}
	return { kind: "record", message, deviation };
}
