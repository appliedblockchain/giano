/**
 * The deployments themselves, shared by the guided wizard (deploy/guided.ts), the CLI (deploy/cli.ts)
 * and the local bring-up (scripts/deploy-local.ts). Every labelled contract goes through CreateX
 * with CREATE3 (deploy/create3.ts); everything is idempotent — a contract already at its address is
 * checked against the release fingerprints and recorded, never redeployed. A contract the plan
 * fixes elsewhere (a profile override, deploy/plan.ts) is verified there and never deployed.
 */
import {
	type Account,
	type Address,
	type Chain,
	concat,
	encodeAbiParameters,
	encodeFunctionData,
	getAddress,
	type Hex,
	keccak256,
	type PublicClient,
	parseAbiParameters,
	type Transport,
	type WalletClient,
	zeroAddress,
} from "viem";
import { gianoPaymasterAbi, gianoTimelockAbi } from "../generated";
import { waitForReceipt } from "../receipt";
import { type ReleaseContractName, releaseOf } from "../release-code";
import {
	delayPolicyProblems,
	encodeTimelockProposal,
	paymasterFunctionDelays,
	TIMELOCKED_ROLES,
	type TimelockDelays,
} from "../timelock";
import {
	CONTRACT_OF,
	classDeployer,
	LABELS,
	type LabelKey,
	type NetworkClass,
	upgradeLabel,
} from "./config";
import {
	CREATEX_ADDRESS,
	create3Address,
	create3Salt,
	guardedSalt,
} from "./create3";
import { createxAbi } from "./createx";
import {
	FIXTURE_RELEASE,
	type FixtureContractName,
	fixtureMatch,
	isFixtureContract,
	loadFixture,
} from "./fixtures";
import { type CoreKey, placementOf } from "./plan";
import type { DeployedContract, DeploymentRecord } from "./records";
import { DEV_RELEASE, type Release } from "./release";

export type DeployContext = {
	publicClient: PublicClient;
	/**
	 * Signs the deployments. Absent, the run is verify-only: a contract already in place is checked
	 * against the release fingerprints, and a missing one fails without sending anything — adopting
	 * a chain needs the class's canonical deployer key, which the development team holds
	 * (docs/key-ceremony.md).
	 */
	walletClient?: WalletClient<Transport, Chain, Account>;
	/**
	 * The address CREATE3 salts are bound to: the wallet client's account, which must be this address.
	 * Normally the class's canonical deployer; any other signer lands on its own addresses.
	 */
	deployer: Address;
	/** The chain's network class: which canonical deployer the recorded `expected` addresses use. */
	network: NetworkClass;
	/** For tests: the Canonical Deployer instead of deploy/config.ts. */
	classDeployer?: Address | null;
	record: DeploymentRecord;
	log: (line: string) => void;
	/** Persist each completed contract, so interrupted runs retain transaction provenance. */
	onRecord?: () => void;
};

export type PaymasterParams = {
	entryPoint: Address;
	/** Sole ROLE_ADMIN. A TimelockController in production. */
	roleAdmin: Address;
	defaultFeeWei: bigint;
	postOpGasAllowance: number;
	penaltyBps: number;
};

export type TestingParams = {
	/** Receives PrivateERC20's initial supply. */
	holder: Address;
	/** Owns PermissivePaymaster (stake and deposit withdrawals). */
	owner: Address;
	entryPoint: Address;
	/** Wei forwarded to PermissivePaymaster's EntryPoint deposit; 0 skips funding. */
	fundWei: bigint;
	/**
	 * Also deploy GianoTestPrivateErc20, from its committed artifact whatever the release (see
	 * privateTestErc20Wanted).
	 */
	privateTestErc20?: boolean;
};

/**
 * Whether `testing` deploys GianoTestPrivateErc20 (openspec silent-data-network, design D7). Its
 * privacy holds only where the RPC enforces private reads, so a remote chain needs its profile to opt
 * in (`privateTestErc20: true`; a production chain's profile cannot, R-29). A local chain always gets it, for the
 * local Silent Data gateway. It comes from a committed artifact (deploy/fixtures.ts), so the release
 * plays no part.
 */
export function privateTestErc20Wanted(chain: {
	local: boolean;
	optIn?: boolean;
}): boolean {
	return chain.local || chain.optIn === true;
}

function assertDeployerAccount(ctx: DeployContext): void {
	// CreateX only honours a permissioned salt from the address in its first 20 bytes. From any
	// other sender it treats the salt as ordinary and deploys somewhere else, unprotected — so a
	// wrong key must stop us here, before anything is sent.
	if (!ctx.walletClient) return;
	if (
		getAddress(ctx.walletClient.account.address) !== getAddress(ctx.deployer)
	) {
		throw new Error(
			`the signing account ${ctx.walletClient.account.address} is not the canonical deployer ${ctx.deployer}`,
		);
	}
}

async function assertCreateX(ctx: DeployContext): Promise<void> {
	const code = await ctx.publicClient.getCode({ address: CREATEX_ADDRESS });
	if (!code || code === "0x") {
		throw new Error(
			`CreateX is not deployed at ${CREATEX_ADDRESS} on this chain. On a local chain run \`install-createx\`; elsewhere follow github.com/pcaversaccio/createx`,
		);
	}
}

/**
 * Deploys `initCode` under `label` with CREATE3, optionally calling `init` on it in the same
 * transaction. Returns the contract whether it was deployed now or found already in place.
 */
export async function deployLabel(
	ctx: DeployContext,
	{
		label,
		release,
		contract,
		initCode,
		init,
	}: {
		label: string;
		release: string;
		contract: ReleaseContractName | FixtureContractName;
		initCode: Hex;
		init?: Hex;
	},
): Promise<DeployedContract> {
	assertDeployerAccount(ctx);
	await assertCreateX(ctx);
	const salt = create3Salt(ctx.deployer, label);
	const address = create3Address(ctx.deployer, label);

	// The local address math must agree with CreateX's own; a disagreement means create3.ts is wrong
	// and every address it ever produced is suspect.
	const onChain = (await ctx.publicClient.readContract({
		address: CREATEX_ADDRESS,
		abi: createxAbi,
		functionName: "computeCreate3Address",
		args: [guardedSalt(ctx.deployer, salt)],
	})) as Address;
	if (getAddress(onChain) !== address)
		throw new Error(
			`create3.ts computed ${address} for ${label} but CreateX says ${onChain}`,
		);

	const existing = await ctx.publicClient.getCode({ address });
	if (existing && existing !== "0x") {
		ctx.log(`  = ${label.padEnd(28)} ${address} (already deployed)`);
		return releaseCode(label, release, contract, address, existing);
	}

	const walletClient = ctx.walletClient;
	if (!walletClient)
		throw new Error(
			`${label} is not deployed at ${address} on this chain, and this run has no deployer key, so it only verifies. ` +
				"Adopting a chain needs the class's canonical deployer, which the Applied Blockchain development team operates (docs/key-ceremony.md); " +
				"never put that key in a client deployment.",
		);

	const { request, result } = init
		? await ctx.publicClient.simulateContract({
				account: walletClient.account,
				address: CREATEX_ADDRESS,
				abi: createxAbi,
				functionName: "deployCreate3AndInit",
				args: [
					salt,
					initCode,
					init,
					{ constructorAmount: 0n, initCallAmount: 0n },
				],
			})
		: await ctx.publicClient.simulateContract({
				account: walletClient.account,
				address: CREATEX_ADDRESS,
				abi: createxAbi,
				functionName: "deployCreate3",
				args: [salt, initCode],
			});
	if (getAddress(result as Address) !== address)
		throw new Error(
			`CreateX would deploy ${label} at ${result as Address}, expected ${address}`,
		);

	const transactionHash = await walletClient.writeContract(request);
	ctx.log(`  → ${label}: submitted ${transactionHash}; waiting for receipt`);
	const receipt = await waitForReceipt(ctx.publicClient, {
		hash: transactionHash,
	});
	if (receipt.status !== "success")
		throw new Error(`deploying ${label} reverted (${transactionHash})`);
	const code = await ctx.publicClient.getCode({ address });
	if (!code || code === "0x")
		throw new Error(
			`no code at ${address} after deploying ${label} (${transactionHash})`,
		);
	ctx.log(`  + ${label.padEnd(28)} ${address}  ${transactionHash}`);
	return {
		...releaseCode(label, release, contract, address, code),
		transactionHash,
		blockNumber: Number(receipt.blockNumber),
	};
}

/**
 * The record entry for `code` at `address`, which must be a release's `contract` (any release: a
 * chain may keep an older one), or, for a fixture, its committed artifact's. Only a `dev` build,
 * local by construction, is exempt.
 */
function releaseCode(
	label: string,
	release: string,
	contract: ReleaseContractName | FixtureContractName,
	address: Address,
	code: Hex,
): DeployedContract {
	const codehash = keccak256(code);
	if (isFixtureContract(contract)) {
		const match = fixtureMatch(contract, code);
		if (!match)
			throw new Error(
				`${label} at ${address} holds code ${codehash}, which is not ${contract}'s committed artifact (packages/contracts/fixtures)`,
			);
		return { address, label, codehash, ...match };
	}
	// Prefer the release being deployed: a release can leave a contract unchanged, and its code is
	// then every such release's.
	const match = releaseOf(contract, code, address, release);
	if (!match && release !== DEV_RELEASE)
		throw new Error(
			`${label} at ${address} holds code ${codehash}, which matches no release's ${contract}`,
		);
	return {
		address,
		label,
		release: match?.release ?? release,
		codehash,
		...(match ? { fingerprint: match.fingerprint } : {}),
	};
}

/**
 * A contract the plan fixes at `address` (an override, a recorded address, or one already at the
 * Deterministic Address under another signer): verified there, never deployed.
 */
export async function useExisting(
	ctx: DeployContext,
	{
		label,
		release,
		contract,
		address,
	}: {
		label: string;
		release: string;
		contract: ReleaseContractName;
		address: Address;
	},
): Promise<DeployedContract> {
	const code = await ctx.publicClient.getCode({ address });
	if (!code || code === "0x")
		throw new Error(
			`${label} is fixed at ${address}, which has no code; an overridden contract is never deployed`,
		);
	ctx.log(`  = ${label.padEnd(28)} ${address} (fixed address; verified)`);
	return releaseCode(label, release, contract, address, code);
}

/**
 * Records `deployed` under `key`. A contract found already in place keeps the transaction hash and
 * release from the run that actually deployed it.
 */
function record(
	ctx: DeployContext,
	key: LabelKey,
	deployed: DeployedContract,
): DeployedContract {
	const previous = ctx.record.contracts[key];
	const deployer =
		ctx.classDeployer === undefined
			? classDeployer(ctx.network)
			: ctx.classDeployer;
	const placement = placementOf(
		key,
		deployed.address,
		deployer,
		ctx.record.upgrades,
	);
	const merged =
		previous &&
		previous.address === deployed.address &&
		!deployed.transactionHash
			? {
					...previous,
					codehash: deployed.codehash,
					fingerprint: deployed.fingerprint,
					...placement,
				}
			: { ...deployed, ...placement };
	ctx.record.network = ctx.network;
	ctx.record.contracts[key] = merged;
	ctx.onRecord?.();
	return merged;
}

function withArgs(
	creationCode: Hex,
	types: string,
	values: readonly unknown[],
): Hex {
	return concat([
		creationCode,
		encodeAbiParameters(parseAbiParameters(types), values),
	]);
}

/**
 * The core contracts under their fixed labels: wallet implementation, factory, paymaster
 * implementation and paymaster proxy. On a chain that already has them this verifies and records.
 * `fixed` (deploy/plan.ts `fixedAddresses`) names contracts to verify at a given address instead of
 * deploying them; contracts that depend on one use its address (the factory's implementation, the
 * proxy's implementation).
 */
export async function deployCore(
	ctx: DeployContext,
	release: Release,
	paymaster: PaymasterParams,
	fixed: Partial<Record<CoreKey, Address>> = {},
): Promise<void> {
	const c = release.contracts;
	const place = async (
		key: CoreKey,
		initCode: Hex,
		init?: Hex,
	): Promise<DeployedContract> => {
		const common = {
			label: LABELS[key],
			release: release.version,
			contract: CONTRACT_OF[key],
		};
		const address = fixed[key];
		return record(
			ctx,
			key,
			address
				? await useExisting(ctx, { ...common, address })
				: await deployLabel(ctx, { ...common, initCode, init }),
		);
	};

	const wallet = await place(
		"walletImplementation",
		c.GianoSmartWallet.creationCode,
	);
	await place(
		"factory",
		withArgs(c.GianoSmartWalletFactory.creationCode, "address", [
			wallet.address,
		]),
	);
	const implementation = await place(
		"paymasterImplementation",
		c.GianoPaymaster.creationCode,
	);
	// A stock ERC1967Proxy with an EMPTY payload, initialised by CreateX in the same transaction: no
	// window in which an unconfigured proxy could be claimed, and nothing operator-specific in the
	// init code (§4.2 of specs/PAYMASTER-SPECS.md).
	await place(
		"paymasterProxy",
		withArgs(c.ERC1967Proxy.creationCode, "address, bytes", [
			implementation.address,
			"0x",
		]),
		encodeFunctionData({
			abi: gianoPaymasterAbi,
			functionName: "initialize",
			args: [
				paymaster.entryPoint,
				paymaster.roleAdmin,
				paymaster.defaultFeeWei,
				paymaster.postOpGasAllowance,
				paymaster.penaltyBps,
			],
		}),
	);
}

/**
 * The test ERC-20 alone (`PrivateERC20`, anyone may mint): the reference dApp's token. Unlike the
 * permissive paymaster it moves no sponsorship funds, so the served testnets may carry it (R-29 is
 * about the permissive paymaster); `deployTesting` deploys it together with that paymaster.
 */
export async function deployTestToken(
	ctx: DeployContext,
	release: Release,
	holder: Address,
): Promise<void> {
	record(
		ctx,
		"testErc20",
		await deployLabel(ctx, {
			label: LABELS.testErc20,
			release: release.version,
			contract: CONTRACT_OF.testErc20,
			initCode: withArgs(
				release.contracts.PrivateERC20.creationCode,
				"uint256, address",
				[100_000_000_000_000n * 10n ** 18n, holder],
			),
		}),
	);
}

const PRIVATE_TOKEN = {
	label: LABELS.privateTestErc20,
	release: FIXTURE_RELEASE,
	contract: CONTRACT_OF.privateTestErc20,
};

/**
 * Refuses code at the private test token's address that is not its committed artifact's. `testing`
 * runs it before its first send: otherwise such code would stop the run after the other fixtures
 * are deployed and funded, before the CLI saves their record entries.
 */
async function assertPrivateTestTokenSlot(ctx: DeployContext): Promise<void> {
	const address = create3Address(ctx.deployer, PRIVATE_TOKEN.label);
	const existing = await ctx.publicClient.getCode({ address });
	if (existing && existing !== "0x")
		releaseCode(
			PRIVATE_TOKEN.label,
			PRIVATE_TOKEN.release,
			PRIVATE_TOKEN.contract,
			address,
			existing,
		);
}

/**
 * GianoTestPrivateErc20 alone, from its committed artifact whatever the release (openspec
 * silent-data-network, design D7). `deploy:cli private-test-token` runs it, so a Silent Data testnet
 * gets the token without the permissive paymaster that `testing` also deploys. The token takes no
 * constructor arguments: anyone mints to themselves.
 */
export async function deployPrivateTestToken(
	ctx: DeployContext,
): Promise<void> {
	await assertPrivateTestTokenSlot(ctx);
	record(
		ctx,
		"privateTestErc20",
		await deployLabel(ctx, {
			...PRIVATE_TOKEN,
			initCode: loadFixture(PRIVATE_TOKEN.contract).creationCode,
		}),
	);
}

/**
 * PrivateERC20 and PermissivePaymaster from `release`, and GianoTestPrivateErc20 from its committed
 * artifact when `params.privateTestErc20`. Never on a production chain (the CLI enforces it).
 */
export async function deployTesting(
	ctx: DeployContext,
	release: Release,
	params: TestingParams,
): Promise<void> {
	const c = release.contracts;
	if (params.privateTestErc20) await assertPrivateTestTokenSlot(ctx);
	await deployTestToken(ctx, release, params.holder);
	const testPaymaster = await deployLabel(ctx, {
		label: LABELS.testPaymaster,
		release: release.version,
		contract: CONTRACT_OF.testPaymaster,
		initCode: withArgs(c.PermissivePaymaster.creationCode, "address, address", [
			params.entryPoint,
			params.owner,
		]),
	});
	record(ctx, "testPaymaster", testPaymaster);
	if (
		params.fundWei > 0n &&
		testPaymaster.transactionHash &&
		ctx.walletClient
	) {
		// receive() forwards to the EntryPoint deposit. Only on first deployment, so re-runs do not
		// keep topping it up.
		const hash = await ctx.walletClient.sendTransaction({
			to: testPaymaster.address,
			value: params.fundWei,
		});
		await waitForReceipt(ctx.publicClient, { hash });
		ctx.log(
			`  + funded the test paymaster's deposit with ${params.fundWei} wei`,
		);
	}
	if (params.privateTestErc20) await deployPrivateTestToken(ctx);
}

export type UpgradeOf = "paymasterImplementation" | "walletImplementation";

function upgradeCreationCode(release: Release, of: UpgradeOf): Hex {
	return of === "paymasterImplementation"
		? release.contracts.GianoPaymaster.creationCode
		: release.contracts.GianoSmartWallet.creationCode;
}

/** The versioned label `release`'s `of` is deployed under as an upgrade target. */
export function upgradeTargetLabel(release: Release, of: UpgradeOf): string {
	// A working-tree build changes between runs, so its label names the code rather than a version.
	const version =
		release.version === DEV_RELEASE
			? `${DEV_RELEASE}-${keccak256(upgradeCreationCode(release, of)).slice(2, 10)}`
			: release.version;
	return upgradeLabel(LABELS[of], version);
}

/**
 * A newer release's implementation as an upgrade target on a chain that already has the fixed one:
 * `giano.paymaster.impl@v2`, `giano.wallet.impl@v2`. The fixed-label contracts do not change.
 */
export async function deployUpgradeTarget(
	ctx: DeployContext,
	release: Release,
	of: UpgradeOf,
): Promise<DeployedContract> {
	const deployed = await deployLabel(ctx, {
		label: upgradeTargetLabel(release, of),
		release: release.version,
		contract: CONTRACT_OF[of],
		initCode: upgradeCreationCode(release, of),
	});
	if (!ctx.record.upgrades.some((u) => u.address === deployed.address))
		ctx.record.upgrades.push({ ...deployed, of });
	return deployed;
}

/** `upgradeToAndCall(implementation, '')` on the paymaster proxy, for an account holding UPGRADER_ROLE. */
export function paymasterUpgradeCalldata(implementation: Address): Hex {
	return encodeFunctionData({
		abi: gianoPaymasterAbi,
		functionName: "upgradeToAndCall",
		args: [implementation, "0x"],
	});
}

export type TimelockParams = {
	paymaster: Address;
	/** May schedule and cancel: a Safe in production (G9 R3). */
	proposers: Address[];
	/** May execute a ready operation. Empty opens execution to anyone. */
	executors: Address[];
	delays: TimelockDelays;
};

/**
 * Deploys a GianoTimelock for the paymaster with plain CREATE. It is not canonical: its proposers
 * and delays are the operator's, so its address differs per deployment and is recorded instead.
 */
export async function deployTimelock(
	ctx: Pick<DeployContext, "publicClient" | "walletClient" | "log">,
	release: Release,
	params: TimelockParams,
): Promise<DeployedContract> {
	const problems = delayPolicyProblems(params.delays);
	if (problems.length)
		throw new Error(`refusing the delay policy:\n  ${problems.join("\n  ")}`);
	if (params.proposers.length === 0)
		throw new Error(
			"a timelock needs at least one proposer (a Safe in production)",
		);

	const initCode = withArgs(
		release.contracts.GianoTimelock.creationCode,
		"uint256, address[], address[], (address target, bytes4 selector, uint256 delay)[]",
		[
			BigInt(params.delays.minDelay),
			params.proposers,
			params.executors.length ? params.executors : [zeroAddress],
			paymasterFunctionDelays(params.paymaster, params.delays),
		],
	);
	if (!ctx.walletClient) throw new Error("Timelock deployment needs a signer");
	const hash = await ctx.walletClient.sendTransaction({ data: initCode });
	ctx.log(`  → GianoTimelock: submitted ${hash}; waiting for receipt`);
	const receipt = await waitForReceipt(ctx.publicClient, { hash });
	if (receipt.status !== "success" || !receipt.contractAddress)
		throw new Error(`deploying GianoTimelock reverted (${hash})`);
	const address = getAddress(receipt.contractAddress);
	const code = await ctx.publicClient.getCode({ address });
	if (!code || code === "0x")
		throw new Error(`no code at ${address} after deploying GianoTimelock`);
	ctx.log(`  + ${"GianoTimelock".padEnd(28)} ${address}  ${hash}`);
	return {
		address,
		label: "giano.paymaster.timelock",
		release: release.version,
		codehash: keccak256(code),
		transactionHash: hash,
	};
}

/** One call in the hand-off, in the order it must be sent. */
export type HandOffCall = { description: string; data: Hex };

/**
 * The calls that give the timelock every timelocked role and take them from everyone else, sent
 * by the current ROLE_ADMIN holder (`from`). ROLE_ADMIN is renounced last: after it, only the
 * timelock can change a role, and only after the role delay. Already-correct state yields no call.
 */
export async function planHandOff(
	publicClient: PublicClient,
	paymaster: Address,
	timelock: Address,
	from: Address,
): Promise<HandOffCall[]> {
	const read = <T>(functionName: string, args: readonly unknown[] = []) =>
		publicClient.readContract({
			address: paymaster,
			abi: gianoPaymasterAbi,
			functionName: functionName as never,
			args: args as never,
		}) as Promise<T>;
	const calls: HandOffCall[] = [];
	const call = (
		description: string,
		functionName: "grantRole" | "revokeRole" | "renounceRole",
		role: Hex,
		account: Address,
	) =>
		calls.push({
			description,
			data: encodeFunctionData({
				abi: gianoPaymasterAbi,
				functionName,
				args: [role, account],
			}),
		});

	// ROLE_ADMIN last, so the sender keeps the power to make every other change first.
	const order = [
		...TIMELOCKED_ROLES.filter((role) => role !== "ROLE_ADMIN"),
		"ROLE_ADMIN" as const,
	];
	for (const name of order) {
		const role = await read<Hex>(name);
		const count = await read<bigint>("getRoleMemberCount", [role]);
		const holders: Address[] = [];
		for (let i = 0n; i < count; i++)
			holders.push(getAddress(await read<Address>("getRoleMember", [role, i])));
		if (!holders.includes(getAddress(timelock)))
			call(
				`grant ${name} to the timelock ${timelock}`,
				"grantRole",
				role,
				timelock,
			);
		for (const holder of holders) {
			if (holder === getAddress(timelock)) continue;
			if (name === "ROLE_ADMIN" && holder === getAddress(from)) continue;
			call(`revoke ${name} from ${holder}`, "revokeRole", role, holder);
		}
		if (name === "ROLE_ADMIN" && holders.includes(getAddress(from)))
			call(`renounce ${name} (${from})`, "renounceRole", role, from);
	}
	return calls;
}

/** `upgradeToAndCall(implementation, '')` as a timelock proposal, with the delay the timelock requires. */
export async function paymasterUpgradeProposal(
	publicClient: PublicClient,
	timelock: Address,
	proxy: Address,
	implementation: Address,
	salt?: Hex,
) {
	const data = paymasterUpgradeCalldata(implementation);
	const delay = (await publicClient.readContract({
		address: timelock,
		abi: gianoTimelockAbi,
		functionName: "getDelay",
		args: [proxy, data],
	})) as bigint;
	return encodeTimelockProposal({
		timelock,
		calls: [{ target: proxy, data }],
		delay,
		salt,
	});
}
