/**
 * Provisions a deployed GianoPaymaster: grants roles, registers the signing key, stakes, registers
 * tenants and funds their balances.
 *
 * This is deliberately separate from the Ignition module. The module deploys artifacts whose
 * addresses must be identical for every operator; everything here is operator-specific, and in a
 * real deployment every role grant goes through the timelock rather than through this script.
 * What this script is for is the devnet, the e2e stack and a first-run testnet — the cases where
 * one account legitimately holds ROLE_ADMIN and the whole sequence can run unattended (R-60).
 *
 * A deployment is not complete until the paymaster is staked and at least one tenant balance is
 * funded (R-24), so the script verifies its own work and exits non-zero if it could not finish.
 *
 * Usage:
 *   RPC_URL=http://localhost:8545 ROLE_ADMIN_PRIVATE_KEY=0x... \
 *   pnpm --filter @appliedblockchain/giano-contracts provision:paymaster -- \
 *     --paymaster 0x... \
 *     --signer 0x... \
 *     --stake-eth 1 --unstake-delay 86400 \
 *     --tenant <uuid>:<withdrawAddress>:<slug>:<fundEth> \
 *     [--tenant ...] \
 *     [--role-holder-signer-admin 0x.. --role-holder-pauser 0x.. …] | [--grant-all-to 0x..]
 *     [--signed-rpc] [--plan]
 *
 * `--plan` runs every check of a real run, reads the chain, and lists each transaction the run
 * would send, with the ETH it carries. It sends nothing. It fails when the key holds less ETH than
 * those transactions carry.
 *
 * `--signed-rpc` signs every RPC request with the key, for an RPC that replaces `from` on an
 * unsigned eth_call or eth_estimateGas (Silent Data). Without it every role check fails there.
 *
 * `--role-holder-<role> <address>` gives one role to one holder (signer-admin, param-admin, pauser,
 * stake-admin, tenant-admin, fee-collector; fee-admin, withdraw-address-admin and upgrader are the
 * timelock's, granted by the hand-off). This key holds only the roles the run needs while it runs,
 * then hands them to their holders and gives them up.
 *
 * `--grant-all-to` grants every role to one address instead. That is a development convenience and
 * the script says so loudly: it collapses the separation D13 exists to create.
 */
import { type Address, type Hex, TransactionReceiptNotFoundError } from "viem";
import { getGianoDeployment } from "../addresses";
import { LOCAL_CHAIN_IDS } from "../chains";
import { flaggedRpcUrls, redactRpcUrls } from "../deploy/config";
import { GAS_PRICE_HEADROOM } from "../deploy/funding";
import { KEY_ENV, refuseFormerKeyName } from "../deploy/keys";
import {
	mainnetRoleProblems,
	provisioningIsMainnet,
	unstakeDelaySeconds,
} from "../deploy/provision-rules";
import { chainSession, openChain, walletFor } from "../deploy/session";
import { gianoPaymasterAbi, iEntryPointAbi } from "../generated";
import { waitForReceipt } from "../receipt";
import { toTenantId } from "../tenant-id";
import {
	accountFromKey,
	errorLine,
	formatEther,
	getAddress,
	isAddress,
	parseEther,
} from "./format";

/**
 * Anvil's first account. Deterministic, funded on every local chain (LOCAL_CHAIN_IDS), and never
 * used anywhere real.
 */
const ANVIL_KEY =
	"0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

const ROLE_FLAGS = {
	"signer-admin": "SIGNER_ADMIN_ROLE",
	"fee-admin": "FEE_ADMIN_ROLE",
	"fee-collector": "FEE_COLLECTOR_ROLE",
	"stake-admin": "STAKE_ADMIN_ROLE",
	"tenant-admin": "TENANT_ADMIN_ROLE",
	"withdraw-address-admin": "WITHDRAW_ADDRESS_ADMIN_ROLE",
	"param-admin": "PARAM_ADMIN_ROLE",
	pauser: "PAUSER_ROLE",
	upgrader: "UPGRADER_ROLE",
} as const;

type Args = {
	flags: Record<string, string>;
	repeated: Record<string, string[]>;
};

/**
 * `text` without the RPC URLs this run may use. viem and the fetch layer can quote the request
 * URL in an error, and a Silent Data URL carries a write token (G48).
 */
function redact(text: string): string {
	return redactRpcUrls(text, [
		...flaggedRpcUrls(process.argv),
		process.env.RPC_URL,
	]);
}

/** How often a local chain is asked for a receipt it did not have at once. */
const LOCAL_POLLING_MS = 100;

/**
 * The gas a plan budgets for each transaction it would send. A grant, a revoke, addSigner and
 * registerTenant each use less than 200k gas; addStake and depositFor less than 100k.
 */
const PLAN_GAS_PER_TRANSACTION = 300_000n;

function parseArgs(argv: string[]): Args {
	const flags: Record<string, string> = {};
	const repeated: Record<string, string[]> = {};
	for (let i = 0; i < argv.length; i++) {
		const token = argv[i];
		if (!token.startsWith("--")) continue;
		const key = token.slice(2);
		const next = argv[i + 1];
		let value = "true";
		if (next && !next.startsWith("--")) {
			value = next;
			i++;
		}
		flags[key] = value;
		repeated[key] ??= [];
		repeated[key].push(value);
	}
	return { flags, repeated };
}

/**
 * The roles this key takes for a run with one holder per role, to authorise the signer, stake and
 * register tenants, and gives up at the end of it.
 */
const RUN_ROLES = ["signer-admin", "stake-admin", "tenant-admin"] as const;

/** `value` in wei, or an error naming what it was for. */
function ether(what: string, value: string): bigint {
	try {
		return parseEther(value);
	} catch {
		throw new Error(`${what} is not an ETH amount: ${value}`);
	}
}

function log(message: string): void {
	console.log(message);
}

/**
 * The contract keys tenants by a 16-byte id. Giano's `tenants.id` is a UUID, which is already
 * immutable, already unique and never reused — so it is used directly rather than introducing a
 * second identifier that would then have to be kept in step.
 */
function tenantIdToBytes16(id: string): `0x${string}` {
	// The shared codec also takes a padded id; this script never did, and keeps its own message.
	if (id === id.trim()) {
		try {
			return toTenantId(id);
		} catch {
			// refused below, in this script's words
		}
	}
	throw new Error(
		`tenant id must be a UUID or a 16-byte hex string, got: ${id}`,
	);
}

type TenantSpec = {
	id: `0x${string}`;
	raw: string;
	withdrawAddress: Address;
	slug: string;
	fundEth: string;
};

type RoleName = (typeof ROLE_FLAGS)[keyof typeof ROLE_FLAGS];

function parseTenant(spec: string): TenantSpec {
	const [rawId, withdrawAddress, slug, fundEth] = spec.split(":");
	if (!rawId || !withdrawAddress || !slug) {
		throw new Error(
			`--tenant expects <id>:<withdrawAddress>:<slug>[:<fundEth>], got: ${spec}`,
		);
	}
	if (!isAddress(withdrawAddress))
		throw new Error(
			`tenant ${rawId}: withdraw address is not an address: ${withdrawAddress}`,
		);
	return {
		id: tenantIdToBytes16(rawId),
		raw: rawId,
		withdrawAddress: getAddress(withdrawAddress),
		slug,
		fundEth: fundEth ?? "0",
	};
}

async function main(): Promise<void> {
	// Before any request: the name this script read before must not be ignored (deploy/keys.ts).
	refuseFormerKeyName("provision:paymaster", ["roleAdmin"]);
	const { flags, repeated } = parseArgs(process.argv.slice(2));

	const rpcUrl = flags.rpc ?? process.env.RPC_URL ?? "http://localhost:8545";
	// The chain id read is never signed: a request signature covers the chain id.
	const { chainId } = await openChain(rpcUrl);

	let registryAddress: string | undefined;
	try {
		registryAddress = getGianoDeployment(chainId).sponsorshipPaymaster;
	} catch {
		registryAddress = undefined;
	}

	const paymasterAddress =
		flags.paymaster ??
		process.env.SPONSORSHIP_PAYMASTER_ADDRESS ??
		registryAddress;
	if (!paymasterAddress || !isAddress(paymasterAddress)) {
		throw new Error(
			"--paymaster (or SPONSORSHIP_PAYMASTER_ADDRESS) is required; no registry entry for this chain",
		);
	}

	// An empty ROLE_ADMIN_PRIVATE_KEY (an operator file with the line left blank) counts as unset.
	const key =
		flags["private-key"] ||
		process.env[KEY_ENV.roleAdmin] ||
		((LOCAL_CHAIN_IDS as readonly number[]).includes(chainId)
			? ANVIL_KEY
			: undefined);
	// Checked after the chain id read, the only request sent so far. The signature covers the chain
	// id, so that read goes unsigned in deploy:cli too. On a local chain the anvil key signs.
	if (!key)
		throw new Error(
			flags["signed-rpc"]
				? "--signed-rpc needs ROLE_ADMIN_PRIVATE_KEY to sign with"
				: "ROLE_ADMIN_PRIVATE_KEY is required outside a local devnet",
		);
	const wallet = accountFromKey(key);
	// With --signed-rpc every request from here on is signed the way a Silent Data RPC verifies it
	// (deploy/signed-rpc.ts). One request per body, so each carries its own signature, and no
	// request is answered from a cache: this script reads a role or a balance, changes it, and
	// reads it again.
	const session = chainSession(
		rpcUrl,
		chainId,
		flags["signed-rpc"] ? { signer: wallet } : {},
	);
	const client = session.publicClient;
	const walletClient = walletFor(session, wallet);

	// The pending nonce is read once, then each transaction this script sends is counted. A
	// load-balanced RPC can answer the next nonce read from a node that has not yet seen the last
	// receipt, and that read would return a nonce already used. The count moves before the
	// transaction is sent, so one that failed before it was sent leaves it one ahead: `resetNonce`.
	let nextNonce: number | undefined;
	const takeNonce = async (): Promise<number> => {
		nextNonce ??= await client.getTransactionCount({
			address: wallet.address,
			blockTag: "pending",
		});
		return nextNonce++;
	};
	const resetNonce = () => {
		nextNonce = undefined;
	};
	/**
	 * Waits for a transaction this script sent; one that reverted is an error. The receipt is asked
	 * for at once, before any wait: a chain that mines on arrival (anvil, the devnet) already has
	 * it, and viem's wait alone would sleep one polling interval per transaction.
	 */
	const mined = async (hash: Hex): Promise<void> => {
		const receipt =
			(await client.getTransactionReceipt({ hash }).catch((error: unknown) => {
				if (error instanceof TransactionReceiptNotFoundError) return undefined;
				throw error;
			})) ??
			(await waitForReceipt(client, {
				hash,
				...(session.local ? { pollingInterval: LOCAL_POLLING_MS } : {}),
			}));
		if (receipt.status === "reverted")
			throw new Error(`transaction ${hash} reverted`);
	};

	// Calls of the paymaster carry this key's address as `from`, as its transactions do.
	const paymaster = {
		address: getAddress(paymasterAddress),
		abi: gianoPaymasterAbi,
		account: wallet.address,
	} as const;
	const hasRole = (role: Hex, holder: string): Promise<boolean> =>
		client.readContract({
			...paymaster,
			functionName: "hasRole",
			args: [role, getAddress(holder)],
		});
	const roleId = (functionName: RoleName | "ROLE_ADMIN"): Promise<Hex> =>
		client.readContract({ ...paymaster, functionName });
	const grantRole = async (role: Hex, holder: string): Promise<Hex> =>
		walletClient.writeContract({
			...paymaster,
			account: wallet,
			functionName: "grantRole",
			args: [role, getAddress(holder)],
			nonce: await takeNonce(),
		});
	const entryPoint = {
		address: await client.readContract({
			...paymaster,
			functionName: "entryPoint",
		}),
		abi: iEntryPointAbi,
	} as const;
	const depositInfo = () =>
		client.readContract({
			...entryPoint,
			functionName: "getDepositInfo",
			args: [paymaster.address],
		});
	const tenantRecord = (id: Hex) =>
		client.readContract({
			...paymaster,
			functionName: "getTenant",
			args: [id],
		});

	log(
		`Provisioning paymaster ${getAddress(paymasterAddress)} on chain ${chainId}`,
	);
	log(`  role admin signer: ${wallet.address}`);

	const roleAdminRole = await roleId("ROLE_ADMIN");
	if (!(await hasRole(roleAdminRole, wallet.address))) {
		// After the hand-off (contracts:handoff) the timelock holds ROLE_ADMIN and this bootstrap
		// script has nothing left to do: say so rather than reading as a misconfiguration.
		const timelock = process.env.PAYMASTER_TIMELOCK?.trim();
		if (timelock && (await hasRole(roleAdminRole, timelock)))
			throw new Error(
				`ROLE_ADMIN on ${paymasterAddress} is held by the timelock ${getAddress(timelock)}: the roles were handed off, so this bootstrap provisioning no longer applies. ` +
					"Role changes now go through timelock proposals (docs/PAYMASTER-TIMELOCK-RUNBOOK.md §3); register and fund tenants with the TENANT_ADMIN_ROLE key through the giano-paymaster CLI or paymaster-admin.",
			);
		throw new Error(
			`${wallet.address} does not hold ROLE_ADMIN on ${paymasterAddress}. ` +
				"In a real deployment role grants go through the timelock, not through this script.",
		);
	}

	// --- arguments: every one checked before the first transaction --------------------------------
	// A typo found after the signer, stake or tenants went out has spent ETH, and leaves this key
	// holding the roles it took for the run.
	const grantAllTo = flags["grant-all-to"];
	const namedHolders = Object.keys(ROLE_FLAGS).filter(
		(flag) => flags[`role-holder-${flag}`],
	);
	if (grantAllTo && namedHolders.length)
		throw new Error(
			"--grant-all-to and --role-holder-* are alternatives: one address for every role (development), or one holder per role",
		);
	if (grantAllTo && !isAddress(grantAllTo))
		throw new Error(`--grant-all-to is not an address: ${grantAllTo}`);
	for (const flag of namedHolders) {
		const holder = flags[`role-holder-${flag}`];
		if (!isAddress(holder))
			throw new Error(`role holder for ${flag} is not an address: ${holder}`);
	}
	// The mainnet rules, here as well as in the operator wrapper, so running this script directly does
	// not skip them (#298 review).
	const mainnet = provisioningIsMainnet(chainId);
	const roleProblems = mainnetRoleProblems({
		mainnet,
		grantAllTo,
		holders: Object.fromEntries(
			namedHolders.map((flag) => [flag, flags[`role-holder-${flag}`]]),
		),
		operator: wallet.address,
	});
	if (roleProblems.length)
		throw new Error(`refusing to provision:\n  ${roleProblems.join("\n  ")}`);
	for (const signer of repeated.signer ?? [])
		if (!isAddress(signer))
			throw new Error(`--signer is not an address: ${signer}`);
	const stakeEth = flags["stake-eth"];
	const stakeWei =
		stakeEth && stakeEth !== "true"
			? ether("--stake-eth", stakeEth)
			: undefined;
	const unstakeDelay = unstakeDelaySeconds(flags["unstake-delay"] ?? "86400", {
		mainnet,
	});
	const tenants = (repeated.tenant ?? []).map(parseTenant);
	for (const tenant of tenants)
		ether(`tenant ${tenant.slug}'s funding`, tenant.fundEth);

	if (grantAllTo) {
		log("");
		log(
			`  ⚠ --grant-all-to ${grantAllTo}: every role on one address. Development only — this`,
		);
		log("    collapses the role separation the contract exists to enforce.");
	}

	const plan = flags.plan !== undefined;
	if (plan) {
		log("");
		log("Plan only: the transactions a run would send now. Nothing is sent.");
	}
	/** In a plan: the transactions not sent, the ETH they carry, and the run roles not taken. */
	let planned = 0;
	let plannedValue = 0n;
	const plannedRunRoles = new Set<string>();

	/**
	 * Sends one transaction and waits for it, and returns true. In a plan it only logs what it would
	 * send, and returns false.
	 */
	const send = async (
		action: string,
		transaction: () => Promise<Hex>,
		value = 0n,
	): Promise<boolean> => {
		if (plan) {
			planned++;
			plannedValue += value;
			log(`  → would ${action}`);
			return false;
		}
		await mined(await transaction());
		return true;
	};

	/** Grants `roleName` to `holder` unless it already holds it. */
	const grant = async (roleName: RoleName, holder: string) => {
		const role = await roleId(roleName);
		// In a plan, this key holds a run role it would take earlier in the run, though the chain does
		// not show it yet. The run sends that grant once.
		const takenInPlan =
			getAddress(holder) === getAddress(wallet.address) &&
			RUN_ROLES.some(
				(flag) => ROLE_FLAGS[flag] === roleName && plannedRunRoles.has(flag),
			);
		if (takenInPlan || (await hasRole(role, holder))) {
			log(`  • ${roleName} already held by ${getAddress(holder)}`);
			return;
		}
		if (
			await send(`grant ${roleName} to ${getAddress(holder)}`, () =>
				grantRole(role, holder),
			)
		)
			log(`  ✓ granted ${roleName} to ${getAddress(holder)}`);
	};

	/** This key's named holder for one of the run's roles is itself: it keeps that role. */
	const keeps = (flag: (typeof RUN_ROLES)[number]) => {
		const holder = flags[`role-holder-${flag}`];
		return Boolean(holder) && getAddress(holder) === getAddress(wallet.address);
	};

	/**
	 * Gives up every role of the run this key still holds, unless it is that role's named holder. The
	 * end state decides, not what this run granted, so a rerun also clears what a failed run left.
	 */
	const releaseRunRoles = async () => {
		for (const flag of RUN_ROLES) {
			if (keeps(flag)) continue;
			const role = await roleId(ROLE_FLAGS[flag]);
			if (!plannedRunRoles.has(flag) && !(await hasRole(role, wallet.address)))
				continue;
			const holder = flags[`role-holder-${flag}`];
			const heldBy = holder ? ` (held by ${getAddress(holder)})` : "";
			if (
				await send(`give up ${ROLE_FLAGS[flag]}${heldBy}`, async () =>
					walletClient.writeContract({
						...paymaster,
						account: wallet,
						functionName: "revokeRole",
						args: [role, wallet.address],
						nonce: await takeNonce(),
					}),
				)
			)
				log(`  ✓ gave up ${ROLE_FLAGS[flag]}${heldBy}`);
		}
	};

	try {
		// --- roles -------------------------------------------------------------------------------
		if (grantAllTo)
			for (const roleName of Object.values(ROLE_FLAGS))
				await grant(roleName, grantAllTo);
		else {
			// With one holder per role, this key still has to authorise the signer, stake and register
			// the tenants below. It takes only the roles those steps need, for as long as they take, and
			// gives them up afterwards, whether or not the run gets that far (`releaseRunRoles`).
			const needs = [
				...(repeated.signer?.length ? (["signer-admin"] as const) : []),
				...(stakeWei !== undefined ? (["stake-admin"] as const) : []),
				...(tenants.length ? (["tenant-admin"] as const) : []),
			];
			for (const flag of needs) {
				const roleName = ROLE_FLAGS[flag];
				const role = await roleId(roleName);
				if (await hasRole(role, wallet.address)) continue;
				if (
					await send(`take ${roleName} for this provisioning run`, () =>
						grantRole(role, wallet.address),
					)
				)
					log(`  ✓ holds ${roleName} for this provisioning run`);
				else plannedRunRoles.add(flag);
			}
		}

		// --- signing keys ------------------------------------------------------------------------
		// Each signer once: a run skips a repeated one (isSigner), and a plan must count it once too.
		const signers = [
			...new Set((repeated.signer ?? []).map((s) => getAddress(s))),
		];
		for (const signer of signers) {
			if (
				await client.readContract({
					...paymaster,
					functionName: "isSigner",
					args: [signer],
				})
			) {
				log(`  • signer already authorised: ${signer}`);
				continue;
			}
			if (
				await send(`authorise sponsorship signer ${signer}`, async () =>
					walletClient.writeContract({
						...paymaster,
						account: wallet,
						functionName: "addSigner",
						args: [signer],
						nonce: await takeNonce(),
					}),
				)
			)
				log(`  ✓ authorised sponsorship signer ${signer}`);
		}

		// --- stake -------------------------------------------------------------------------------
		if (stakeWei !== undefined) {
			const info = await depositInfo();
			if (info.staked && info.stake >= stakeWei) {
				log(`  • already staked: ${formatEther(info.stake)} ETH`);
			} else if (
				await send(
					`stake ${stakeEth} ETH with a ${unstakeDelay}s unstake delay`,
					async () =>
						walletClient.writeContract({
							...paymaster,
							account: wallet,
							functionName: "addStake",
							args: [unstakeDelay],
							value: stakeWei,
							nonce: await takeNonce(),
						}),
					stakeWei,
				)
			) {
				log(`  ✓ staked ${stakeEth} ETH with a ${unstakeDelay}s unstake delay`);
			}
		}

		// --- tenants -----------------------------------------------------------------------------
		for (const tenant of tenants) {
			const existing = await tenantRecord(tenant.id);
			if (!existing.registered) {
				const registration = `tenant ${tenant.slug} (${tenant.raw}) withdrawing to ${tenant.withdrawAddress}`;
				if (
					await send(`register ${registration}`, async () =>
						walletClient.writeContract({
							...paymaster,
							account: wallet,
							functionName: "registerTenant",
							args: [tenant.id, tenant.withdrawAddress, tenant.slug],
							nonce: await takeNonce(),
						}),
					)
				)
					log(`  ✓ registered ${registration}`);
			} else {
				log(`  • tenant ${tenant.slug} already registered`);
			}

			if (tenant.fundEth !== "0") {
				const value = parseEther(tenant.fundEth);
				if (
					await send(
						`fund ${tenant.slug} with ${tenant.fundEth} ETH`,
						async () =>
							walletClient.writeContract({
								...paymaster,
								account: wallet,
								functionName: "depositFor",
								args: [tenant.id],
								value,
								nonce: await takeNonce(),
							}),
						value,
					)
				)
					log(`  ✓ funded ${tenant.slug} with ${tenant.fundEth} ETH`);
			}
		}

		// --- hand the roles over -----------------------------------------------------------------
		if (!grantAllTo) {
			// The timelocked roles stay with ROLE_ADMIN, this bootstrap key, until contracts:handoff
			// gives them to the timelock and revokes them from everyone else, unless a holder is named.
			for (const flag of [
				"upgrader",
				"fee-admin",
				"withdraw-address-admin",
			] as const)
				if (!flags[`role-holder-${flag}`])
					await grant(ROLE_FLAGS[flag], wallet.address);
			for (const flag of namedHolders)
				await grant(
					ROLE_FLAGS[flag as keyof typeof ROLE_FLAGS],
					flags[`role-holder-${flag}`],
				);
		}
	} catch (error) {
		// A plan took no role, so it has none to give up.
		if (!grantAllTo && !plan) {
			log("");
			log(
				"  ✗ provisioning stopped part-way; giving up the roles this key held for the run.",
			);
			log(
				"    Rerun with the same arguments to resume: completed steps are skipped.",
			);
			// A transaction is counted before it is sent. One that failed before it was sent, for
			// example on gas estimation, leaves the count one ahead, so read it again from the node.
			resetNonce();
			await releaseRunRoles().catch((releaseError: unknown) =>
				console.error(
					`  ✗ could not give up the run's roles either (${redact(errorLine(releaseError))}). This key may still hold ${RUN_ROLES.map((f) => ROLE_FLAGS[f]).join(", ")}: a rerun gives them up.`,
				),
			);
		}
		throw error;
	}
	if (!grantAllTo) await releaseRunRoles();

	if (plan) {
		// The run spends the ETH its transactions carry, plus gas. A key that holds less fails part-way
		// through the run, after the transactions before it went out (S8).
		const balance = await client.getBalance({ address: wallet.address });
		// Null when the node does not answer eth_gasPrice: the plan then leaves gas out and says so.
		const gasPrice = await client.getGasPrice().catch(() => null);
		const gas =
			BigInt(planned) *
			PLAN_GAS_PER_TRANSACTION *
			(gasPrice ?? 0n) *
			GAS_PRICE_HEADROOM;
		const needed = plannedValue + gas;
		log("");
		log(
			`Plan: ${planned} transaction(s), carrying ${formatEther(plannedValue)} ETH plus gas.`,
		);
		log(
			gasPrice === null
				? "  Gas: the gas price could not be read, so the check below leaves gas out."
				: `  Gas: up to ${formatEther(gas)} ETH (${PLAN_GAS_PER_TRANSACTION} gas per transaction at ${GAS_PRICE_HEADROOM}× the gas price; on an OP Stack chain the L1 data fee comes on top).`,
		);
		log(`  ${wallet.address} holds ${formatEther(balance)} ETH.`);
		if (balance < needed)
			throw new Error(
				`${wallet.address} holds ${formatEther(balance)} ETH, less than the ${formatEther(needed)} ETH the run needs (${formatEther(plannedValue)} ETH it sends, plus gas). Fund it first (pnpm contracts:funding).`,
			);
		log("Nothing was sent.");
		return;
	}

	// --- verify, and fail loudly if the deployment is not actually usable (R-24, R-60) ----------
	log("");
	log("Verifying:");
	const failures: string[] = [];

	const info = await depositInfo();
	if (!info.staked)
		failures.push(
			"paymaster is not staked — bundlers will reject its operations",
		);
	else log(`  ✓ staked: ${formatEther(info.stake)} ETH`);

	const deposit = await client.readContract({
		...entryPoint,
		functionName: "balanceOf",
		args: [paymaster.address],
	});
	if (deposit === 0n)
		failures.push("EntryPoint deposit is empty — nothing can be sponsored");
	else log(`  ✓ deposit: ${formatEther(deposit)} ETH`);

	const signers = await client.readContract({
		...paymaster,
		functionName: "getSigners",
	});
	if (signers.length === 0)
		failures.push("no authorised signing key — nothing can be authorised");
	else log(`  ✓ signers: ${signers.map((s) => getAddress(s)).join(", ")}`);

	let claims = await client.readContract({
		...paymaster,
		functionName: "treasury",
	});
	let funded = false;
	for (const tenant of tenants) {
		const state = await tenantRecord(tenant.id);
		claims += state.balance;
		if (state.balance > 0n) funded = true;
		log(
			`  ✓ ${tenant.slug}: ${formatEther(state.balance)} ETH available, ${formatEther(state.deficit)} ETH deficit`,
		);
	}
	if (tenants.length > 0 && !funded)
		failures.push(
			"no tenant holds a balance — a deployment is not complete until one does",
		);

	if (!grantAllTo)
		for (const flag of namedHolders) {
			const roleName = ROLE_FLAGS[flag as keyof typeof ROLE_FLAGS];
			const holder = getAddress(flags[`role-holder-${flag}`]);
			if (await hasRole(await roleId(roleName), holder))
				log(`  ✓ ${roleName}: ${holder}`);
			else failures.push(`${roleName} is not held by ${holder}`);
		}

	if (!grantAllTo)
		for (const flag of RUN_ROLES) {
			const roleName = ROLE_FLAGS[flag];
			if (
				!keeps(flag) &&
				(await hasRole(await roleId(roleName), wallet.address))
			)
				failures.push(
					`this bootstrap key still holds ${roleName}, which only its named holder should`,
				);
		}

	if (claims > deposit)
		failures.push(
			`accounting invariant breached: claims ${formatEther(claims)} exceed deposit ${formatEther(deposit)}`,
		);
	else
		log(
			`  ✓ invariant holds, ${formatEther(deposit - claims)} ETH unattributed slack`,
		);

	if (failures.length > 0) {
		log("");
		for (const failure of failures) log(`  ✗ ${failure}`);
		throw new Error(
			`provisioning incomplete: ${failures.length} check(s) failed`,
		);
	}

	log("");
	log("Paymaster provisioned.");
}

main().catch((error: unknown) => {
	console.error(`\n${redact(errorLine(error))}`);
	process.exit(1);
});
