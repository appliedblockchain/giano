/**
 * The authority of the two deployment keys, over the whole self-hosted mainnet flow on a throwaway
 * anvil that declares itself a mainnet (chain 19938, `--network mainnet`): core, provision, upgrade,
 * timelock, handoff. The deployer never holds a paymaster role and can never activate an upgrade. The
 * bootstrap key can until the hand-off, and holds nothing after it. The client's accounts are
 * addresses only: none of them signs anything. Never a public RPC.
 */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import {
	type Address,
	BaseError,
	ContractFunctionRevertedError,
	createPublicClient,
	createTestClient,
	defineChain,
	getAddress,
	type Hex,
	http,
	keccak256,
	type PublicClient,
	toHex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { gianoPaymasterAbi, gianoTimelockAbi } from "../generated";
import { TIMELOCKED_FUNCTION_NAMES, TIMELOCKED_ROLES } from "../timelock";
import { DEPLOYERS } from "./config";
import { installCreateX, installEntryPoint } from "./local";

const CHAIN_ID = 19938;
const key = (name: string) => keccak256(toHex(`giano-keys-test:${name}`));
const account = (name: string): Address =>
	privateKeyToAccount(key(name)).address;
const DEPLOYER = account("deployer");
const BOOTSTRAP = account("bootstrap");
/** The client's Safe, the timelock's only proposer and executor: given code below, as a Safe has. */
const SAFE = getAddress("0x00000000000000000000000000000000000A0A0A");
const IMMEDIATE_HOLDERS = {
	SIGNER_ADMIN_ROLE: "signer-admin",
	PARAM_ADMIN_ROLE: "param-admin",
	PAUSER_ROLE: "pauser",
	STAKE_ADMIN_ROLE: "stake-admin",
	TENANT_ADMIN_ROLE: "tenant-admin",
	FEE_COLLECTOR_ROLE: "fee-collector",
} as const;
const ROLES = [...TIMELOCKED_ROLES, ...Object.keys(IMMEDIATE_HOLDERS)];

test("the deployer never has authority, and the bootstrap key has none after the hand-off", {
	timeout: 180000,
}, async () => {
	const socket = createServer();
	await new Promise<void>((resolve) => socket.listen(0, "127.0.0.1", resolve));
	const port = (socket.address() as { port: number }).port;
	await new Promise<void>((resolve) => socket.close(() => resolve()));
	const anvil = spawn(
		"anvil",
		[
			"--host",
			"127.0.0.1",
			"--port",
			String(port),
			"--chain-id",
			String(CHAIN_ID),
			"--silent",
		],
		{ stdio: "ignore" },
	);
	const dir = mkdtempSync(join(tmpdir(), "giano-deployment-keys-"));
	try {
		const rpc = `http://127.0.0.1:${port}`;
		const chain = defineChain({
			id: CHAIN_ID,
			name: "isolated mainnet-class test",
			nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
			rpcUrls: { default: { http: [rpc] } },
		});
		const transport = http(rpc, { retryCount: 0 });
		const client = createPublicClient({ chain, transport }) as PublicClient;
		for (let i = 0; ; i++) {
			try {
				await client.getChainId();
				break;
			} catch (error) {
				if (i >= 50) throw error;
				await delay(100);
			}
		}
		const testClient = createTestClient({ chain, transport, mode: "anvil" });
		await installCreateX(client, testClient, () => {});
		await installEntryPoint(client, testClient, DEPLOYERS.local, () => {});
		await testClient.setCode({ address: SAFE, bytecode: "0x6080" });
		for (const address of [DEPLOYER, BOOTSTRAP])
			await testClient.setBalance({ address, value: 10n ** 20n });

		const run = (
			script: string,
			args: string[],
			env: Record<string, string>,
		) => {
			const result = spawnSync(
				process.execPath,
				["--import", "tsx", script, ...args],
				{
					cwd: join(import.meta.dirname, ".."),
					env: { ...process.env, ...env },
					encoding: "utf8",
				},
			);
			assert.equal(result.status, 0, result.stdout + result.stderr);
		};
		const cli = (args: string[], env: Record<string, string>) =>
			run(
				"deploy/cli.ts",
				[...args, "--rpc", rpc, "--network", "mainnet", "--record-dir", dir],
				env,
			);
		const readRecord = () =>
			JSON.parse(readFileSync(join(dir, `${CHAIN_ID}.json`), "utf8"));

		cli(["core", "--self-hosted", "--role-admin", BOOTSTRAP], {
			CANONICAL_DEPLOYER_PRIVATE_KEY: key("deployer"),
		});
		const { paymasterProxy, paymasterImplementation } = readRecord().contracts;
		const paymaster = getAddress(paymasterProxy.address);

		const read = (functionName: string, args: unknown[] = []) =>
			client.readContract({
				address: paymaster,
				abi: gianoPaymasterAbi,
				functionName: functionName as never,
				args: args as never,
			}) as Promise<unknown>;
		const rolesOf = async (address: Address) => {
			const held: string[] = [];
			for (const name of ROLES)
				if (await read("hasRole", [await read(name), address])) held.push(name);
			return held.sort();
		};
		const holdersOf = async (name: string) => {
			const role = await read(name);
			const count = (await read("getRoleMemberCount", [role])) as bigint;
			const holders: Address[] = [];
			for (let i = 0n; i < count; i++)
				holders.push(
					getAddress((await read("getRoleMember", [role, i])) as Address),
				);
			return holders;
		};

		assert.deepEqual(await rolesOf(DEPLOYER), []);
		assert.deepEqual(await rolesOf(BOOTSTRAP), ["ROLE_ADMIN"]);

		run(
			"scripts/provision-paymaster.ts",
			[
				"--paymaster",
				paymaster,
				"--signer",
				account("sponsorship-signer"),
				"--stake-eth",
				"0.1",
				"--tenant",
				`44444444-4444-4444-8444-444444444444:${account("withdraw")}:keys-test:0.01`,
				...Object.values(IMMEDIATE_HOLDERS).flatMap((holder) => [
					`--role-holder-${holder}`,
					account(holder),
				]),
			],
			{
				RPC_URL: rpc,
				GIANO_NETWORK: "mainnet",
				ROLE_ADMIN_PRIVATE_KEY: key("bootstrap"),
			},
		);
		assert.deepEqual(await rolesOf(DEPLOYER), []);
		assert.deepEqual(await rolesOf(BOOTSTRAP), [...TIMELOCKED_ROLES].sort());

		// The deployer deploys the new implementation; the proxy does not move to it.
		cli(
			[
				"upgrade",
				"--contract",
				"paymaster",
				"--release",
				paymasterImplementation.release,
			],
			{ CANONICAL_DEPLOYER_PRIVATE_KEY: key("deployer") },
		);
		const target = getAddress(readRecord().upgrades[0].address);
		assert.notEqual(target, getAddress(paymasterImplementation.address));

		const activate = (from: Address) =>
			client.simulateContract({
				account: from,
				address: paymaster,
				abi: gianoPaymasterAbi,
				functionName: "upgradeToAndCall",
				args: [target, "0x"],
			});
		const upgraderRole = (await read("UPGRADER_ROLE")) as Hex;
		// Refused for the missing role, not because the target is unusable.
		const cannotActivate = (from: Address) =>
			assert.rejects(activate(from), (error) => {
				assert.ok(error instanceof BaseError);
				const revert = error.walk(
					(cause) => cause instanceof ContractFunctionRevertedError,
				) as ContractFunctionRevertedError | null;
				assert.equal(
					revert?.data?.errorName,
					"AccessControlUnauthorizedAccount",
				);
				assert.deepEqual(revert?.data?.args, [from, upgraderRole]);
				return true;
			});
		await cannotActivate(DEPLOYER);
		await activate(BOOTSTRAP);

		cli(
			[
				"timelock",
				"--proposer",
				SAFE,
				"--executor",
				SAFE,
				"--min-delay",
				"1h",
				...TIMELOCKED_FUNCTION_NAMES.flatMap((name) => [
					"--delay",
					`${name}=1h`,
				]),
			],
			{ ROLE_ADMIN_PRIVATE_KEY: key("bootstrap") },
		);
		const timelock = getAddress(readRecord().timelock.address);
		cli(["handoff", "--timelock", timelock, "--execute"], {
			ROLE_ADMIN_PRIVATE_KEY: key("bootstrap"),
		});

		for (const address of [DEPLOYER, BOOTSTRAP]) {
			assert.deepEqual(await rolesOf(address), []);
			await cannotActivate(address);
			for (const name of [
				"DEFAULT_ADMIN_ROLE",
				"PROPOSER_ROLE",
				"CANCELLER_ROLE",
				"EXECUTOR_ROLE",
			] as const) {
				const role = await client.readContract({
					address: timelock,
					abi: gianoTimelockAbi,
					functionName: name,
				});
				assert.equal(
					await client.readContract({
						address: timelock,
						abi: gianoTimelockAbi,
						functionName: "hasRole",
						args: [role, address],
					}),
					false,
					`${address} holds the timelock's ${name}`,
				);
			}
		}
		await activate(timelock);
		for (const name of TIMELOCKED_ROLES)
			assert.deepEqual(await holdersOf(name), [timelock], name);
		for (const [name, holder] of Object.entries(IMMEDIATE_HOLDERS))
			assert.deepEqual(await holdersOf(name), [account(holder)], name);

		// The client only gave addresses: neither the Safe nor a role holder sent a transaction.
		for (const address of [
			SAFE,
			...Object.values(IMMEDIATE_HOLDERS).map(account),
		])
			assert.equal(await client.getTransactionCount({ address }), 0, address);
	} finally {
		anvil.kill();
		rmSync(dir, { recursive: true, force: true });
	}
});
