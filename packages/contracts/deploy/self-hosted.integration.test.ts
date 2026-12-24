/**
 * `core --self-hosted` end to end, on a throwaway anvil that declares itself a mainnet (chain 19937,
 * `--network mainnet`): without the flag `core` refuses another key; with it the key deploys at its
 * own addresses with no prompt and marks the record self-hosted, and a rerun deploys nothing. Later
 * runs read the marker with no flag: a verify-only `core` checks the key's addresses, and `upgrade`
 * deploys from the same key and refuses another. `timelock` and `handoff` take the contracts from the
 * record without the flag. Never a public RPC.
 */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import {
	createPublicClient,
	createTestClient,
	defineChain,
	getAddress,
	http,
	type PublicClient,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { TIMELOCKED_FUNCTION_NAMES } from "../timelock";
import { DEPLOYERS, LABELS, upgradeLabel } from "./config";
import { create3Address } from "./create3";
import { installCreateX, installEntryPoint } from "./local";

const CHAIN_ID = 19937;
/** anvil's account 1: funded on the node, and not a Giano canonical deployer. */
const KEY =
	"0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const OWN = privateKeyToAccount(KEY).address;
/** anvil's account 2: funded, and not the key the record names. */
const OTHER_KEY =
	"0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
const OTHER = privateKeyToAccount(OTHER_KEY).address;
/** The role admin, a timelock proposer and executor: given code below, as a Safe would have. */
const ADMIN = getAddress("0x00000000000000000000000000000000000A0A0A");

test("a self-hosted install deploys a mainnet chain from its own key, then hands off to its timelock", {
	timeout: 180000,
}, async () => {
	const socket = createServer();
	await new Promise<void>((resolve) => socket.listen(0, "127.0.0.1", resolve));
	const address = socket.address();
	assert.ok(address && typeof address !== "string");
	await new Promise<void>((resolve) => socket.close(() => resolve()));
	const anvil = spawn(
		"anvil",
		[
			"--host",
			"127.0.0.1",
			"--port",
			String(address.port),
			"--chain-id",
			String(CHAIN_ID),
			"--silent",
		],
		{ stdio: "ignore" },
	);
	const dir = mkdtempSync(join(tmpdir(), "giano-self-hosted-"));
	try {
		const rpc = `http://127.0.0.1:${address.port}`;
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
		await testClient.setCode({ address: ADMIN, bytecode: "0x6080" });

		const common = ["--rpc", rpc, "--network", "mainnet", "--record-dir", dir];
		const cli = (args: string[], env: Record<string, string> = {}) => {
			const run = spawnSync(
				process.execPath,
				["--import", "tsx", join(import.meta.dirname, "cli.ts"), ...args],
				{ env: { ...process.env, ...env }, encoding: "utf8" },
			);
			return { status: run.status, output: run.stdout + run.stderr };
		};
		const core = (flags: string[]) =>
			cli(["core", "--role-admin", ADMIN, ...flags, ...common], {
				CANONICAL_DEPLOYER_PRIVATE_KEY: KEY,
			});

		const refused = core([]);
		assert.equal(refused.status, 1, refused.output);
		assert.match(
			refused.output,
			/mainnet canonical deployer is not configured/,
		);

		const deployed = core(["--self-hosted"]);
		assert.equal(deployed.status, 0, deployed.output);
		const record = JSON.parse(
			readFileSync(join(dir, `${CHAIN_ID}.json`), "utf8"),
		);
		assert.equal(record.network, "mainnet");
		assert.equal(getAddress(record.deployer), OWN);
		assert.equal(record.selfHosted, true);
		assert.deepEqual(record.deviations ?? [], []);
		for (const key of [
			"walletImplementation",
			"factory",
			"paymasterImplementation",
			"paymasterProxy",
		] as const) {
			const own = create3Address(OWN, LABELS[key]);
			assert.equal(getAddress(record.contracts[key].address), own, key);
			const code = await client.getCode({ address: own });
			assert.ok(code && code !== "0x", key);
		}

		const rerun = core(["--self-hosted"]);
		assert.equal(rerun.status, 0, rerun.output);
		assert.doesNotMatch(rerun.output, /submitted/);

		// A record an earlier release wrote has no marker: a rerun adds it and deploys nothing.
		const recordFile = join(dir, `${CHAIN_ID}.json`);
		const { selfHosted: _, ...unmarked } = record;
		writeFileSync(recordFile, `${JSON.stringify(unmarked, null, 2)}\n`);
		const remarked = core(["--self-hosted"]);
		assert.equal(remarked.status, 0, remarked.output);
		assert.doesNotMatch(remarked.output, /submitted/);
		assert.equal(JSON.parse(readFileSync(recordFile, "utf8")).selfHosted, true);

		// Another key may not mark the record this key wrote.
		const before = readFileSync(recordFile, "utf8");
		const takeover = cli(
			["core", "--role-admin", ADMIN, "--self-hosted", ...common],
			{ CANONICAL_DEPLOYER_PRIVATE_KEY: OTHER_KEY },
		);
		assert.equal(takeover.status, 1, takeover.output);
		assert.match(takeover.output, new RegExp(`was written by deployer ${OWN}`));
		assert.equal(readFileSync(recordFile, "utf8"), before);

		// Nor may another key sign a plain `core` on the marked record: it would become its deployer.
		const plainTakeover = cli(["core", "--role-admin", ADMIN, ...common], {
			CANONICAL_DEPLOYER_PRIVATE_KEY: OTHER_KEY,
		});
		assert.equal(plainTakeover.status, 1, plainTakeover.output);
		assert.match(
			plainTakeover.output,
			new RegExp(`is marked self-hosted for deployer ${OWN}, not ${OTHER}`),
		);
		assert.doesNotMatch(plainTakeover.output, /submitted/);
		assert.equal(readFileSync(recordFile, "utf8"), before);

		// A record with no deployer, as a verify-only run writes it, that lists this key's contracts:
		// another key may not mark it, and this key may.
		const { selfHosted: __, ...verifyOnly } = record;
		const unsigned = `${JSON.stringify({ ...verifyOnly, deployer: null }, null, 2)}\n`;
		writeFileSync(recordFile, unsigned);
		const unsignedTakeover = cli(
			["core", "--role-admin", ADMIN, "--self-hosted", ...common],
			{ CANONICAL_DEPLOYER_PRIVATE_KEY: OTHER_KEY },
		);
		assert.equal(unsignedTakeover.status, 1, unsignedTakeover.output);
		assert.match(
			unsignedTakeover.output,
			new RegExp(
				`names no deployer but lists \\w+ at 0x[0-9a-fA-F]{40}, which is not ${OTHER}'s CREATE3 address`,
			),
		);
		assert.equal(readFileSync(recordFile, "utf8"), unsigned);
		const reclaimed = core(["--self-hosted"]);
		assert.equal(reclaimed.status, 0, reclaimed.output);
		assert.doesNotMatch(reclaimed.output, /submitted/);
		const reclaimedRecord = JSON.parse(readFileSync(recordFile, "utf8"));
		assert.equal(getAddress(reclaimedRecord.deployer), OWN);
		assert.equal(reclaimedRecord.selfHosted, true);
		assert.deepEqual(reclaimedRecord.deviations ?? [], []);

		// Later runs take the deployer from the marked record, with no flag.
		const verified = cli(["core", "--role-admin", ADMIN, ...common], {
			CANONICAL_DEPLOYER_PRIVATE_KEY: "",
		});
		assert.equal(verified.status, 0, verified.output);
		assert.match(
			verified.output,
			new RegExp(`the deployment record names ${OWN}`),
		);
		assert.match(verified.output, /no key: verify only/);
		assert.doesNotMatch(verified.output, /submitted/);

		const upgrade = (key: string, flags: string[] = []) =>
			cli(
				[
					"upgrade",
					"--contract",
					"paymaster",
					"--release",
					record.contracts.paymasterImplementation.release,
					...flags,
					...common,
				],
				{ CANONICAL_DEPLOYER_PRIVATE_KEY: key },
			);
		const foreign = upgrade(OTHER_KEY);
		assert.equal(foreign.status, 1, foreign.output);
		assert.match(
			foreign.output,
			/refusing to upgrade: .*This chain is self-hosted/,
		);

		const upgraded = upgrade(KEY);
		assert.equal(upgraded.status, 0, upgraded.output);
		const target = create3Address(
			OWN,
			upgradeLabel(
				LABELS.paymasterImplementation,
				record.contracts.paymasterImplementation.release,
			),
		);
		const upgrades = JSON.parse(
			readFileSync(join(dir, `${CHAIN_ID}.json`), "utf8"),
		);
		assert.deepEqual(
			upgrades.upgrades.map((u: { address: string }) => getAddress(u.address)),
			[target],
		);
		assert.deepEqual(upgrades.deviations ?? [], []);
		assert.equal(upgrades.selfHosted, true);
		const targetCode = await client.getCode({ address: target });
		assert.ok(targetCode && targetCode !== "0x");

		const flagged = upgrade(KEY, ["--self-hosted"]);
		assert.equal(flagged.status, 1, flagged.output);
		assert.match(
			flagged.output,
			/for `core` only: every other command reads the self-hosted deployer from the deployment record/,
		);

		const delays = TIMELOCKED_FUNCTION_NAMES.flatMap((name) => [
			"--delay",
			`${name}=1h`,
		]);
		const timelock = cli(
			[
				"timelock",
				"--proposer",
				ADMIN,
				"--executor",
				ADMIN,
				"--min-delay",
				"1h",
				...delays,
				...common,
			],
			{ ROLE_ADMIN_PRIVATE_KEY: KEY },
		);
		assert.equal(timelock.status, 0, timelock.output);
		const timelockAddress = JSON.parse(
			readFileSync(join(dir, `${CHAIN_ID}.json`), "utf8"),
		).timelock.address;

		const safeJson = join(dir, "handoff.json");
		const handoff = cli([
			"handoff",
			"--timelock",
			timelockAddress,
			"--role-admin",
			ADMIN,
			"--safe-json",
			safeJson,
			...common,
		]);
		assert.equal(handoff.status, 0, handoff.output);
		assert.match(handoff.output, /Not sent/);
		const batch = JSON.parse(readFileSync(safeJson, "utf8"));
		assert.equal(batch.chainId, String(CHAIN_ID));
		assert.ok(batch.transactions.length > 0);
		for (const transaction of batch.transactions)
			assert.equal(
				getAddress(transaction.to),
				create3Address(OWN, LABELS.paymasterProxy),
			);

		const misplaced = cli(["timelock", "--self-hosted", ...common], {
			ROLE_ADMIN_PRIVATE_KEY: KEY,
		});
		assert.equal(misplaced.status, 1, misplaced.output);
		assert.match(misplaced.output, /for `core` only/);
	} finally {
		anvil.kill();
		rmSync(dir, { recursive: true, force: true });
	}
});
