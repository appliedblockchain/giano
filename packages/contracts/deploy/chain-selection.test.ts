/**
 * One way to select a chain profile in every contract tool (openspec operator-tool-conventions):
 * `--chain <name>` or `--chain-config <file>`, the chain id from the profile, an RPC on another chain
 * refused, and the former `--config`, `--profile` and `GIANO_PROFILE` refused by name.
 */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { promisify } from "node:util";
import { formerProfileSelectionProblem } from "./profiles";

const dir = mkdtempSync(join(tmpdir(), "giano-chain-selection-"));
after(() => rmSync(dir, { recursive: true, force: true }));

/** Not a chain id any list in the tooling knows. */
const CHAIN_ID = 54321;
const profile = join(dir, "custom.json");
writeFileSync(
	profile,
	JSON.stringify({
		chainId: CHAIN_ID,
		network: "testnet",
		name: "Custom test chain",
		rpcUrl: "https://example.test",
		rpcUrlEnv: "CUSTOM_TEST_RPC_URL",
		release: "v1",
		roleAdmin: "0x00000000000000000000000000000000000000aa",
		minDeployerBalanceEth: "0.05",
		paymaster: {
			defaultFeeWei: "0",
			postOpGasAllowance: 40000,
			penaltyBps: 1000,
		},
	}),
);

/** A stub RPC on chain `chainId` that records each method and answers every other read with "0x". */
async function withStubRpc<T>(
	chainId: number,
	run: (url: string, methods: string[]) => Promise<T>,
): Promise<T> {
	const methods: string[] = [];
	const server = createServer(async (req, res) => {
		let body = "";
		for await (const chunk of req) body += chunk;
		const parsed = JSON.parse(body);
		const answer = (request: { id: number; method: string }) => {
			methods.push(request.method);
			return {
				jsonrpc: "2.0",
				id: request.id,
				result:
					request.method === "eth_chainId"
						? `0x${chainId.toString(16)}`
						: request.method === "eth_getBalance"
							? "0x0"
							: "0x",
			};
		};
		res.setHeader("Content-Type", "application/json");
		res.end(
			JSON.stringify(
				Array.isArray(parsed) ? parsed.map(answer) : answer(parsed),
			),
		);
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address();
	assert.ok(address && typeof address !== "string");
	try {
		return await run(`http://127.0.0.1:${address.port}`, methods);
	} finally {
		await new Promise<void>((resolve) => server.close(() => resolve()));
	}
}

/** Runs a package script with tsx and only the variables `env` sets besides PATH and HOME. */
function runScript(args: string[], env: NodeJS.ProcessEnv = {}) {
	return promisify(execFile)(process.execPath, ["--import", "tsx", ...args], {
		cwd: new URL("..", import.meta.url),
		env: { PATH: process.env.PATH, HOME: process.env.HOME, ...env },
	}).then(
		({ stdout, stderr }) => ({ code: 0, output: `${stdout}${stderr}` }),
		(error: { code: number; stdout: string; stderr: string }) => ({
			code: error.code,
			output: `${error.stdout}${error.stderr}`,
		}),
	);
}

test("the former ways to select a profile are a problem that names --chain and --chain-config", () => {
	assert.equal(formerProfileSelectionProblem({}, {}), undefined);
	assert.equal(
		formerProfileSelectionProblem({}, { GIANO_PROFILE: " " }),
		undefined,
	);
	for (const [flags, env, name] of [
		[{ config: "x.json" }, {}, "--config is"],
		[{ profile: "base-sepolia" }, {}, "--profile is"],
		[{}, { GIANO_PROFILE: "base-sepolia" }, "GIANO_PROFILE is"],
		[
			{ config: "x.json", profile: "y" },
			{ GIANO_PROFILE: "z" },
			"--config and --profile and GIANO_PROFILE are",
		],
	] as const) {
		const problem = String(formerProfileSelectionProblem(flags, env));
		assert.ok(problem.startsWith(`${name} no longer accepted`), problem);
		assert.match(problem, /--chain <name>/);
		assert.match(problem, /--chain-config <file>/);
	}
});

test("every tool refuses --config, --profile and GIANO_PROFILE before any request, naming --chain and --chain-config", async () => {
	const tools: [string, string[]][] = [
		[
			"deploy:cli",
			[
				"deploy/cli.ts",
				"core",
				"--role-admin",
				"0x00000000000000000000000000000000000000aa",
			],
		],
		["the wizard", ["deploy/guided.ts", "--plan"]],
		["the launcher", ["deploy/operations.ts", "doctor", "--plan"]],
		["doctor chain", ["scripts/doctor.ts", "chain"]],
		[
			"doctor wallet",
			[
				"scripts/doctor.ts",
				"wallet",
				"--address",
				"0x00000000000000000000000000000000000000aa",
			],
		],
	];
	await withStubRpc(CHAIN_ID, async (url, methods) => {
		for (const [tool, script] of tools) {
			const rpc = script[0] === "deploy/operations.ts" ? [] : ["--rpc", url];
			const env = { CUSTOM_TEST_RPC_URL: url };
			for (const [former, args, extra] of [
				["--config", ["--config", profile], {}],
				["--profile", ["--profile", profile], {}],
				[
					"GIANO_PROFILE",
					["--chain-config", profile],
					{ GIANO_PROFILE: profile },
				],
			] as const) {
				const { code, output } = await runScript([...script, ...rpc, ...args], {
					...env,
					...extra,
				});
				assert.notEqual(code, 0, `${tool} ${former}`);
				assert.match(
					output,
					new RegExp(
						`${former} is no longer accepted: .*--chain <name>.*--chain-config <file>`,
					),
					`${tool} ${former}: ${output}`,
				);
			}
		}
		assert.deepEqual(methods, []);
	});
});

test("the doctor takes the chain id from the profile, with no --chain-id", async () => {
	await withStubRpc(CHAIN_ID, async (url) => {
		const { output } = await runScript([
			"scripts/doctor.ts",
			"chain",
			"--rpc",
			url,
			"--chain-config",
			profile,
		]);
		assert.match(output, /✓ chain id matches: 54321/);
		assert.doesNotMatch(output, /--chain-id <id> is required/);
		// The same --chain-id beside the profile is accepted; another one stops the run.
		const same = await runScript(
			["scripts/doctor.ts", "chain", "--rpc", url, "--chain-config", profile],
			{ CHAIN_ID: String(CHAIN_ID) },
		);
		assert.match(same.output, /✓ chain id matches: 54321/);
	});
	await withStubRpc(CHAIN_ID, async (url, methods) => {
		for (const [args, env, named] of [
			[["--chain-id", "1"], {}, "--chain-id is 1"],
			[[], { CHAIN_ID: "1" }, "CHAIN_ID is 1"],
		] as const) {
			const { code, output } = await runScript(
				[
					"scripts/doctor.ts",
					"chain",
					"--rpc",
					url,
					"--chain-config",
					profile,
					...args,
				],
				env,
			);
			assert.notEqual(code, 0);
			assert.match(
				output,
				new RegExp(`${named}, but the chain profile is chain 54321`),
			);
		}
		assert.deepEqual(methods, []);
	});
});

test("the doctor refuses to continue when the RPC answers another chain than the profile's", async () => {
	await withStubRpc(1234, async (url, methods) => {
		const { code, output } = await runScript([
			"scripts/doctor.ts",
			"chain",
			"--rpc",
			url,
			"--chain-config",
			profile,
		]);
		assert.notEqual(code, 0);
		assert.match(
			output,
			/✗ chain id mismatch: RPC reports 1234, expected 54321/,
		);
		assert.match(
			output,
			/the RPC is chain 1234, but the chain profile is chain 54321; nothing was checked/,
		);
		assert.doesNotMatch(output, /Contracts/);
		assert.ok(methods.length > 0);
		assert.ok(
			methods.every((method) => method === "eth_chainId"),
			methods.join(","),
		);
	});
});

test("a chain without a profile is named with --chain-id, and a mismatch is reported as before", async () => {
	await withStubRpc(31337, async (url) => {
		const matching = await runScript([
			"scripts/doctor.ts",
			"chain",
			"--rpc",
			url,
			"--chain-id",
			"31337",
		]);
		assert.match(matching.output, /✓ chain id matches: 31337/);
		assert.match(matching.output, /\nContracts\n/);
		const other = await runScript(
			["scripts/doctor.ts", "chain", "--rpc", url],
			{ CHAIN_ID: "31338" },
		);
		assert.match(
			other.output,
			/✗ chain id mismatch: RPC reports 31337, expected 31338/,
		);
		// Without a profile the run goes on, as it always did.
		assert.match(other.output, /\nContracts\n/);
		const none = await runScript(["scripts/doctor.ts", "chain", "--rpc", url]);
		assert.notEqual(none.code, 0);
		assert.match(
			none.output,
			/--chain <name> or --chain-config <file> is required, or --chain-id <id>/,
		);
	});
});

test("the doctor reads the executor from --executor or BUNDLER_EXECUTOR_ADDRESS, never ALTO_EXECUTOR_ADDRESS", async () => {
	const executor = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
	await withStubRpc(31337, async (url, methods) => {
		const args = [
			"scripts/doctor.ts",
			"chain",
			"--rpc",
			url,
			"--chain-id",
			"31337",
		];
		const former = await runScript(args, { ALTO_EXECUTOR_ADDRESS: executor });
		assert.match(
			former.output,
			/Bundler executor\n {2}• no executor address: pass --executor/,
		);
		assert.doesNotMatch(former.output, /executor native balance/);
		assert.ok(!methods.includes("eth_getBalance"));
		for (const [extra, env] of [
			[["--executor", executor], {}],
			[[], { BUNDLER_EXECUTOR_ADDRESS: executor }],
		] as const) {
			const { output } = await runScript([...args, ...extra], env);
			assert.match(output, new RegExp(`executor native balance: ${executor}`));
			assert.doesNotMatch(output, /no executor address/);
		}
	});
});
