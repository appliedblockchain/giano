import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";
import {
	FORMER_KEY_ENV,
	formerKeyNameProblem,
	KEY_ENV,
	refuseFormerKeyName,
} from "./keys";

/** Anvil's first account: a well-known test key, never a real one. */
const KEY =
	"0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

test("each signing key has one environment name", () => {
	assert.deepEqual(KEY_ENV, {
		canonicalDeployer: "CANONICAL_DEPLOYER_PRIVATE_KEY",
		roleAdmin: "ROLE_ADMIN_PRIVATE_KEY",
		upgrader: "UPGRADER_PRIVATE_KEY",
	});
	assert.equal(FORMER_KEY_ENV, "DEPLOYER_PRIVATE_KEY");
});

test("the former key name is a problem only when it is set, and the message never quotes the key", () => {
	assert.equal(formerKeyNameProblem("deploy:cli core", [], {}), undefined);
	// A line left blank in an operator file counts as unset.
	for (const blank of ["", "  "])
		assert.equal(
			formerKeyNameProblem("deploy:cli core", ["canonicalDeployer"], {
				DEPLOYER_PRIVATE_KEY: blank,
			}),
			undefined,
		);
	// The new names alone are never a problem.
	assert.equal(
		formerKeyNameProblem("deploy:cli core", ["canonicalDeployer"], {
			CANONICAL_DEPLOYER_PRIVATE_KEY: KEY,
			ROLE_ADMIN_PRIVATE_KEY: KEY,
			UPGRADER_PRIVATE_KEY: KEY,
		}),
		undefined,
	);

	const env = { DEPLOYER_PRIVATE_KEY: KEY };
	const core = formerKeyNameProblem(
		"deploy:cli core",
		["canonicalDeployer"],
		env,
	);
	assert.match(
		String(core),
		/DEPLOYER_PRIVATE_KEY is set, and it is no longer read: deploy:cli core takes CANONICAL_DEPLOYER_PRIVATE_KEY \(the canonical deployer's key\)\./,
	);
	assert.doesNotMatch(String(core), /ROLE_ADMIN_PRIVATE_KEY/);
	const provision = formerKeyNameProblem(
		"provision:paymaster",
		["roleAdmin"],
		env,
	);
	assert.match(
		String(provision),
		/provision:paymaster takes ROLE_ADMIN_PRIVATE_KEY \(the role admin's key\)\./,
	);
	const upgrade = formerKeyNameProblem(
		"deploy:cli upgrade",
		["canonicalDeployer", "upgrader"],
		env,
	);
	assert.match(
		String(upgrade),
		/takes CANONICAL_DEPLOYER_PRIVATE_KEY \(the canonical deployer's key\) and UPGRADER_PRIVATE_KEY \(the upgrader's key\)\./,
	);
	// A tool that reads no key names the two keys the old name stood for.
	const doctor = formerKeyNameProblem("the doctor", [], env);
	assert.match(String(doctor), /the doctor reads no signing key/);
	assert.match(String(doctor), /CANONICAL_DEPLOYER_PRIVATE_KEY/);
	assert.match(String(doctor), /ROLE_ADMIN_PRIVATE_KEY/);
	for (const message of [core, provision, upgrade, doctor])
		assert.ok(!String(message).includes(KEY.slice(2, 20)));

	assert.throws(
		() => refuseFormerKeyName("deploy:cli core", ["canonicalDeployer"], env),
		/no longer read/,
	);
	assert.doesNotThrow(() =>
		refuseFormerKeyName("deploy:cli core", ["canonicalDeployer"], {}),
	);
});

/** A stub RPC that counts every request and answers as an empty local chain. */
async function withStubRpc<T>(
	run: (url: string, methods: string[]) => Promise<T>,
): Promise<T> {
	const methods: string[] = [];
	const server = createServer(async (req, res) => {
		let body = "";
		for await (const chunk of req) body += chunk;
		const request = JSON.parse(body);
		methods.push(request.method);
		res.setHeader("Content-Type", "application/json");
		res.end(
			JSON.stringify({
				jsonrpc: "2.0",
				id: request.id,
				result: request.method === "eth_chainId" ? "0x7a69" : "0x",
			}),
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
function runScript(args: string[], env: NodeJS.ProcessEnv) {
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

const ADDRESS = "0x00000000000000000000000000000000000000aa";

test("deploy:cli core with only the former key name exits non-zero, names its replacement and does not run verify-only", async () => {
	await withStubRpc(async (url, methods) => {
		const { code, output } = await runScript(
			["deploy/cli.ts", "core", "--rpc", url, "--role-admin", ADDRESS],
			{ DEPLOYER_PRIVATE_KEY: KEY },
		);
		assert.notEqual(code, 0);
		assert.match(
			output,
			/DEPLOYER_PRIVATE_KEY is set, and it is no longer read: deploy:cli core takes CANONICAL_DEPLOYER_PRIVATE_KEY/,
		);
		assert.doesNotMatch(output, /verify only/);
		assert.ok(!output.includes(KEY.slice(2, 20)), "the refusal echoed the key");
		assert.deepEqual(methods, [], "a request was sent before the refusal");
	});
});

test("every deploy:cli command refuses the former key name before any request, with the key it signs with", async () => {
	const cases: [string[], RegExp][] = [
		[
			["testing", "--holder", ADDRESS, "--owner", ADDRESS],
			/deploy:cli testing takes CANONICAL_DEPLOYER_PRIVATE_KEY/,
		],
		[["test-token"], /deploy:cli test-token takes CANONICAL_DEPLOYER/],
		[["p256"], /deploy:cli p256 takes CANONICAL_DEPLOYER_PRIVATE_KEY/],
		[
			["upgrade", "--contract", "paymaster"],
			/deploy:cli upgrade takes CANONICAL_DEPLOYER_PRIVATE_KEY .* and UPGRADER_PRIVATE_KEY/,
		],
		[
			["timelock", "--proposer", ADDRESS, "--min-delay", "1d"],
			/deploy:cli timelock takes ROLE_ADMIN_PRIVATE_KEY/,
		],
		[
			["handoff", "--timelock", ADDRESS, "--execute"],
			/deploy:cli handoff takes ROLE_ADMIN_PRIVATE_KEY/,
		],
	];
	await withStubRpc(async (url, methods) => {
		for (const [args, expected] of cases) {
			const { code, output } = await runScript(
				["deploy/cli.ts", ...args, "--rpc", url],
				// The new names are set too: the former one still stops the run.
				{
					DEPLOYER_PRIVATE_KEY: KEY,
					CANONICAL_DEPLOYER_PRIVATE_KEY: KEY,
					ROLE_ADMIN_PRIVATE_KEY: KEY,
				},
			);
			assert.notEqual(code, 0, args[0]);
			assert.match(output, expected);
		}
		assert.deepEqual(methods, []);
	});
});

test("provision:paymaster, the doctor and contracts:funding refuse the former key name before any request", async () => {
	await withStubRpc(async (url, methods) => {
		const env = { DEPLOYER_PRIVATE_KEY: KEY, RPC_URL: url, CHAIN_ID: "31337" };
		const provision = await runScript(
			["scripts/provision-paymaster.ts", "--paymaster", ADDRESS],
			env,
		);
		assert.notEqual(provision.code, 0);
		assert.match(
			provision.output,
			/provision:paymaster takes ROLE_ADMIN_PRIVATE_KEY \(the role admin's key\)/,
		);
		for (const command of ["chain", "wallet"]) {
			const doctor = await runScript(["scripts/doctor.ts", command], env);
			assert.notEqual(doctor.code, 0);
			assert.match(doctor.output, /doctor: DEPLOYER_PRIVATE_KEY is set/);
			assert.match(doctor.output, /the doctor reads no signing key/);
		}
		const funding = await runScript(["scripts/funding.ts"], env);
		assert.notEqual(funding.code, 0);
		assert.match(
			funding.output,
			/contracts:funding takes CANONICAL_DEPLOYER_PRIVATE_KEY .* and ROLE_ADMIN_PRIVATE_KEY/,
		);
		assert.deepEqual(methods, []);
	});
});

test("the wizard and the launcher refuse the former key name, in the shell or in the operator file", async () => {
	const dir = mkdtempSync(join(tmpdir(), "giano-keys-"));
	try {
		await withStubRpc(async (url, methods) => {
			const profile = join(dir, "custom.json");
			const operator = join(dir, "operator.env");
			writeFileSync(
				profile,
				JSON.stringify({
					chainId: 31337,
					network: "testnet",
					name: "Former key name",
					rpcUrl: "https://example.test",
					rpcUrlEnv: "CUSTOM_TEST_RPC_URL",
					release: "v1",
					roleAdmin: ADDRESS,
					minDeployerBalanceEth: "0.05",
					paymaster: {
						defaultFeeWei: "0",
						postOpGasAllowance: 40000,
						penaltyBps: 1000,
					},
				}),
			);
			writeFileSync(operator, `DEPLOYER_PRIVATE_KEY=${KEY}\n`);
			const tools: [string, string[]][] = [
				["contracts:deploy", ["deploy/guided.ts"]],
				["contracts:funding", ["deploy/operations.ts", "funding"]],
				["contracts:provision", ["deploy/operations.ts", "provision"]],
				["contracts:doctor", ["deploy/operations.ts", "doctor"]],
				["contracts:timelock", ["deploy/operations.ts", "timelock"]],
			];
			for (const [tool, script] of tools) {
				const args = [...script, "--chain-config", profile, "--plan"];
				const expected = new RegExp(
					`DEPLOYER_PRIVATE_KEY is set, and it is no longer read: ${tool} takes CANONICAL_DEPLOYER_PRIVATE_KEY \\(the canonical deployer's key\\) and ROLE_ADMIN_PRIVATE_KEY \\(the role admin's key\\)`,
				);
				// In the shell.
				const shell = await runScript(args, {
					DEPLOYER_PRIVATE_KEY: KEY,
					CUSTOM_TEST_RPC_URL: url,
				});
				assert.notEqual(shell.code, 0, tool);
				assert.match(shell.output, expected);
				// In the operator file only: found once the file is loaded.
				const file = await runScript([...args, "--env-file", operator], {
					CUSTOM_TEST_RPC_URL: url,
				});
				assert.notEqual(file.code, 0, tool);
				assert.match(file.output, expected);
				assert.ok(!`${shell.output}${file.output}`.includes(KEY.slice(2, 20)));
			}
			assert.deepEqual(methods, []);
		});
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});
