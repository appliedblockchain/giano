import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseTransaction } from "viem";
import { describe, it, vi } from "vitest";
import {
	ACME,
	ANVIL_ACCOUNT,
	type ChainOptions,
	GLOBEX,
	IMPLEMENTATION,
	PAYMASTER,
	startChain,
	TIMELOCK,
	WITHDRAW_ADDRESS,
} from "./rpc";
import { runCli } from "./run";

/**
 * `giano-paymaster`, run as its own process against a mock chain. These pin what an operator and a
 * script see: the text of every command, its `--json` output, what it sends, and its exit code.
 */

// Each run starts a process; a loaded CI runner takes seconds to do what a laptop does in 300 ms.
vi.setConfig({ testTimeout: 60_000 });

/** Anvil's first key: what the CLI signs with on chain 31337 when it is given none. */
const ANVIL_KEY =
	"0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const SALT = `0x${"ab".repeat(32)}`;
const NEW_TENANT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

type Run = {
	stdout: string;
	stderr: string;
	code: number | null;
	/** The RPC methods the command called, without repeats, sorted: reads run in parallel. */
	methods: string[];
	/** The transactions it sent, decoded. */
	sent: { to: unknown; data: unknown; value: unknown; nonce: unknown }[];
};

/**
 * "(in 3h 2m)" and a Safe batch's `createdAt` are this machine's clock; nothing else a command
 * prints is. The mock chain's head is in the year 2100, so the absolute times come from the chain.
 */
const steady = (text: string) =>
	text
		.replace(/\(in [0-9a-z ]+\)/g, "(in <time>)")
		.replace(/"createdAt": \d+/g, '"createdAt": 0');

async function cli(
	args: readonly string[],
	options: {
		chain?: ChainOptions;
		env?: Record<string, string>;
		/** False to leave out `--rpc` and `--paymaster`, for the environment fallbacks. */
		flags?: boolean;
	} = {},
): Promise<Run> {
	const chain = await startChain(options.chain);
	try {
		const env = Object.fromEntries(
			Object.entries(options.env ?? {}).map(([name, value]) => [
				name,
				value.replace("<rpc>", chain.url),
			]),
		);
		const result = await runCli(
			options.flags === false
				? args
				: [...args, "--rpc", chain.url, "--paymaster", PAYMASTER],
			env,
		);
		return {
			stdout: steady(result.stdout),
			stderr: steady(result.stderr).replaceAll(chain.url, "<rpc>"),
			code: result.code,
			methods: [
				...new Set(chain.requests.map((request) => request.method)),
			].sort(),
			sent: chain.sent.map((raw) => {
				const { to, data, value, nonce } = parseTransaction(raw);
				return { to, data, value, nonce };
			}),
		};
	} finally {
		await chain.close();
	}
}

describe.concurrent("giano-paymaster help", () => {
	it("prints the command list, the roles and the flags", async ({ expect }) => {
		const result = await runCli(["help"]);
		expect(result.code).toBe(0);
		expect(result.stderr).toBe("");
		expect(result.stdout).toMatchSnapshot();
	});

	it("is what a bare invocation runs, also after pnpm's leading --", async ({
		expect,
	}) => {
		const help = await runCli(["help"]);
		expect((await runCli([])).stdout).toBe(help.stdout);
		expect((await runCli(["--", "--", "help"])).stdout).toBe(help.stdout);
	});

	it("prints nothing with --json", async ({ expect }) => {
		expect(await runCli(["help", "--json"])).toEqual({
			stdout: "",
			stderr: "",
			code: 0,
		});
	});
});

describe.concurrent("giano-paymaster reads", () => {
	const reads: Record<string, string[]> = {
		status: ["status"],
		health: ["health"],
		"health with a timelock": ["health", "--timelock", TIMELOCK],
		"health with published delays": [
			"health",
			"--timelock",
			TIMELOCK,
			"--timelock-delays",
			"minDelay=5m,upgradeToAndCall=1h,grantRole=1h,revokeRole=1h,renounceRole=1h,setTenantWithdrawAddress=1h,setDefaultFee=1h,setTenantFee=2h",
		],
		tenants: ["tenants"],
		tenant: ["tenant", ACME],
		"tenant in deficit": ["tenant", GLOBEX, "--windows", "2"],
		signers: ["signers"],
		roles: ["roles"],
		"roles of an account": ["roles", ANVIL_ACCOUNT],
		stake: ["stake"],
		treasury: ["treasury"],
		history: ["history"],
		"history for a tenant": [
			"history",
			"--tenant",
			ACME,
			"--limit",
			"5",
			"--windows",
			"2",
		],
		"timelock status": ["timelock", "status", "--timelock", TIMELOCK],
		"timelock (status by default)": ["timelock", "--timelock", TIMELOCK],
		"timelock pending": ["timelock", "pending", "--timelock", TIMELOCK],
		"timelock pending --all": [
			"timelock",
			"pending",
			"--all",
			"--windows",
			"1",
			"--timelock",
			TIMELOCK,
		],
	};

	for (const [name, args] of Object.entries(reads)) {
		it(`${name}: prints the same text and sends nothing`, async ({
			expect,
		}) => {
			const result = await cli(args);
			expect(result.sent).toEqual([]);
			expect({
				code: result.code,
				stderr: result.stderr,
				methods: result.methods,
			}).toMatchSnapshot("outcome");
			expect(result.stdout).toMatchSnapshot("text");
		});

		it(`${name} --json: prints the same JSON and nothing else`, async ({
			expect,
		}) => {
			const result = await cli([...args, "--json"]);
			expect(result.sent).toEqual([]);
			expect({ code: result.code, stderr: result.stderr }).toMatchSnapshot(
				"outcome",
			);
			expect(result.stdout).toMatchSnapshot("json");
			// One JSON document, and nothing a script would have to strip.
			expect(() => JSON.parse(result.stdout)).not.toThrow();
		});
	}

	it("reads its endpoint, paymaster and timelock from the environment", async ({
		expect,
	}) => {
		const flagged = await cli(["timelock", "status", "--timelock", TIMELOCK]);
		const fromEnv = await cli(["timelock", "status"], {
			flags: false,
			env: {
				RPC_URL: "<rpc>",
				SPONSORSHIP_PAYMASTER_ADDRESS: PAYMASTER,
				GIANO_PAYMASTER_TIMELOCK: TIMELOCK,
			},
		});
		expect(fromEnv.code).toBe(0);
		expect(fromEnv.stdout).toBe(flagged.stdout);
	});

	it("reads the published delays from the environment", async ({ expect }) => {
		const delays = "minDelay=5m,upgradeToAndCall=1h";
		const flagged = await cli([
			"health",
			"--timelock",
			TIMELOCK,
			"--timelock-delays",
			delays,
		]);
		const fromEnv = await cli(["health", "--timelock", TIMELOCK], {
			env: { GIANO_PAYMASTER_TIMELOCK_DELAYS: delays },
		});
		expect({ code: fromEnv.code, text: fromEnv.stdout }).toEqual({
			code: flagged.code,
			text: flagged.stdout,
		});
		expect(flagged.stderr).toMatchSnapshot("stderr");
	});

	it("needs no key for a read on a chain that is not local", async ({
		expect,
	}) => {
		const result = await cli(["signers"], { chain: { chainId: 1 } });
		expect(result.code).toBe(0);
		expect(result.stdout).toMatchSnapshot();
	});
});

describe.concurrent("giano-paymaster proposals (--timelock)", () => {
	const proposals: Record<string, string[]> = {
		"set-fee <eth>": ["set-fee", "0.001"],
		"set-fee <tenant> <eth>": ["set-fee", ACME, "0.002"],
		"set-fee <tenant> --clear": ["set-fee", ACME, "--clear"],
		"set-withdraw-address": ["set-withdraw-address", ACME, WITHDRAW_ADDRESS],
		grant: ["grant", "pauser_role", WITHDRAW_ADDRESS],
		revoke: ["revoke", "PAUSER_ROLE", WITHDRAW_ADDRESS],
		upgrade: ["upgrade", IMPLEMENTATION],
		"upgrade --call": ["upgrade", IMPLEMENTATION, "--call", "0x1234"],
		"set-fee with a longer delay": ["set-fee", "0.001", "--delay", "2d"],
	};

	for (const [name, args] of Object.entries(proposals)) {
		it(`${name}: prints the proposal and sends nothing, with no key`, async ({
			expect,
		}) => {
			// Chain 1: not local, so there is no fallback key, and none is needed.
			const result = await cli(
				[...args, "--timelock", TIMELOCK, "--salt", SALT],
				{ chain: { chainId: 1 } },
			);
			expect(result.sent).toEqual([]);
			expect(result.methods).not.toContain("eth_sendRawTransaction");
			expect({ code: result.code, stderr: result.stderr }).toMatchSnapshot(
				"outcome",
			);
			expect(result.stdout).toMatchSnapshot("text");
		});

		it(`${name} --json: prints the proposal as JSON`, async ({ expect }) => {
			const result = await cli(
				[...args, "--timelock", TIMELOCK, "--salt", SALT, "--json"],
				{ chain: { chainId: 1 } },
			);
			expect(result.sent).toEqual([]);
			expect({ code: result.code, stderr: result.stderr }).toMatchSnapshot(
				"outcome",
			);
			expect(result.stdout).toMatchSnapshot("json");
		});
	}

	it("writes the Safe Transaction Builder batch with --safe-json", async ({
		expect,
	}) => {
		const directory = mkdtempSync(join(tmpdir(), "giano-paymaster-cli-"));
		const file = join(directory, "batch.json");
		try {
			const result = await cli([
				"set-fee",
				"0.001",
				"--timelock",
				TIMELOCK,
				"--salt",
				SALT,
				"--safe-json",
				file,
			]);
			expect(result.code).toBe(0);
			expect(result.stdout.replaceAll(file, "<file>")).toMatchSnapshot("text");
			expect(steady(readFileSync(file, "utf8"))).toMatchSnapshot("file");
		} finally {
			rmSync(directory, { recursive: true, force: true });
		}
	});

	it("proposes with a random salt when none is given", async ({ expect }) => {
		const first = await cli(["set-fee", "0.001", "--timelock", TIMELOCK]);
		const second = await cli(["set-fee", "0.001", "--timelock", TIMELOCK]);
		const id = (text: string) =>
			/Timelock proposal (0x[0-9a-f]{64})/.exec(text);
		expect(id(first.stdout)?.[1]).toBeDefined();
		expect(id(first.stdout)?.[1]).not.toBe(id(second.stdout)?.[1]);
	});
});

describe.concurrent("giano-paymaster writes", () => {
	const writes: Record<string, string[]> = {
		register: ["register", NEW_TENANT, WITHDRAW_ADDRESS, "newco"],
		fund: ["fund", ACME, "0.5"],
		withdraw: ["withdraw", ACME, "0.25", WITHDRAW_ADDRESS],
		enable: ["enable", GLOBEX],
		disable: ["disable", ACME],
		"add-signer": ["add-signer", WITHDRAW_ADDRESS],
		"remove-signer": ["remove-signer", WITHDRAW_ADDRESS],
		pause: ["pause"],
		unpause: ["unpause"],
		"set-post-op-gas": ["set-post-op-gas", "70000"],
		"set-penalty-bps": ["set-penalty-bps", "1500"],
		"stake <eth> <delay>": ["stake", "1", "86400"],
		"unlock-stake": ["unlock-stake"],
		"withdraw-stake": ["withdraw-stake", WITHDRAW_ADDRESS],
		"treasury <to> <eth>": ["treasury", WITHDRAW_ADDRESS, "0.001"],
	};

	for (const [name, args] of Object.entries(writes)) {
		it(`${name} --yes: sends one transaction and reports it`, async ({
			expect,
		}) => {
			const result = await cli([...args, "--yes"]);
			expect({ code: result.code, stderr: result.stderr }).toEqual({
				code: 0,
				stderr: "",
			});
			expect(result.sent).toHaveLength(1);
			expect(result.sent).toMatchSnapshot("sent");
			expect(result.stdout).toMatchSnapshot("text");
		});
	}

	it("pause --json: confirms without asking and prints the receipt as JSON", async ({
		expect,
	}) => {
		const result = await cli(["pause", "--json"]);
		expect(result.code).toBe(0);
		expect(result.sent).toHaveLength(1);
		expect(result.stdout).toMatchSnapshot();
	});

	const direct: Record<string, string[]> = {
		"set-fee <eth>": ["set-fee", "0.001"],
		"set-fee <tenant> <eth>": ["set-fee", ACME, "0.002"],
		"set-fee <tenant> --clear": ["set-fee", ACME, "--clear"],
		"set-withdraw-address": ["set-withdraw-address", ACME, WITHDRAW_ADDRESS],
		grant: ["grant", "PAUSER_ROLE", WITHDRAW_ADDRESS],
		revoke: ["revoke", "PAUSER_ROLE", WITHDRAW_ADDRESS],
	};

	for (const [name, args] of Object.entries(direct)) {
		it(`${name} --yes: sends directly where the key still holds the role`, async ({
			expect,
		}) => {
			const result = await cli([...args, "--yes"], {
				chain: { handedOff: false },
			});
			expect({ code: result.code, stderr: result.stderr }).toEqual({
				code: 0,
				stderr: "",
			});
			expect(result.sent).toMatchSnapshot("sent");
			expect(result.stdout).toMatchSnapshot("text");
		});
	}

	it("signs with --private-key, PAYMASTER_PRIVATE_KEY or DEPLOYER_PRIVATE_KEY alike", async ({
		expect,
	}) => {
		const local = await cli(["pause", "--yes"]);
		const flag = await cli(["pause", "--yes", "--private-key", ANVIL_KEY]);
		const paymasterKey = await cli(["pause", "--yes"], {
			env: { PAYMASTER_PRIVATE_KEY: ANVIL_KEY },
		});
		const deployerKey = await cli(["pause", "--yes"], {
			env: { DEPLOYER_PRIVATE_KEY: ANVIL_KEY },
		});
		for (const run of [flag, paymasterKey, deployerKey])
			expect({ text: run.stdout, sent: run.sent }).toEqual({
				text: local.stdout,
				sent: local.sent,
			});
	});

	it("warns before signing with a raw key on a chain that is not local", async ({
		expect,
	}) => {
		const result = await cli(["pause", "--yes", "--private-key", ANVIL_KEY], {
			chain: { chainId: 1 },
		});
		expect(result.code).toBe(0);
		expect(result.sent).toHaveLength(1);
		expect(result.stdout).toMatchSnapshot();
	});
});

describe.concurrent("giano-paymaster refusals", () => {
	const refusals: Record<
		string,
		{ args: string[]; chain?: ChainOptions; bare?: boolean }
	> = {
		"an unknown command": { args: ["nope"], bare: true },
		"a missing argument": { args: ["register", NEW_TENANT, "--yes"] },
		"an address that is not one": { args: ["add-signer", "0x1234", "--yes"] },
		"an amount that is not one": { args: ["fund", ACME, "lots", "--yes"] },
		"an unknown role": {
			args: ["grant", "OWNER", WITHDRAW_ADDRESS, "--timelock", TIMELOCK],
		},
		"a gas allowance that is not a whole number": {
			args: ["set-post-op-gas", "1.5", "--yes"],
		},
		"a penalty above the cap": { args: ["set-penalty-bps", "5001", "--yes"] },
		"an unstake delay of zero": { args: ["stake", "1", "0", "--yes"] },
		"set-fee with no argument": { args: ["set-fee", "--timelock", TIMELOCK] },
		"a tenant that is not registered": { args: ["tenant", NEW_TENANT] },
		"tenant with no id": { args: ["tenant"] },
		"a --windows that is not a count": {
			args: ["history", "--windows", "five"],
		},
		"a --timelock that is not an address": {
			args: ["status", "--timelock", "0x12"],
		},
		"a --salt that is not 32 bytes": {
			args: ["set-fee", "0.001", "--timelock", TIMELOCK, "--salt", "0x12"],
		},
		"a --call that is not calldata": {
			args: [
				"upgrade",
				IMPLEMENTATION,
				"--call",
				"0x123",
				"--timelock",
				TIMELOCK,
			],
		},
		"upgrade without a timelock": { args: ["upgrade", IMPLEMENTATION] },
		"a timelock command without a timelock": { args: ["timelock", "status"] },
		"an unknown timelock command": {
			args: ["timelock", "explode", "--timelock", TIMELOCK],
		},
		"timelock execute without an id": {
			args: ["timelock", "execute", "--timelock", TIMELOCK, "--yes"],
		},
		"timelock execute for an operation that is not in the blocks read": {
			args: ["timelock", "execute", SALT, "--timelock", TIMELOCK, "--yes"],
		},
		"a malformed --private-key": {
			args: ["pause", "--yes", "--private-key", "0x12"],
		},
		"a write with no terminal to confirm at and no --yes": { args: ["pause"] },
		"a write with no key on a chain that is not local": {
			args: ["pause", "--yes"],
			chain: { chainId: 1 },
		},
		"a timelocked write with no key and no timelock on a chain that is not local":
			{ args: ["set-fee", "0.001", "--yes"], chain: { chainId: 1 } },
		"a timelocked write the key has no role for": {
			args: ["set-fee", "0.001", "--yes"],
		},
		// Today `stake` and `treasury` are marked as writes whatever their arguments, so showing
		// either asks for a key on a chain that is not local (suspected defect D6). Pinned as it is.
		"stake with no arguments and no key on a chain that is not local": {
			args: ["stake"],
			chain: { chainId: 1 },
		},
		"treasury with no arguments and no key on a chain that is not local": {
			args: ["treasury"],
			chain: { chainId: 1 },
		},
	};

	for (const [name, { args, chain, bare }] of Object.entries(refusals)) {
		it(`refuses ${name} with exit code 1 and sends nothing`, async ({
			expect,
		}) => {
			const result = bare
				? { ...(await runCli(args)), sent: [] }
				: await cli(args, { chain });
			expect(result.code).toBe(1);
			expect(result.sent).toEqual([]);
			expect({
				stdout: result.stdout,
				stderr: result.stderr,
			}).toMatchSnapshot();
		});
	}

	it("prints nothing but the error with --json", async ({ expect }) => {
		const result = await cli(["tenant", NEW_TENANT, "--json"]);
		expect(result.code).toBe(1);
		expect(result.stdout).toBe("");
		expect(result.stderr).toMatchSnapshot();
	});

	it("takes a flag with no value as set, and ignores one it does not know", async ({
		expect,
	}) => {
		// The parser is lenient today: an unknown flag is accepted and unused.
		const plain = await cli(["signers"]);
		const extra = await cli(["signers", "--frobnicate", "--colour", "never"]);
		expect({ code: extra.code, text: extra.stdout }).toEqual({
			code: plain.code,
			text: plain.stdout,
		});
	});
});
