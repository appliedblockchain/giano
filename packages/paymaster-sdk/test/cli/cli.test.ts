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
		stake: ["stake", "show"],
		treasury: ["treasury", "show"],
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
				PAYMASTER_TIMELOCK: TIMELOCK,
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
			env: { PAYMASTER_TIMELOCK_DELAYS: delays },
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

	// These two were marked as writes whatever their arguments, so showing either asked for a key
	// on a chain that is not local. A subcommand now says which it is.
	for (const [name, args] of [
		["stake show", ["stake", "show"]],
		["treasury show", ["treasury", "show"]],
	] as const) {
		it(`${name} needs no key on a chain that is not local, and prints what it prints locally`, async ({
			expect,
		}) => {
			const local = await cli(args);
			const remote = await cli(args, { chain: { chainId: 1 } });
			expect(remote.sent).toEqual([]);
			expect({ code: remote.code, stderr: remote.stderr }).toEqual({
				code: 0,
				stderr: "",
			});
			expect(remote.stdout).toBe(local.stdout);
		});
	}
});

describe.concurrent("giano-paymaster proposals (--timelock)", () => {
	const proposals: Record<string, string[]> = {
		"set-fee default <eth>": ["set-fee", "default", "0.001"],
		"set-fee tenant <tenant> <eth>": ["set-fee", "tenant", ACME, "0.002"],
		"set-fee clear <tenant>": ["set-fee", "clear", ACME],
		"set-withdraw-address": ["set-withdraw-address", ACME, WITHDRAW_ADDRESS],
		grant: ["grant", "pauser_role", WITHDRAW_ADDRESS],
		revoke: ["revoke", "PAUSER_ROLE", WITHDRAW_ADDRESS],
		upgrade: ["upgrade", IMPLEMENTATION],
		"upgrade --call": ["upgrade", IMPLEMENTATION, "--call", "0x1234"],
		"set-fee with a longer delay": [
			"set-fee",
			"default",
			"0.001",
			"--delay",
			"2d",
		],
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
				"default",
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
		const first = await cli([
			"set-fee",
			"default",
			"0.001",
			"--timelock",
			TIMELOCK,
		]);
		const second = await cli([
			"set-fee",
			"default",
			"0.001",
			"--timelock",
			TIMELOCK,
		]);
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
		"stake add <eth> <delay>": ["stake", "add", "1", "86400"],
		"unlock-stake": ["unlock-stake"],
		"withdraw-stake": ["withdraw-stake", WITHDRAW_ADDRESS],
		"treasury withdraw <to> <eth>": [
			"treasury",
			"withdraw",
			WITHDRAW_ADDRESS,
			"0.001",
		],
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

	it("pause --json --yes: sends, and prints the receipt as JSON", async ({
		expect,
	}) => {
		const result = await cli(["pause", "--json", "--yes"]);
		expect(result.code).toBe(0);
		expect(result.sent).toHaveLength(1);
		expect(result.stdout).toMatchSnapshot();
	});

	it("pause --json without --yes: sends nothing and says --yes is needed", async ({
		expect,
	}) => {
		const result = await cli(["pause", "--json"]);
		expect(result.code).toBe(1);
		expect(result.sent).toEqual([]);
		expect(result.methods).not.toContain("eth_sendRawTransaction");
		expect(result.stdout).toBe("");
		expect(result.stderr).toContain("--yes");
		expect(result.stderr).toMatchSnapshot();
	});

	it("does not take the word after --yes for its value", async ({ expect }) => {
		// A flag that takes no value used to swallow the next word, here the subcommand's amount.
		const plain = await cli(["stake", "add", "1", "86400", "--yes"]);
		const first = await cli(["stake", "add", "--yes", "1", "86400"]);
		expect(first.code).toBe(0);
		expect(first.sent).toHaveLength(1);
		expect({ text: first.stdout, sent: first.sent }).toEqual({
			text: plain.stdout,
			sent: plain.sent,
		});
	});

	const direct: Record<string, string[]> = {
		"set-fee default <eth>": ["set-fee", "default", "0.001"],
		"set-fee tenant <tenant> <eth>": ["set-fee", "tenant", ACME, "0.002"],
		"set-fee clear <tenant>": ["set-fee", "clear", ACME],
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

	it("signs with --private-key or PAYMASTER_PRIVATE_KEY alike", async ({
		expect,
	}) => {
		const local = await cli(["pause", "--yes"]);
		const flag = await cli(["pause", "--yes", "--private-key", ANVIL_KEY]);
		const paymasterKey = await cli(["pause", "--yes"], {
			env: { PAYMASTER_PRIVATE_KEY: ANVIL_KEY },
		});
		for (const run of [flag, paymasterKey])
			expect({ text: run.stdout, sent: run.sent }).toEqual({
				text: local.stdout,
				sent: local.sent,
			});
	});

	it("signs with PAYMASTER_PRIVATE_KEY on a chain that is not local", async ({
		expect,
	}) => {
		const result = await cli(["pause", "--yes"], {
			chain: { chainId: 1 },
			env: { PAYMASTER_PRIVATE_KEY: ANVIL_KEY },
		});
		expect(result.code).toBe(0);
		expect(result.sent).toHaveLength(1);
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
		{
			args: string[];
			chain?: ChainOptions;
			env?: Record<string, string>;
			bare?: boolean;
			/** The refusal comes before any request: the chain hears nothing. */
			silent?: boolean;
		}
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
		"an unstake delay of zero": { args: ["stake", "add", "1", "0", "--yes"] },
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
			args: [
				"set-fee",
				"default",
				"0.001",
				"--timelock",
				TIMELOCK,
				"--salt",
				"0x12",
			],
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
			{ args: ["set-fee", "default", "0.001", "--yes"], chain: { chainId: 1 } },
		"a timelocked write the key has no role for": {
			args: ["set-fee", "default", "0.001", "--yes"],
		},
		// The forms that read or wrote by how many arguments they had: each names what replaced it.
		"the former `stake` (now `stake show`)": { args: ["stake"] },
		"the former `stake <eth> <delay>` (now `stake add`)": {
			args: ["stake", "0.5", "86400", "--yes"],
		},
		"the former `treasury` (now `treasury show`)": { args: ["treasury"] },
		"the former `treasury <to> <eth>` (now `treasury withdraw`)": {
			args: ["treasury", WITHDRAW_ADDRESS, "0.001", "--yes"],
		},
		"the former `set-fee <eth>` (now `set-fee default`)": {
			args: ["set-fee", "0.001", "--timelock", TIMELOCK],
		},
		"the former `set-fee <tenant> <eth>` (now `set-fee tenant`)": {
			args: ["set-fee", ACME, "0.002", "--timelock", TIMELOCK],
		},
		"the former `set-fee <tenant> --clear` (now `set-fee clear`)": {
			args: ["set-fee", ACME, "--clear", "--timelock", TIMELOCK],
			silent: true,
		},
		"set-fee tenant with no fee": {
			args: ["set-fee", "tenant", ACME, "--timelock", TIMELOCK],
		},
		"set-fee clear with no tenant": {
			args: ["set-fee", "clear", "--timelock", TIMELOCK],
		},
		"stake add with no amount": { args: ["stake", "add", "--yes"] },
		"treasury withdraw with no key on a chain that is not local": {
			args: ["treasury", "withdraw", WITHDRAW_ADDRESS, "0.001", "--yes"],
			chain: { chainId: 1 },
		},
		"stake add with no key on a chain that is not local": {
			args: ["stake", "add", "1", "86400", "--yes"],
			chain: { chainId: 1 },
		},
		// Flags: one the command does not define is refused by name, before any request.
		"a mistyped --yes on a write": { args: ["pause", "--yse"], silent: true },
		"a flag no command defines": {
			args: ["signers", "--frobnicate", "--colour", "never"],
			silent: true,
		},
		"a flag of another command": {
			args: ["pause", "--windows", "3", "--yes"],
			silent: true,
		},
		"a proposal flag on a command that is not timelocked": {
			args: ["pause", "--salt", SALT, "--yes"],
			silent: true,
		},
		"a flag that needs a value and has none": {
			args: ["history", "--windows"],
			silent: true,
		},
		"a flag that needs a value and is followed by another flag": {
			args: ["status", "--timelock", "--json"],
			silent: true,
		},
		// Environment names that are no longer read stop the CLI, each naming its replacement.
		"DEPLOYER_PRIVATE_KEY set, on a write": {
			args: ["pause", "--yes"],
			env: { DEPLOYER_PRIVATE_KEY: ANVIL_KEY },
			silent: true,
		},
		"DEPLOYER_PRIVATE_KEY set, on a read": {
			args: ["status"],
			env: { DEPLOYER_PRIVATE_KEY: ANVIL_KEY },
			silent: true,
		},
		"DEPLOYER_PRIVATE_KEY set beside PAYMASTER_PRIVATE_KEY": {
			args: ["pause", "--yes"],
			env: {
				DEPLOYER_PRIVATE_KEY: ANVIL_KEY,
				PAYMASTER_PRIVATE_KEY: ANVIL_KEY,
			},
			silent: true,
		},
		"GIANO_PAYMASTER_TIMELOCK set": {
			args: ["health"],
			env: { GIANO_PAYMASTER_TIMELOCK: TIMELOCK },
			silent: true,
		},
		"GIANO_PAYMASTER_TIMELOCK_DELAYS set": {
			args: ["health", "--timelock", TIMELOCK],
			env: { GIANO_PAYMASTER_TIMELOCK_DELAYS: "minDelay=5m" },
			silent: true,
		},
	};

	for (const [name, { args, chain, env, bare, silent }] of Object.entries(
		refusals,
	)) {
		it(`refuses ${name} with exit code 1 and sends nothing`, async ({
			expect,
		}) => {
			const result = bare
				? { ...(await runCli(args)), sent: [], methods: [] }
				: await cli(args, { chain, env });
			expect(result.code).toBe(1);
			expect(result.sent).toEqual([]);
			if (silent) expect(result.methods).toEqual([]);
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

	it("names the flag it refuses, the former name it refuses and what replaces each", async ({
		expect,
	}) => {
		const stderr = async (
			args: string[],
			env: Record<string, string> = {},
		): Promise<string> => (await cli(args, { env })).stderr;
		expect(await stderr(["pause", "--yse"])).toContain("--yse");
		expect(await stderr(["stake", "0.5", "86400"])).toContain("stake add");
		expect(await stderr(["stake"])).toContain("stake show");
		expect(await stderr(["treasury"])).toContain("treasury show");
		expect(await stderr(["treasury", WITHDRAW_ADDRESS, "1"])).toContain(
			"treasury withdraw",
		);
		expect(await stderr(["set-fee", "0.001"])).toContain("set-fee default");
		expect(await stderr(["set-fee", ACME, "0.002"])).toContain(
			"set-fee tenant",
		);
		expect(await stderr(["set-fee", ACME, "--clear"])).toContain(
			"set-fee clear",
		);
		expect(
			await stderr(["status"], { DEPLOYER_PRIVATE_KEY: ANVIL_KEY }),
		).toContain("PAYMASTER_PRIVATE_KEY");
		expect(
			await stderr(["status"], { GIANO_PAYMASTER_TIMELOCK: TIMELOCK }),
		).toContain("PAYMASTER_TIMELOCK");
	});

	it("still prints help when a former environment name is set", async ({
		expect,
	}) => {
		const help = await runCli(["help"]);
		const withFormer = await runCli(["help"], {
			DEPLOYER_PRIVATE_KEY: ANVIL_KEY,
		});
		expect(withFormer).toEqual(help);
	});
});

describe.concurrent("the walkthrough (demo/cli.ts) keeps its own flags", () => {
	const demo = (args: readonly string[], env: Record<string, string> = {}) =>
		runCli(args, env, "demo/cli.ts");

	it("parses every flag it defines, which the operator CLI does not have", async ({
		expect,
	}) => {
		// --list answers before anything is connected, so no chain is needed to see the flags parse.
		const result = await demo([
			"--list",
			"--step",
			"tenants",
			"--write",
			"--read-only",
			"--rpc",
			"http://127.0.0.1:1",
			"--paymaster",
			PAYMASTER,
			"--private-key",
			ANVIL_KEY,
		]);
		expect({ code: result.code, stderr: result.stderr }).toEqual({
			code: 0,
			stderr: "",
		});
		expect(result.stdout).toContain("Steps:");
		expect(result.stdout).toContain("tenants");
		// after pnpm's leading --, as `pnpm paymaster:demo -- --list` passes it
		expect((await demo(["--", "--list"])).stdout).toBe(result.stdout);
	});

	it("does not take the word after a flag with no value for its value", async ({
		expect,
	}) => {
		// `--list tenants` used to read as list=tenants; a boolean flag takes nothing.
		const result = await demo(["--list", "tenants"]);
		expect(result.code).toBe(0);
		expect(result.stdout).toContain("Steps:");
	});

	it("refuses a flag it does not define, the operator CLI's included", async ({
		expect,
	}) => {
		for (const flag of ["--yes", "--json", "--timelock", "--frobnicate"]) {
			const result = await demo(["--list", flag]);
			expect(result.code).toBe(1);
			expect(result.stdout).toBe("");
			expect(result.stderr).toContain(`unknown flag ${flag}`);
		}
	});

	it("stops on the former key name, naming PAYMASTER_PRIVATE_KEY", async ({
		expect,
	}) => {
		const result = await demo(["--rpc", "http://127.0.0.1:1"], {
			DEPLOYER_PRIVATE_KEY: ANVIL_KEY,
		});
		expect(result.code).toBe(1);
		expect(result.stderr).toContain("DEPLOYER_PRIVATE_KEY");
		expect(result.stderr).toContain("PAYMASTER_PRIVATE_KEY");
	});
});
