import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { type FlagTable, parseArgs } from "../../cli/args";
import { commands } from "../../cli/commands";
import {
	FORMER_ENV,
	flagTable,
	GLOBAL_FLAGS,
	PROPOSAL_FLAGS,
} from "../../cli/flags";

/** The flags a table of the parser knows, as typed. */
const names = (table: FlagTable) =>
	Object.keys(table).map((name) => `--${name}`);

describe("parseArgs", () => {
	const known: FlagTable = {
		rpc: "value",
		yes: "boolean",
		json: "boolean",
		clear: { former: "run `set-fee clear <tenant-id>`." },
	};

	it("keeps positionals and flags apart, wherever the flags are", () => {
		expect(
			parseArgs(["add", "--rpc", "http://node", "1", "--yes", "86400"], known),
		).toEqual({
			positional: ["add", "1", "86400"],
			flags: { rpc: "http://node", yes: "true" },
		});
	});

	it("gives a flag that takes no value none: the next word stays a positional", () => {
		expect(parseArgs(["--yes", "0.5", "--json", "x"], known)).toEqual({
			positional: ["0.5", "x"],
			flags: { yes: "true", json: "true" },
		});
	});

	it("refuses a flag that is not in the table, by name, with the caller's hint", () => {
		expect(() => parseArgs(["pause", "--yse"], known)).toThrow(
			"unknown flag --yse",
		);
		expect(() => parseArgs(["--yse"], known, " for `pause`.")).toThrow(
			"unknown flag --yse for `pause`.",
		);
		// a name every object has is not a flag
		expect(() => parseArgs(["--constructor"], known)).toThrow(
			"unknown flag --constructor",
		);
		expect(() => parseArgs(["--toString", "x"], known)).toThrow(
			"unknown flag --toString",
		);
	});

	it("refuses a value flag with no value, rather than read it as set", () => {
		expect(() => parseArgs(["--rpc"], known)).toThrow("--rpc needs a value");
		expect(() => parseArgs(["--rpc", "--yes"], known)).toThrow(
			"--rpc needs a value",
		);
	});

	it("says what replaced a flag that was removed", () => {
		expect(() => parseArgs(["set-fee", "x", "--clear"], known)).toThrow(
			"--clear is no longer a flag: run `set-fee clear <tenant-id>`.",
		);
	});

	it("takes its table from the caller: one program's flags are not another's", () => {
		const demo: FlagTable = { step: "value", list: "boolean" };
		expect(parseArgs(["--step", "tenants", "--list"], demo).flags).toEqual({
			step: "tenants",
			list: "true",
		});
		expect(() => parseArgs(["--yes"], demo)).toThrow("unknown flag --yes");
		expect(() => parseArgs(["--step", "tenants"], known)).toThrow(
			"unknown flag --step",
		);
	});
});

describe("the flag tables", () => {
	it("derive a flag's kind from how help prints it", () => {
		expect(flagTable(GLOBAL_FLAGS)).toEqual({
			rpc: "value",
			paymaster: "value",
			"private-key": "value",
			timelock: "value",
			"timelock-delays": "value",
			json: "boolean",
			yes: "boolean",
		});
		expect(flagTable(PROPOSAL_FLAGS)).toEqual({
			"safe-json": "value",
			salt: "value",
			delay: "value",
		});
	});

	it("name one environment variable per value, and none of the former ones", () => {
		const help = GLOBAL_FLAGS.map((flag) => flag.help).join("\n");
		const variables = help.match(/\b[A-Z][A-Z0-9_]{3,}\b/g);
		expect(variables).toEqual([
			"RPC_URL",
			"SPONSORSHIP_PAYMASTER_ADDRESS",
			"PAYMASTER_PRIVATE_KEY",
			"PAYMASTER_TIMELOCK",
			"PAYMASTER_TIMELOCK_DELAYS",
		]);
		expect(FORMER_ENV).toEqual({
			DEPLOYER_PRIVATE_KEY: "PAYMASTER_PRIVATE_KEY",
			GIANO_PAYMASTER_TIMELOCK: "PAYMASTER_TIMELOCK",
			GIANO_PAYMASTER_TIMELOCK_DELAYS: "PAYMASTER_TIMELOCK_DELAYS",
		});
		for (const former of Object.keys(FORMER_ENV))
			expect(variables).not.toContain(former);
	});

	it("accept, for each command, exactly the flags its usage line shows beside the global ones", () => {
		const global = names(flagTable(GLOBAL_FLAGS));
		for (const [name, command] of Object.entries(commands)) {
			const own = names(flagTable(command.flags ?? []));
			const shown = (command.usage.match(/--[a-z-]+/g) ?? []).filter(
				(flag) => !global.includes(flag),
			);
			expect([...new Set(shown)].sort(), `usage of ${name}`).toEqual(
				[...own].sort(),
			);
			// a removed flag is neither accepted nor shown
			for (const former of Object.keys(command.formerFlags ?? {})) {
				expect(own, name).not.toContain(`--${former}`);
				expect(command.usage, name).not.toContain(`--${former}`);
			}
		}
	});

	it("give no command a flag of its own that is also a global or a proposal flag", () => {
		const shared = names(flagTable(GLOBAL_FLAGS, PROPOSAL_FLAGS));
		for (const [name, command] of Object.entries(commands))
			for (const flag of names(flagTable(command.flags ?? [])))
				expect(shared, `${name} ${flag}`).not.toContain(flag);
	});

	it("mark as a write by subcommand every command that both reads and sends", () => {
		const writes = (name: string, positional: string[]) => {
			const { writes } = commands[name];
			return typeof writes === "function"
				? writes({ positional, flags: {} })
				: writes === true;
		};
		expect(writes("stake", ["show"])).toBe(false);
		expect(writes("stake", ["add", "1", "86400"])).toBe(true);
		expect(writes("treasury", ["show"])).toBe(false);
		expect(writes("treasury", ["withdraw", "0x", "1"])).toBe(true);
		expect(writes("timelock", ["status"])).toBe(false);
		expect(writes("timelock", ["execute", "0x"])).toBe(true);
		// the former forms are not writes: they are refused, and ask for no key first
		expect(writes("stake", ["0.5", "86400"])).toBe(false);
		expect(writes("stake", [])).toBe(false);
		expect(writes("treasury", [])).toBe(false);
	});
});

describe("the README", () => {
	const readme = readFileSync(resolve(__dirname, "../../README.md"), "utf8");
	/** The CLI's section, so a name elsewhere in the README does not pass for a documented one. */
	const section = readme.slice(
		readme.indexOf("## The management CLI"),
		readme.indexOf("## See also"),
	);

	it("lists every global flag with the environment variable help prints for it", () => {
		for (const { flag, help } of GLOBAL_FLAGS) {
			const row = section
				.split("\n")
				.find((line) => line.startsWith(`| \`${flag}\` |`));
			expect(row, `a row for ${flag}`).toBeDefined();
			const [variable] = help.match(/\b[A-Z][A-Z0-9_]{3,}\b/) ?? [];
			const documented = row?.split("|")[2].trim();
			expect(documented, flag).toBe(variable ? `\`${variable}\`` : "");
		}
		// and no row for a flag the CLI does not have
		const rows = section.match(/^\| `--[a-z-]+[^`]*` \|/gm) ?? [];
		expect(rows).toHaveLength(GLOBAL_FLAGS.length);
	});

	it("names each former environment variable only as one that is not read", () => {
		for (const [former, current] of Object.entries(FORMER_ENV)) {
			expect(section).toContain(`\`${former}\``);
			expect(section).toContain(`\`${current}\``);
			// never as a flag's fallback
			expect(section).not.toContain(`| \`${former}\` |`);
		}
	});

	it("shows only command forms the commands have", () => {
		const forms = (name: string) =>
			commands[name].usage
				.slice(name.length + 1)
				.split(" | ")
				.map((form) => `${name} ${form.replace(/ \[--.*$/, "")}`);
		for (const name of ["stake", "treasury", "set-fee"])
			for (const form of forms(name))
				expect(section, form).toContain(`\`${form}\``);
		for (const sub of ["status", "pending", "execute <id>"])
			expect(section).toContain(`\`timelock ${sub}\``);
	});
});
