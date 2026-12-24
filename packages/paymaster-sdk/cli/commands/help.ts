import { PAYMASTER_ROLE_NAMES, ROLE_DESCRIPTIONS } from "../../src/index";
import type { Command } from "../context";
import { FLAG_COLUMN, type Flag, GLOBAL_FLAGS, PROPOSAL_FLAGS } from "../flags";
import { out, pad } from "../output";

const flagLines = (flags: readonly Flag[]): void => {
	for (const { flag, help } of flags) out(`  ${pad(flag, FLAG_COLUMN)}${help}`);
};

/** `help`: every other command's usage and summary, then the roles and the flags. */
export const helpCommand = (commands: Record<string, Command>): Command => ({
	usage: "help",
	summary: "this list",
	run: async () => {
		out();
		out("\x1b[1mgiano-paymaster\x1b[0m — manage a Giano sponsorship paymaster");
		out();
		out(
			"  Reads need only --rpc. Writes need --private-key, and are sent with --yes or a yes at the",
		);
		out(
			"  prompt: --json does not confirm one. A flag that is not listed here is refused.",
		);
		out();
		out("\x1b[1mCommands\x1b[0m");
		const width = 48;
		for (const [name, command] of Object.entries(commands)) {
			if (name === "help") continue;
			// A usage string longer than the column gets its summary on the next line rather than
			// pushing the whole table out of alignment.
			if (command.usage.length >= width)
				out(`  ${command.usage}\n  ${" ".repeat(width)}${command.summary}`);
			else out(`  ${pad(command.usage, width)}${command.summary}`);
		}
		out();
		out("\x1b[1mRoles\x1b[0m");
		out(
			`  timelocked: ${PAYMASTER_ROLE_NAMES.filter((role) => ROLE_DESCRIPTIONS[role].timelocked).join(", ")}`,
		);
		out(
			`  immediate:  ${PAYMASTER_ROLE_NAMES.filter((role) => !ROLE_DESCRIPTIONS[role].timelocked).join(", ")}`,
		);
		out();
		out("\x1b[1mTimelocked commands\x1b[0m");
		out(
			"  set-fee, set-withdraw-address, grant, revoke and upgrade call functions only the timelock",
		);
		out(
			"  may call once a deployment is handed off. With --timelock they send nothing and print the",
		);
		out(
			"  proposal instead: operation id, delay, ETA and the schedule / execute / cancel calldata.",
		);
		flagLines(PROPOSAL_FLAGS);
		out();
		out("\x1b[1mGlobal flags\x1b[0m");
		flagLines(GLOBAL_FLAGS);
		out();
	},
});
