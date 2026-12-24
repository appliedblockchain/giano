import type { Command } from "../context";
import { fundsCommands } from "./funds";
import { helpCommand } from "./help";
import { historyCommands } from "./history";
import { overviewCommands } from "./overview";
import { parametersCommands } from "./parameters";
import { rolesCommands } from "./roles";
import { signersCommands } from "./signers";
import { tenantsCommands } from "./tenants";
import { timelockCommands } from "./timelock";

/**
 * Every command, by name. The order is the order `help` lists them in, so a new command goes
 * where it should be read, not at the end.
 */
export const commands: Record<string, Command> = {
	...overviewCommands,
	...tenantsCommands,
	...signersCommands,
	...rolesCommands,
	...timelockCommands,
	...parametersCommands,
	...fundsCommands,
	...historyCommands,
};
commands.help = helpCommand(commands);
