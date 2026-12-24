/**
 * The flags of `giano-paymaster`: the ones every command takes and the ones the timelocked commands
 * add. One list, which `help` prints and the parser is built from, so a flag cannot be accepted
 * without being documented or documented without being accepted. A command's own flags (`--windows`,
 * `--limit`, `--tenant`, `--all`, `--call`) are in its `flags`, and in its usage line.
 */
import type { FlagTable } from "./args";

export type Flag = {
	/** The flag as typed. One that takes a value has its placeholder after a space. */
	flag: string;
	/** Its environment fallback and default, or what it does. */
	help: string;
};

/** The column the explanation starts at, after the two-space indent. */
export const FLAG_COLUMN = 26;

/** The variable the signing key is read from, and the only one. */
export const PRIVATE_KEY_ENV = "PAYMASTER_PRIVATE_KEY";
/** The paymaster's address. */
export const PAYMASTER_ENV = "SPONSORSHIP_PAYMASTER_ADDRESS";
/** The paymaster's GianoTimelock. giano-doctor reads the same name. */
export const TIMELOCK_ENV = "PAYMASTER_TIMELOCK";
/** The timelock's published delays. giano-doctor reads the same name. */
export const TIMELOCK_DELAYS_ENV = "PAYMASTER_TIMELOCK_DELAYS";

/**
 * Names that are no longer read, each with the one that replaced it. A value under one of them
 * stops the CLI: carrying on as if nothing were set would sign with another key, or check a
 * deployment without its timelock.
 */
export const FORMER_ENV: Readonly<Record<string, string>> = {
	DEPLOYER_PRIVATE_KEY: PRIVATE_KEY_ENV,
	GIANO_PAYMASTER_TIMELOCK: TIMELOCK_ENV,
	GIANO_PAYMASTER_TIMELOCK_DELAYS: TIMELOCK_DELAYS_ENV,
};

export const GLOBAL_FLAGS: readonly Flag[] = [
	{ flag: "--rpc <url>", help: "RPC_URL, default http://localhost:8545" },
	{
		flag: "--paymaster <0x..>",
		help: `${PAYMASTER_ENV}, else the contracts registry`,
	},
	{
		flag: "--private-key <0x..>",
		help: `${PRIVATE_KEY_ENV}, else anvil key 0 on chain 31337`,
	},
	{
		flag: "--timelock <0x..>",
		help: `${TIMELOCK_ENV}: the paymaster's GianoTimelock`,
	},
	{
		flag: "--timelock-delays <list>",
		help: `${TIMELOCK_DELAYS_ENV}: published delays for health, minDelay=5m,…`,
	},
	{
		flag: "--json",
		help: "machine-readable output; it does not confirm a write",
	},
	{
		flag: "--yes",
		help: "send without asking; needed where there is no terminal to ask at",
	},
];

/** With `--timelock`, on the commands that call a timelocked function. */
export const PROPOSAL_FLAGS: readonly Flag[] = [
	{
		flag: "--safe-json <file>",
		help: "also write the Safe Transaction Builder batch that schedules it",
	},
	{
		flag: "--salt <0x..>",
		help: "reproduce a proposal exactly (default: a random salt)",
	},
	{
		flag: "--delay <duration>",
		help: "schedule with a longer delay than required, e.g. 2d",
	},
];

/** On the commands that read logs, which cover one window of blocks per read. */
export const WINDOWS_FLAG: Flag = {
	flag: "--windows <n>",
	help: "how many windows of blocks to read back, default 5",
};

/** The parser's table for some lists of flags. */
export function flagTable(...lists: readonly (readonly Flag[])[]): FlagTable {
	const table: FlagTable = {};
	for (const { flag } of lists.flat()) {
		const [name, placeholder] = flag.split(" ");
		table[name.slice(2)] = placeholder === undefined ? "boolean" : "value";
	}
	return table;
}
