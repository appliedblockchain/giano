/**
 * The flags every command takes, and the ones the timelocked commands add: the one list `help`
 * prints. A command's own flags (`--windows`, `--limit`, `--tenant`, `--all`, `--clear`, `--call`)
 * are in its usage line.
 */

export type Flag = {
	/** The flag as typed, with its value's placeholder. */
	flag: string;
	/** Its environment fallback and default, or what it does. */
	help: string;
};

/** The column the explanation starts at, after the two-space indent. */
export const FLAG_COLUMN = 22;

export const GLOBAL_FLAGS: readonly Flag[] = [
	{ flag: "--rpc <url>", help: "RPC_URL, default http://localhost:8545" },
	{
		flag: "--paymaster <0x..>",
		help: "SPONSORSHIP_PAYMASTER_ADDRESS, else the contracts registry",
	},
	{
		flag: "--private-key <0x..>",
		help: "PAYMASTER_PRIVATE_KEY, else anvil key 0 on chain 31337",
	},
	{
		flag: "--timelock <0x..>",
		help: "GIANO_PAYMASTER_TIMELOCK: the paymaster's GianoTimelock",
	},
	{
		flag: "--timelock-delays",
		help: "GIANO_PAYMASTER_TIMELOCK_DELAYS: published delays for health, minDelay=5m,…",
	},
	{ flag: "--json", help: "machine-readable output" },
	{ flag: "--yes", help: "skip the confirmation prompt" },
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
