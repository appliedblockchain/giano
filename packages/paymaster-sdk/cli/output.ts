/// <reference types="node" />
/** What the CLI prints: text for a person, or with `--json` one JSON document for a script. */
import { formatEther } from "viem";

let jsonMode = false;

/** `--json`: human text is dropped and {@link emit} prints instead. Set once, by `main`. */
export const setJsonMode = (value: boolean): void => {
	jsonMode = value;
};

export const isJsonMode = (): boolean => jsonMode;

export const out = (message = ""): void => {
	if (jsonMode) return;
	console.log(message);
};

export const emit = (value: unknown): void => {
	if (!jsonMode) return;
	console.log(
		JSON.stringify(
			value,
			(_key, item) => (typeof item === "bigint" ? item.toString() : item),
			2,
		),
	);
};

export const ok = (message: string): void =>
	out(`  \x1b[32m✓\x1b[0m ${message}`);
export const warn = (message: string): void =>
	out(`  \x1b[33m⚠\x1b[0m ${message}`);
export const bad = (message: string): void =>
	out(`  \x1b[31m✗\x1b[0m ${message}`);
export const bullet = (message: string): void => out(`  • ${message}`);
export const heading = (title: string): void => {
	out();
	out(`\x1b[1m${title}\x1b[0m`);
};

export const eth = (wei: bigint): string => `${formatEther(wei)} ETH`;
export const pad = (value: string, width: number): string =>
	value.padEnd(width);
