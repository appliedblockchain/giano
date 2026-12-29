import { createInterface } from "node:readline/promises";
import type { Address } from "viem";
import {
	type GianoPaymasterClient,
	type GianoTimelockClient,
	PaymasterSdkError,
	type WriteResult,
} from "../src/index";
import type { Args } from "./args";
import { emit, ok, out } from "./output";

export type Context = {
	paymaster: GianoPaymasterClient;
	/** Set by `--timelock` / GIANO_PAYMASTER_TIMELOCK. Timelocked commands then propose, not send. */
	timelock?: GianoTimelockClient;
	/** The signer, or the zero address when no key was supplied (reads and proposals). */
	account: Address;
	chainId: number;
	isLocal: boolean;
	assumeYes: boolean;
	args: Args;
};

export type Command = {
	usage: string;
	summary: string;
	/**
	 * True when the command sends a transaction; those require a signer and a confirmation. A
	 * function for a command whose subcommands differ (`timelock status` reads, `timelock execute`
	 * sends).
	 */
	writes?: boolean | ((args: Args) => boolean);
	/**
	 * True for commands that call a timelocked paymaster function (G9). With `--timelock` they send
	 * nothing and so need no key; they print the proposal instead.
	 */
	timelocked?: boolean;
	run: (context: Context) => Promise<void>;
};

/**
 * Confirms a state-changing command.
 *
 * Deliberately not skippable by a flag alone on a non-local chain without the operator seeing what
 * they are about to do: the prompt prints the chain, the paymaster and the signing account, which
 * is exactly the set of things people get wrong when they have several terminals open.
 */
export async function confirm(
	context: Context,
	action: string,
): Promise<boolean> {
	if (context.assumeYes) return true;
	if (!process.stdin.isTTY) {
		throw new PaymasterSdkError(
			`refusing to ${action} without a terminal to confirm at. Pass --yes if this is scripted.`,
		);
	}

	const rl = createInterface({ input: process.stdin, output: process.stdout });
	try {
		out();
		out(`  About to ${action}`);
		out(
			`    chain     ${context.chainId}${context.isLocal ? " (local devnet)" : ""}`,
		);
		out(`    paymaster ${context.paymaster.address}`);
		if (context.timelock) out(`    timelock  ${context.timelock.address}`);
		out(`    signer    ${context.account}`);
		const answer = await rl.question("  Proceed? [y/N] ");
		return (
			answer.trim().toLowerCase() === "y" ||
			answer.trim().toLowerCase() === "yes"
		);
	} finally {
		rl.close();
	}
}

/** Runs a write, printing the hash as soon as it exists and then waiting for the receipt. */
export async function submit(
	context: Context,
	action: string,
	send: () => Promise<WriteResult>,
): Promise<void> {
	if (!(await confirm(context, action))) {
		out("  cancelled");
		return;
	}
	const result = await send();
	out(`  submitted ${result.hash}`);
	const receipt = await result.wait();
	ok(
		`${action} — confirmed in block ${receipt.blockNumber} (${receipt.status})`,
	);
	emit({
		action,
		hash: result.hash,
		blockNumber: receipt.blockNumber,
		status: receipt.status,
	});
}
