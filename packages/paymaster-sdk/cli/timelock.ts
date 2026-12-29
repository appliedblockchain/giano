/// <reference types="node" />
/** The timelock (G9): proposals instead of sends, and how an operation is printed. */
import { writeFileSync } from "node:fs";
import type { Hex } from "viem";
import {
	formatDuration,
	type GianoTimelockClient,
	MissingRoleError,
	PaymasterSdkError,
	type ProposeOptions,
	parseDuration,
	TIMELOCKED_OPERATIONS,
	type TimelockedFunctionName,
	type TimelockOperation,
	type TimelockProposalDraft,
	type WriteResult,
} from "../src/index";
import { isBytes32 } from "./args";
import { type Context, submit } from "./context";
import { TIMELOCK_ENV } from "./flags";
import { bullet, emit, heading, ok, out, pad } from "./output";

/** `--salt` and `--delay`, for reproducing or lengthening a proposal. */
export function proposeOptions(context: Context): ProposeOptions {
	const { salt, delay } = context.args.flags;
	if (salt !== undefined && !isBytes32(salt))
		throw new PaymasterSdkError(
			"--salt must be a 0x-prefixed 32-byte hex value",
		);
	return {
		salt: salt as Hex | undefined,
		delay: delay === undefined ? undefined : BigInt(parseDuration(delay)),
	};
}

export const when = (unixSeconds: number): string => {
	const seconds = unixSeconds - Math.floor(Date.now() / 1000);
	const at = new Date(unixSeconds * 1000).toISOString();
	if (seconds <= 0) return `${at} (passed)`;
	return `${at} (in ${formatDuration(seconds > 3600 ? Math.ceil(seconds / 60) * 60 : seconds)})`;
};

/**
 * Prints a timelock proposal and, with `--safe-json`, writes the Safe batch that schedules it.
 *
 * Sends nothing. The proposer is a Safe in production (R3), and a key in this process would be the
 * wrong signer for it even where it happens to hold PROPOSER_ROLE.
 */
export async function printProposal(
	context: Context,
	build: (timelock: GianoTimelockClient) => Promise<TimelockProposalDraft>,
): Promise<void> {
	const timelock = context.timelock;
	if (!timelock) throw new PaymasterSdkError("no --timelock given");
	const proposal = await build(timelock);
	const batch = timelock.safeBatch(proposal, "schedule");
	const file = context.args.flags["safe-json"];
	if (file && file !== "true") {
		writeFileSync(file, `${JSON.stringify(batch, null, 2)}\n`);
	}
	emit({ ...proposal, safeBatch: batch, safeJson: file });

	heading(`Timelock proposal ${proposal.id}`);
	bullet(`what       ${proposal.summary}`);
	bullet(`timelock   ${proposal.timelock} (chain ${proposal.chainId})`);
	bullet(
		`delay      ${formatDuration(proposal.delay)}${proposal.delay > proposal.requiredDelay ? ` (the timelock requires ${formatDuration(proposal.requiredDelay)})` : ""}`,
	);
	bullet(`ready      ${when(proposal.readyAtIfScheduledNow)} if scheduled now`);
	bullet(`salt       ${proposal.salt}`);
	out();
	out(`  1. A proposer (the Safe) sends to ${proposal.timelock}:`);
	out(`     ${proposal.schedule}`);
	out(`  2. Once ready, an executor sends to ${proposal.timelock}:`);
	out(`     ${proposal.execute}`);
	out(
		"     (or run `giano-paymaster timelock execute <id>` where executors are open)",
	);
	out("  To cancel while it is pending, a canceller sends:");
	out(`     ${proposal.cancel}`);
	out();
	if (file && file !== "true")
		ok(`Safe Transaction Builder batch (schedule) written to ${file}`);
	else bullet("pass --safe-json <file> for the Safe Transaction Builder batch");
	bullet("nothing was sent");
}

/**
 * Runs a timelocked command: the proposal with `--timelock`, otherwise a direct send — which works
 * only where the signer still holds the role, as on a devnet.
 *
 * The role is checked before the confirmation prompt, so an operator on a handed-off deployment is
 * told to use `--timelock` straight away rather than after confirming a send that cannot succeed.
 */
export async function timelocked(
	context: Context,
	functionName: TimelockedFunctionName,
	action: string,
	send: () => Promise<WriteResult>,
	propose: (
		timelock: GianoTimelockClient,
		options: ProposeOptions,
	) => Promise<TimelockProposalDraft>,
): Promise<void> {
	if (context.timelock)
		return printProposal(context, (timelock) =>
			propose(timelock, proposeOptions(context)),
		);

	const role = TIMELOCKED_OPERATIONS[functionName].role;
	const hint = `${functionName} is timelocked (${role}): pass --timelock <address> (or set ${TIMELOCK_ENV}) to print the proposal and Safe batch instead of sending.`;
	if (!(await context.paymaster.hasRole(role, context.account)))
		throw new PaymasterSdkError(
			`${context.account} does not hold ${role}, so it cannot ${action}. ${hint}`,
		);
	try {
		await submit(context, action, send);
	} catch (error) {
		if (error instanceof MissingRoleError && error.timelocked)
			throw new PaymasterSdkError(`${error.message}\n  ${hint}`, {
				cause: error,
			});
		throw error;
	}
}

export const requireTimelock = (context: Context): GianoTimelockClient => {
	if (!context.timelock)
		throw new PaymasterSdkError(
			`this needs the timelock's address: pass --timelock <address> or set ${TIMELOCK_ENV}`,
		);
	return context.timelock;
};

export function printOperation(operation: TimelockOperation): void {
	// Ready is the contract's word, measured against the chain's clock — which on a devnet can run
	// ahead of this machine's, so a ready operation is not described as "in 50s".
	const eta =
		operation.state === "ready" && operation.readyAt !== undefined
			? `executable since ${new Date(operation.readyAt * 1000).toISOString()}`
			: operation.readyAt !== undefined
				? when(operation.readyAt)
				: operation.state === "done"
					? `executed in block ${operation.executedBlock ?? "?"}`
					: operation.state === "cancelled"
						? `cancelled in block ${operation.cancelledBlock ?? "?"}`
						: "—";
	out(`  ${operation.id}`);
	out(
		`    ${pad(operation.state, 10)}${eta}${operation.delay !== undefined ? `  (delay ${formatDuration(operation.delay)})` : ""}`,
	);
	for (const call of operation.calls)
		out(
			`    • ${call.decoded?.summary ?? `call ${call.target} with ${call.data.slice(0, 10)}…`}`,
		);
	if (!operation.complete)
		out(
			"    scheduled before the blocks read — raise --windows to see its full scheduling",
		);
}
