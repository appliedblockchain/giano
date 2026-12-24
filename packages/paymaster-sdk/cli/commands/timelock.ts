/// <reference types="node" />
/** `upgrade`, which is only ever a proposal, and the timelock's own status and operations. */
import type { Hex } from "viem";
import { formatDuration, PaymasterSdkError } from "../../src/index";
import { count, isBytes32, requireAddress } from "../args";
import { type Command, submit } from "../context";
import { WINDOWS_FLAG } from "../flags";
import { bullet, emit, heading, ok, pad, warn } from "../output";
import {
	printOperation,
	printProposal,
	proposeOptions,
	requireTimelock,
} from "../timelock";

export const timelockCommands: Record<string, Command> = {
	upgrade: {
		usage: "upgrade <implementation> [--call <0x..>] --timelock <0x..>",
		summary:
			"propose upgrading the paymaster (UPGRADER_ROLE, timelocked; proposal only)",
		timelocked: true,
		flags: [{ flag: "--call <0x..>", help: "calldata the upgrade runs" }],
		// Deploying the implementation and a key-held upgrade are the deploy CLI's job
		// (`deploy:cli upgrade`); this is only the proposal, so it sends nothing either way.
		run: async (context) => {
			const implementation = requireAddress(context, 0, "implementation");
			const call = context.args.flags.call;
			if (call !== undefined && !/^0x([0-9a-fA-F]{2})*$/.test(call))
				throw new PaymasterSdkError("--call must be 0x-prefixed calldata");
			requireTimelock(context);
			await printProposal(context, (timelock) =>
				timelock.proposeUpgrade(
					implementation,
					(call ?? "0x") as Hex,
					proposeOptions(context),
				),
			);
		},
	},

	timelock: {
		usage: "timelock status | pending [--all] [--windows <n>] | execute <id>",
		summary:
			"the timelock's delays, its operations with their ETA, or execute a ready one",
		flags: [
			{ flag: "--all", help: "with pending: done and cancelled ones too" },
			WINDOWS_FLAG,
		],
		writes: (args) => args.positional[0] === "execute",
		run: async (context) => {
			const timelock = requireTimelock(context);
			const [sub = "status", id] = context.args.positional;

			if (sub === "status") {
				const config = await timelock.getConfig();
				emit(config);
				heading(`Timelock ${config.address} (chain ${config.chainId})`);
				bullet(`paymaster        ${config.paymaster}`);
				bullet(`minimum delay    ${formatDuration(config.minDelay)}`);
				bullet(
					`executors        ${config.executorsOpen ? "open — anyone may execute a ready operation" : "restricted to EXECUTOR_ROLE holders"}`,
				);
				heading("Delays");
				for (const entry of config.functions) {
					bullet(
						`${pad(entry.functionName, 26)}${pad(formatDuration(entry.effectiveDelay), 8)}${pad(entry.role, 29)}${entry.functionDelay === 0n ? "(no delay of its own: the minimum)" : ""}`,
					);
				}
				heading("Roles held");
				for (const [role, held] of Object.entries(config.holdsRole)) {
					if (held) ok(`${role} held by the timelock`);
					else
						warn(
							`${role} NOT held by the timelock — its functions are still sent from a key`,
						);
				}
				return;
			}

			if (sub === "pending") {
				const windows = count(context.args.flags.windows, 5, "--windows");
				const all = context.args.flags.all === "true";
				const page = await timelock.getOperations({ windows });
				const shown = page.operations.filter(
					(operation) =>
						all || operation.state === "waiting" || operation.state === "ready",
				);
				emit({ ...page, operations: shown });
				heading(
					`Timelock operations in blocks ${page.fromBlock}–${page.toBlock} (${shown.length}${all ? "" : " pending"})`,
				);
				if (shown.length === 0)
					bullet(
						all
							? "none in these blocks"
							: "nothing waiting or ready — pass --all for done and cancelled ones",
					);
				for (const operation of shown) printOperation(operation);
				if (page.older)
					bullet(
						`operations scheduled before block ${page.fromBlock} are not shown — raise --windows to reach them`,
					);
				return;
			}

			if (sub === "execute") {
				if (!id || !isBytes32(id))
					throw new PaymasterSdkError(
						"missing <id>: the operation id, as `timelock pending` prints it",
					);
				const windows = count(context.args.flags.windows, 5, "--windows");
				const operation = await timelock.findOperation(id as Hex, { windows });
				if (!operation)
					throw new PaymasterSdkError(
						`operation ${id} is not in the last ${windows} window(s) of blocks — raise --windows`,
					);
				printOperation(operation);
				await submit(context, `execute timelock operation ${id}`, () =>
					timelock.executeOperation(operation),
				);
				return;
			}

			throw new PaymasterSdkError(
				`unknown timelock command "${sub}": status, pending or execute`,
			);
		},
	},
};
