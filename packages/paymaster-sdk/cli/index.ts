#!/usr/bin/env node
/// <reference types="node" />
/**
 * giano-paymaster — a management CLI for the Giano sponsorship paymaster.
 *
 * Every command is a thin wrapper over `GianoPaymasterClient`, so the CLI and any other client
 * behave identically: same reads, same preflight simulation, same translated refusals.
 *
 * Signing is by raw EOA private key, which is a development affordance and is treated as one. A
 * key on the command line lands in shell history and in the process table, so outside a local
 * devnet the CLI warns before it signs, and every state-changing command asks for confirmation
 * unless `--yes` is passed.
 *
 * Production role holders for the timelocked functions (G9: fees, withdrawal addresses, role
 * changes, upgrades) are a timelock whose proposer is a Safe, and neither is driven by a key here.
 * With `--timelock <address>` those commands send nothing: they print the timelock proposal — its
 * operation id, the delay the timelock demands, when it would be ready, and the schedule / execute /
 * cancel calldata — and with `--safe-json <file>` write the Safe Transaction Builder batch that
 * schedules it. `timelock status`, `timelock pending` and `timelock execute <id>` read the delays,
 * list operations with their ETA, and execute a ready one where executors are open.
 *
 * Usage:
 *   giano-paymaster <command> [args] [flags]
 *   pnpm --filter @appliedblockchain/giano-paymaster-sdk cli -- <command> [args] [flags]
 *
 * The global flags, each with an environment fallback, are listed once, in `flags.ts`, which is
 * what `giano-paymaster help` prints with the command list and what the parser accepts: a flag that
 * is not listed is refused. A write is sent with `--yes` or a yes at the prompt; `--json` does not
 * confirm one.
 *
 * This file is the entry point and nothing else: `main.ts` picks the command and builds its
 * context, `connect.ts` (shared with `demo/cli.ts`) connects, `commands/` holds the commands.
 */
import { main } from "./main";

main().catch((error: unknown) => {
	console.error(`\n\x1b[31m✗\x1b[0m ${(error as Error).message}\n`);
	process.exit(1);
});
