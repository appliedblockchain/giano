/// <reference types="node" />
import type { Address, Hex } from "viem";
import { type GianoPaymasterClient, PaymasterSdkError } from "../src/index";
import { isAddressText, isBytes32, parseArgs } from "./args";
import { commands } from "./commands";
import { ANVIL_KEY, connect, paymasterAt, signerFor } from "./connect";
import type { Context } from "./context";
import { isJsonMode, setJsonMode, warn } from "./output";

export async function main(): Promise<void> {
	// `pnpm run <script> -- <args>` forwards a bare `--`, and the repo's root `paymaster` script
	// ends in one. Dropping leading separators means `pnpm paymaster status` and
	// `pnpm paymaster -- status` both work, rather than one of them reporting `unknown command "--"`.
	const argv = process.argv
		.slice(2)
		.filter(
			(token, index, all) =>
				!(
					token === "--" &&
					all.slice(0, index).every((earlier) => earlier === "--")
				),
		);
	const [name = "help", ...rest] = argv;
	const args = parseArgs(rest);
	setJsonMode(args.flags.json === "true");

	const command = commands[name];
	if (!command)
		throw new PaymasterSdkError(
			`unknown command "${name}". Run \`giano-paymaster help\`.`,
		);
	if (name === "help") return command.run({} as Context);

	const connection = await connect(args.flags.rpc);
	const { chainId, isLocal } = connection;

	const timelockAddress =
		args.flags.timelock ?? process.env.GIANO_PAYMASTER_TIMELOCK;
	if (timelockAddress && !isAddressText(timelockAddress))
		throw new PaymasterSdkError(
			`--timelock is not an address: ${timelockAddress}`,
		);
	// With a timelock, a timelocked command proposes rather than sends, so it needs no key at all.
	const writes =
		!(timelockAddress && command.timelocked) &&
		(typeof command.writes === "function"
			? command.writes(args)
			: command.writes === true);

	// The key is read here and turned into a signer by `signerFor`. The SDK is handed a wallet
	// client that can already sign and never sees the key itself.
	const rawKey =
		args.flags["private-key"] ??
		process.env.PAYMASTER_PRIVATE_KEY ??
		process.env.DEPLOYER_PRIVATE_KEY ??
		(isLocal ? ANVIL_KEY : undefined);

	let walletClient: GianoPaymasterClient["walletClient"];
	let account: Address = "0x0000000000000000000000000000000000000000";
	if (rawKey) {
		if (!isBytes32(rawKey))
			throw new PaymasterSdkError(
				"--private-key must be a 0x-prefixed 32-byte hex string",
			);
		const signer = signerFor(connection, rawKey as Hex);
		account = signer.address;
		walletClient = signer.walletClient;

		if (!isLocal && writes) {
			warn("signing with a raw private key on a non-local chain.");
			warn(
				"This CLI is a development tool: a key passed here is in your shell history and process",
			);
			warn(
				"list. Timelocked changes are proposed with --timelock, not signed here.",
			);
		}
	} else if (writes) {
		throw new PaymasterSdkError(
			`${name} sends a transaction, so it needs --private-key (or PAYMASTER_PRIVATE_KEY).` +
				(command.timelocked
					? " It is timelocked: pass --timelock <address> to print the proposal instead, which needs no key."
					: ""),
		);
	}

	const paymaster = await paymasterAt(
		connection,
		args.flags.paymaster,
		walletClient,
	);

	await command.run({
		paymaster,
		timelock: timelockAddress
			? paymaster.timelock(timelockAddress as Address)
			: undefined,
		account,
		chainId,
		isLocal,
		assumeYes: args.flags.yes === "true" || isJsonMode(),
		args,
	});
}
