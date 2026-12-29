/** Arguments: the parser, and the checks each command makes on what it was given. */
import { type Address, isAddress, parseEther } from "viem";
import {
	PAYMASTER_ROLE_NAMES,
	type PaymasterRoleName,
	PaymasterSdkError,
} from "../src/index";
import type { Context } from "./context";

/**
 * 40 hex digits after `0x`, in any case: viem's check without the checksum, which is what the
 * hand-written pattern here accepted.
 */
export const isAddressText = (value: string): boolean =>
	isAddress(value, { strict: false });

/** A 0x-prefixed 32-byte value: a private key, a salt, an operation id. */
export const isBytes32 = (value: string): boolean =>
	/^0x[0-9a-fA-F]{64}$/.test(value);

export type Args = {
	positional: string[];
	flags: Record<string, string>;
};

/**
 * The flags one program, or one command of it, defines, by name without the `--`. A `value` flag
 * takes the next token, a `boolean` flag takes none, and a `former` flag is one that was removed:
 * its text says what replaces it.
 */
export type FlagTable = Record<
	string,
	"value" | "boolean" | { former: string }
>;

/**
 * Splits `argv` into positionals and flags. The caller says which flags exist, so the operator CLI
 * and the walkthrough each keep their own: a flag that is not in `known` is refused by name, where
 * it used to be accepted and ignored, so a mistyped `--yse` cannot pass for no flag at all.
 *
 * A boolean flag reads as `"true"` and never takes the token after it: `--yes 0.5` leaves `0.5` a
 * positional.
 */
export function parseArgs(
	argv: readonly string[],
	known: FlagTable,
	/** Appended to the refusal of an unknown flag: where to look the flags up. */
	hint = "",
): Args {
	const positional: string[] = [];
	const flags: Record<string, string> = {};

	for (let i = 0; i < argv.length; i++) {
		const token = argv[i];
		if (!token.startsWith("--")) {
			positional.push(token);
			continue;
		}
		const name = token.slice(2);
		const kind = Object.hasOwn(known, name) ? known[name] : undefined;
		if (kind === undefined)
			throw new PaymasterSdkError(`unknown flag ${token}${hint}`);
		if (typeof kind === "object")
			throw new PaymasterSdkError(
				`${token} is no longer a flag: ${kind.former}`,
			);
		if (kind === "boolean") {
			flags[name] = "true";
			continue;
		}
		const next = argv[i + 1];
		if (next === undefined || next.startsWith("--"))
			throw new PaymasterSdkError(`${token} needs a value`);
		flags[name] = next;
		i++;
	}
	return { positional, flags };
}

/**
 * The subcommand a command was given, which must be the first word of one of `forms`. A command
 * that reads or writes by its subcommand, never by how many arguments it has.
 */
export function requireSubcommand(
	context: Context,
	command: string,
	forms: readonly string[],
): string {
	const given = context.args.positional[0];
	if (given !== undefined && forms.some((form) => form.split(" ")[0] === given))
		return given;
	throw new PaymasterSdkError(
		`${given === undefined ? `missing ${command} command` : `unknown ${command} command "${given}"`}: ${forms.map((form) => `\`${command} ${form}\``).join(", ")}`,
	);
}

/**
 * A positive whole number from a flag, or the default when it is absent.
 *
 * `Number(undefined)` is `NaN` and so is `Number('five')`, and both would slip past a plain
 * comparison — every `n >= NaN` is false, so a loop bounded by one would run until it hit a
 * different stop condition. Which for the log-paging loops here means walking toward genesis a
 * window at a time because someone mistyped a flag.
 */
export function count(
	flag: string | undefined,
	fallback: number,
	name: string,
): number {
	if (flag === undefined) return fallback;
	const value = Number(flag);
	if (!Number.isSafeInteger(value) || value < 1)
		throw new PaymasterSdkError(
			`${name} must be a positive whole number, got "${flag}"`,
		);
	return value;
}

export const requireArg = (
	context: Context,
	index: number,
	name: string,
): string => {
	const value = context.args.positional[index];
	if (!value)
		throw new PaymasterSdkError(
			`missing <${name}>. See \`giano-paymaster help\`.`,
		);
	return value;
};

export const requireAddress = (
	context: Context,
	index: number,
	name: string,
): Address => {
	const value = requireArg(context, index, name);
	if (!isAddressText(value))
		throw new PaymasterSdkError(`<${name}> is not an address: ${value}`);
	return value as Address;
};

export const requireEth = (
	context: Context,
	index: number,
	name: string,
): bigint => {
	const value = requireArg(context, index, name);
	try {
		return parseEther(value);
	} catch {
		throw new PaymasterSdkError(`<${name}> is not an amount in ETH: ${value}`);
	}
};

export function requireRole(value: string): PaymasterRoleName {
	const normalised = value.toUpperCase() as PaymasterRoleName;
	if (!PAYMASTER_ROLE_NAMES.includes(normalised)) {
		throw new PaymasterSdkError(
			`unknown role "${value}". One of: ${PAYMASTER_ROLE_NAMES.join(", ")}`,
		);
	}
	return normalised;
}
