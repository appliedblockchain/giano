/**
 * What the doctor and `provision:paymaster` print and accept, kept as it was when they read the
 * chain through ethers. They use viem now, and the two libraries differ where an operator can see
 * it: ethers prints a whole amount of ETH as `1.0` where viem prints `1`, takes an address or a
 * private key with or without `0x`, refuses an amount viem would round, and puts a whole error on
 * one line where viem's has several, the request URL among them. The functions here keep the
 * former output and inputs, so runbooks and scripts that read them do not change.
 */
import {
	type Address,
	BaseError,
	ContractFunctionRevertedError,
	getAddress as checksumAddress,
	type Hex,
	formatEther as viemFormatEther,
	parseEther as viemParseEther,
} from "viem";
import { type PrivateKeyAccount, privateKeyToAccount } from "viem/accounts";

/** `wei` in ETH, with at least one decimal: `1.0`, `0.5`, `0.0`. */
export function formatEther(wei: bigint): string {
	const text = viemFormatEther(wei);
	return text.includes(".") ? text : `${text}.0`;
}

/**
 * `value` in wei. Refuses what ethers refused and viem would take: an empty string, a bare `.`,
 * and more than 18 decimals (viem rounds them).
 */
export function parseEther(value: string): bigint {
	const match = /^(-?)([0-9]*)\.?([0-9]*)$/.exec(value);
	if (!match || match[2].length + match[3].length === 0)
		throw new Error(`invalid ETH amount: ${value}`);
	if (match[3].length > 18)
		throw new Error(`too many decimals for an ETH amount: ${value}`);
	return viemParseEther(value);
}

/**
 * The checksummed form of `value`, or undefined when it is not an address. Twenty bytes of hex,
 * with or without `0x`; one in mixed case must carry a valid checksum.
 */
function parseAddress(value: unknown): Address | undefined {
	if (typeof value !== "string") return undefined;
	const match = /^(?:0x)?([0-9a-fA-F]{40})$/.exec(value);
	if (!match) return undefined;
	const body = match[1];
	const checksummed = checksumAddress(`0x${body.toLowerCase()}`);
	const mixedCase = /[a-f]/.test(body) && /[A-F]/.test(body);
	if (mixedCase && checksummed.slice(2) !== body) return undefined;
	return checksummed;
}

export function isAddress(value: unknown): value is string {
	return parseAddress(value) !== undefined;
}

/** The checksummed form of `value`; throws when it is not an address (see {@link isAddress}). */
export function getAddress(value: string): Address {
	const address = parseAddress(value);
	if (!address) throw new Error(`invalid address: ${value}`);
	return address;
}

/**
 * The account of a private key given with or without `0x`. The error never quotes the key, which
 * the library's own error may.
 */
export function accountFromKey(key: string): PrivateKeyAccount {
	const hex = (key.startsWith("0x") ? key : `0x${key}`) as Hex;
	try {
		if (!/^0x[0-9a-fA-F]{64}$/.test(hex)) throw new Error();
		return privateKeyToAccount(hex);
	} catch {
		throw new Error("invalid private key (the value is not shown)");
	}
}

/**
 * What the node or the network said, under a viem error: the message of the innermost cause that
 * is not viem's own (`connect ECONNREFUSED 127.0.0.1:8545` under "HTTP request failed.", the
 * node's own words under an RPC error). Its first line only.
 */
function underlyingDetail(error: BaseError): string | undefined {
	let detail: string | undefined;
	let current: unknown = error.cause;
	for (let depth = 0; depth < 10 && current; depth++) {
		if (typeof current !== "object") break;
		const { message, cause } = current as {
			message?: unknown;
			cause?: unknown;
		};
		if (!(current instanceof BaseError) && typeof message === "string")
			detail = message;
		current = cause;
	}
	return (detail ?? error.details)?.split("\n")[0].trim() || undefined;
}

const withDetail = (summary: string, detail: string | undefined): string =>
	detail && !summary.includes(detail)
		? `${summary.replace(/[:.]$/, "")}: ${detail}`
		: summary;

/**
 * One line for an error. A viem error's message has several lines (the URL, the request body, the
 * library version): only its summary is kept, with the contract's own error when the call reverted
 * with one, else what the node or the network said. Any other error's message is returned as it is.
 */
export function errorLine(error: unknown): string {
	if (!(error instanceof BaseError))
		return error instanceof Error ? error.message : String(error);
	const summary = error.shortMessage.split("\n")[0].trim();
	const revert = error.walk(
		(cause) => cause instanceof ContractFunctionRevertedError,
	);
	if (revert instanceof ContractFunctionRevertedError && revert.data)
		return withDetail(
			summary,
			`${revert.data.errorName}(${(revert.data.args ?? []).map(String).join(", ")})`,
		);
	return withDetail(summary, underlyingDetail(error));
}
