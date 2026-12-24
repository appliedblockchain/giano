import { SponsorshipRefusedError } from "@appliedblockchain/giano-wallet-core";
import { isPasskeyPromptCancelled } from "./passkey-cancelled";

/** Sponsorship could not be checked, so the change stopped before anything was signed. */
export const SPONSORSHIP_UNAVAILABLE = "sponsorship-unavailable";

/**
 * wallet-api's cap on the additions and invites a user holds open. It answers 429 like a rate limit,
 * but waiting a moment does not help: the user has to cancel one or let one expire.
 */
const TOO_MANY_PENDING = "too-many-pending";

/**
 * The codes wallet-api's bundler relay (`/v1/bundler/<chainId>`) refuses a send with. It answers
 * HTTP 200 with a JSON-RPC error, so there is no HTTP status to read: each code is named as the
 * same refusal was named when a status carried it. `-32021` and `-32023` mean the same on the
 * chain-read relay.
 */
const RELAY_FAILURE_CODES: Readonly<Record<number, string>> = {
	[-32020]: "policy-rejected",
	[-32021]: "rate-limited",
	[-32022]: "duplicate",
	[-32023]: "unavailable",
};

/**
 * The relay's refusal anywhere in the `cause` chain: viem wraps the JSON-RPC error of a send in
 * its own errors, and the code stays on the innermost one.
 */
function relayFailure(err: unknown): string | undefined {
	let current: unknown = err;
	for (let depth = 0; current && depth < 10; depth++) {
		const { code } = current as { code?: unknown };
		if (typeof code === "number" && Object.hasOwn(RELAY_FAILURE_CODES, code)) {
			return RELAY_FAILURE_CODES[code];
		}
		current = (current as { cause?: unknown }).cause;
	}
	return undefined;
}

/** The reason of a sponsorship refusal anywhere in the `cause` chain: its `code` is a JSON-RPC number. */
function refusalReason(err: unknown): string | undefined {
	let current: unknown = err;
	for (let depth = 0; current && depth < 10; depth++) {
		if (current instanceof SponsorshipRefusedError) return current.reason;
		current = (current as { cause?: unknown }).cause;
	}
	return undefined;
}

/**
 * The code of a failure whose message is raw text: the reason of a sponsorship refusal, or
 * wallet-api's own code when it answered with one, else what kind of failure it was, so a wallet can
 * choose its own text or offer "try again": "cancelled" (the passkey prompt), "rate-limited" (429,
 * except `too-many-pending`), "unavailable" (5xx) and "network". A refusal of the bundler relay,
 * which carries a JSON-RPC code and no status, gets the same names: "policy-rejected",
 * "rate-limited", "duplicate" and "unavailable".
 */
export function failureCode(err: unknown): string {
	const { code, status } = (err ?? {}) as {
		code?: unknown;
		status?: unknown;
	};
	if (isPasskeyPromptCancelled(err)) return "cancelled";
	const refused = refusalReason(err);
	if (refused) return refused;
	if (code === TOO_MANY_PENDING) return code;
	const relayed = relayFailure(err);
	if (relayed) return relayed;
	if (status === 429) return "rate-limited";
	if (typeof status === "number" && status >= 500) return "unavailable";
	if (typeof code === "string" && !/^\d+$/.test(code)) return code;
	return "network";
}

/**
 * The message of a caught failure, with the `code` and `status` wallet-api's errors carry: what the
 * kit reads off an error it did not throw itself.
 */
export function errorInfo(err: unknown): {
	message: string;
	code: unknown;
	status: unknown;
} {
	const { message, code, status } = err as {
		message: string;
		code?: unknown;
		status?: unknown;
	};
	return { message, code, status };
}
