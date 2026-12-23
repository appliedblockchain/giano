import { isPasskeyPromptCancelled } from "./passkey-cancelled";

/** Sponsorship could not be checked, so the change stopped before anything was signed. */
export const SPONSORSHIP_UNAVAILABLE = "sponsorship-unavailable";

/**
 * The code of a failure whose message is raw text: wallet-api's own code when it answered with one,
 * else what kind of failure it was, so a wallet can choose its own text or offer "try again":
 * "cancelled" (the passkey prompt), "rate-limited" (429), "unavailable" (5xx) and "network".
 */
export function failureCode(err: unknown): string {
	const { code, status } = (err ?? {}) as {
		code?: unknown;
		status?: unknown;
	};
	if (isPasskeyPromptCancelled(err)) return "cancelled";
	if (status === 429) return "rate-limited";
	if (typeof status === "number" && status >= 500) return "unavailable";
	if (typeof code === "string" && !/^\d+$/.test(code)) return code;
	return "network";
}
