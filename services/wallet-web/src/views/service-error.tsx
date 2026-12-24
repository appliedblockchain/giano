import { KIT_MESSAGE_CODE } from "@appliedblockchain/giano-wallet-kit";
import { useEffect } from "react";

/** Any failure the user cannot act on by its code. */
const GENERAL = "Something went wrong. Try again in a moment.";

/** The failures the user can act on, by the error code the kit reports (openspec account-wording). */
const TEXT_BY_CODE: ReadonlyMap<string, string> = new Map([
	[
		"credential-removed",
		"This passkey is no longer an owner of this account. Sign in with a different passkey.",
	],
	[
		"unknown-credential",
		"This passkey is not registered here. Sign in with a different passkey.",
	],
	[
		"too-many-pending",
		"Too many requests are open. Cancel one or wait until one expires, then try again.",
	],
	["cancelled", "You cancelled the passkey. Try again when ready."],
	[
		"sponsorship-unavailable",
		"Sponsorship could not be checked right now, so nothing was sent and no passkey was used. Try again in a moment.",
	],
]);

/**
 * True when the kit wrote the message for the user: it gave no code (the management state's
 * `error`), or its own code (a flow's error step, which always has one).
 */
const kitWrote = (code?: string) =>
	code === undefined || code === KIT_MESSAGE_CODE;

/**
 * What the screen says about a failure. When the kit wrote the message for the user, it is shown
 * as it is. With any other code, the message is or contains raw text from a service, a network or
 * the browser, so this wallet's own text is shown instead.
 */
export function serviceErrorText(message: string, code?: string): string {
	if (kitWrote(code)) return message;
	return TEXT_BY_CODE.get(code as string) ?? GENERAL;
}

/** Writes the raw text of a failure to the console with its code, as the screen does not show it. */
export function useRawErrorLog(message?: string, code?: string) {
	useEffect(() => {
		if (message === undefined || kitWrote(code)) return;
		console.error("[giano] raw error", { code, message });
	}, [message, code]);
}

/** A failure in this wallet's own words, with the raw text only in the console. */
export function ServiceError({
	message,
	code,
	testId,
}: {
	message: string;
	code?: string;
	testId?: string;
}) {
	useRawErrorLog(message, code);
	return (
		<div
			className="error"
			data-testid={testId}
			// The kit's own code says only who wrote the text: no failure to name.
			data-code={kitWrote(code) ? undefined : code}
		>
			{serviceErrorText(message, code)}
		</div>
	);
}
