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
 * What the screen says about a failure. With a code, the kit's message is or contains raw text from
 * a service, a network or the browser, so this wallet's own text is shown instead. Without one, the
 * kit wrote the message for the user.
 */
export function serviceErrorText(message: string, code?: string): string {
	if (code === undefined) return message;
	return TEXT_BY_CODE.get(code) ?? GENERAL;
}

/** Writes the raw text of a failure to the console with its code, as the screen does not show it. */
export function useRawErrorLog(message?: string, code?: string) {
	useEffect(() => {
		if (message === undefined || code === undefined) return;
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
		<div className="error" data-testid={testId} data-code={code}>
			{serviceErrorText(message, code)}
		</div>
	);
}
