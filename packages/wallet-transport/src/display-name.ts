/** The longest display name, in UTF-16 code units, as wallet-api counts an invite's label. */
const MAX_LENGTH = 120;

/**
 * What a display name may not contain, as wallet-api refuses it: control characters (C0, DEL, C1),
 * format characters such as the bidi overrides, and the line and paragraph separators.
 */
const FORBIDDEN = /[\p{Cc}\p{Cf}\u2028\u2029]/u;

/**
 * A display name an application gives the wallet (an invite's label, the name of a user's passkey):
 * the trimmed text when it is 1 to 120 characters with no control, format or line separator
 * character, else null.
 */
export function displayNameOf(value: unknown): string | null {
	if (typeof value !== "string") return null;
	const trimmed = value.trim();
	if (trimmed.length < 1 || trimmed.length > MAX_LENGTH) return null;
	return FORBIDDEN.test(trimmed) ? null : trimmed;
}
