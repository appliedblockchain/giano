/**
 * ox's wrappers around a failed WebAuthn ceremony (`Registration.CreateFailedError`,
 * `Authentication.SignFailedError`, and `WebAuthnP256.Credential…FailedError` in older ox).
 */
const WEBAUTHN_WRAPPER =
	/^(Registration|Authentication|WebAuthnP256)\.[A-Za-z]*FailedError$/;

/**
 * Whether `err` is a passkey prompt the user dismissed. The browser rejects a dismissed prompt with
 * `NotAllowedError`, or `AbortError` when the ceremony is aborted; ox wraps either in its own
 * error, with the browser's as `cause`.
 *
 * `NotAllowedError` counts anywhere in the `cause` chain: only WebAuthn and permission prompts throw
 * it. `AbortError` counts only at the top, or wrapped by ox's WebAuthn errors alone: an aborted
 * `fetch` (a timeout, a navigation) also throws `AbortError`, and a request that failed that way
 * must not read as the user cancelling.
 */
export function isPasskeyPromptCancelled(err: unknown): boolean {
	let current: unknown = err;
	let onlyWebAuthnWrappers = true;
	for (let depth = 0; depth < 8 && current; depth++) {
		const name = (current as { name?: unknown }).name;
		if (name === "NotAllowedError") return true;
		if (name === "AbortError" && onlyWebAuthnWrappers) return true;
		if (typeof name !== "string" || !WEBAUTHN_WRAPPER.test(name))
			onlyWebAuthnWrappers = false;
		current = (current as { cause?: unknown }).cause;
	}
	return false;
}
