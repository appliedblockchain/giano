/**
 * True when the user dismissed the browser's passkey prompt. The browser rejects with a
 * NotAllowedError (or an AbortError), but ox wraps it, for instance in Registration.CreateFailedError
 * with the browser's error as `cause`, so the whole cause chain is checked.
 */
export function isPasskeyPromptCancelled(err: unknown): boolean {
	let current: unknown = err;
	for (let depth = 0; depth < 8 && current; depth++) {
		const name = (current as { name?: unknown }).name;
		if (name === "NotAllowedError" || name === "AbortError") return true;
		current = (current as { cause?: unknown }).cause;
	}
	return false;
}
