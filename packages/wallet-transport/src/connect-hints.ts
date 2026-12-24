/**
 * What an application may ask of a connect, after OpenID Connect's `prompt`:
 * - `select_account`: let the user choose an account, whoever is signed in.
 * - `create`: the user is new, so start with creating an account.
 */
export type ConnectPrompt = "select_account" | "create";

/**
 * The account an application expects to connect (OpenID Connect's `login_hint`): a wallet address,
 * in any letter case, or null when the value is not one. The checksum is not verified, because a hint
 * only guides the user and is compared without regard to case.
 */
export function loginHintOf(value: unknown): `0x${string}` | null {
	return typeof value === "string" && /^0x[0-9a-fA-F]{40}$/.test(value)
		? (value as `0x${string}`)
		: null;
}

/** The {@link ConnectPrompt} an application gave, or null when the value is not one. */
export function connectPromptOf(value: unknown): ConnectPrompt | null {
	return value === "select_account" || value === "create" ? value : null;
}
