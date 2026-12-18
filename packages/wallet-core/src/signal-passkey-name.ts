/**
 * The WebAuthn Signal API's `signalCurrentUserDetails`, which asks the browser and the password
 * manager to update the name they show for the passkeys of one user handle. Not in every browser,
 * nor in TypeScript's DOM types yet.
 */
type SignalCurrentUserDetails = (details: {
	rpId: string;
	userId: string;
	name: string;
	displayName: string;
}) => Promise<void>;

export type SignalPasskeyNameParameters = {
	/** The relying party the passkey was created for. */
	rpId: string;
	/** The passkey's user handle, base64url without padding. */
	userId: string;
	/** The new name, shown as both the user name and the display name. */
	name: string;
};

/**
 * Asks the browser to rename the passkeys of one user handle. Best effort: resolves to whether the
 * browser accepted the request, and never throws. A browser without the Signal API, or one that
 * refuses the request, keeps the name the passkey was created with.
 */
export async function signalPasskeyName(
	{ rpId, userId, name }: SignalPasskeyNameParameters,
	publicKeyCredential: unknown = (
		globalThis as { PublicKeyCredential?: unknown }
	).PublicKeyCredential,
): Promise<boolean> {
	const signal = (
		publicKeyCredential as
			| { signalCurrentUserDetails?: SignalCurrentUserDetails }
			| undefined
	)?.signalCurrentUserDetails;
	if (typeof signal !== "function") return false;
	try {
		await signal.call(publicKeyCredential, {
			rpId,
			userId,
			name,
			displayName: name,
		});
		return true;
	} catch {
		return false;
	}
}
