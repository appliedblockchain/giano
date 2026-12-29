import type { Hash, Hex } from "viem";
import type {
	EntryPointVersion,
	UserOperation,
} from "viem/account-abstraction";
import type { GianoEntryPointVersion } from "../giano-entry-point";
import type { ChainType } from "../provider/chain-type";
import type { CredentialInfo, DecodedUserId, XYVector } from "./types";

/**
 * What a connect asks of `getCredentialInfo`. `connectChoice` is the user's choice on the connect
 * screen for this one call: `existing` signs in with a passkey the device holds, `new` creates a new
 * wallet, `other-passkey` signs in with a passkey the device holds even when a session exists (the
 * user chose another passkey than the session's), and null or absent is the default. It travels with the call, so no other request can read
 * or change it while the connect runs.
 */
export type CredentialInfoOptions = {
	connectChoice?: "existing" | "new" | "other-passkey" | null;
};

export type GianoProviderInjection<
	EPVersion extends EntryPointVersion = GianoEntryPointVersion,
> = {
	getNameForCredential(): string | Promise<string>;
	/**
	 * Optional. The name a new passkey should carry in the browser's and the password manager's
	 * picker once its wallet is known. A first passkey's wallet is derived from its own key, so the
	 * name given at creation cannot carry it. When this is set, the provider asks the browser to rename
	 * the passkey after creating it, through the WebAuthn Signal API where the browser offers it.
	 */
	getNameForWallet?(walletAddress: Hex): string | Promise<string>;
	/**
	 * Retrieves credential information for WebAuthn operations.
	 *
	 * This method is called during both credential creation and sign-in flows to determine:
	 * - Whether an existing credential should be used for sign-in
	 * - What challenge to use for the WebAuthn operation
	 * - Whether to show a list of available credentials for selection
	 *
	 * For sign-in flows: Returns the stored credential ID and a new challenge
	 * For new credential creation: Returns null credential ID and a new challenge
	 *
	 * The challenge is used to prevent replay attacks and should be cryptographically secure.
	 *
	 * @returns Promise resolving to credential information:
	 *  - credentialId:
	 *    - A `BufferSource` to use a specific credential for sign-in
	 *    - A `BufferSource[]` to choose from for sign-in
	 *    - `null` to create a new credential
	 *    - `'user-pick'` to show a list of credentials to choose from, instead of enforcing one from storage
	 *  - challenge: Cryptographically secure random challenge for the WebAuthn operation
	 */
	getCredentialInfo(options?: CredentialInfoOptions): Promise<CredentialInfo>;
	/**
	 * @param credentialName - The name of the credential
	 * @param challenge - The challenge used to create the credential
	 * @param credential - The credential created
	 * @returns Null or a wallet address. Returning a wallet address means
	 *          that Giano does not proceed to create the smart wallet
	 *          (the handler took care of that).
	 */
	onCredentialCreated(
		credentialName: string,
		challenge: BufferSource,
		credential: Omit<PublicKeyCredential, "toJSON">,
	): null | Hex | Promise<null | Hex>;
	/**
	 * Packs the WebAuthn user handle. Deliberately carries NO chain id (MC-78): the
	 * credential is valid on every chain the deployment serves, so every field must be
	 * chain-independent — the factory address is identical everywhere (MC-19) and
	 * `chainType` names the chain family, not a chain.
	 */
	encodeUserId(
		id: string,
		gianoSmartWalletFactoryAddress: string,
		chainType: ChainType,
	): BufferSource | Promise<BufferSource>;
	decodeUserId(userId: BufferSource): DecodedUserId | Promise<DecodedUserId>;
	/**
	 * Signs the credential in.
	 *
	 * @returns `false` when the sign-in failed. On success, the smart account the credential
	 *          signs for, or `true` to leave the account to `getCredentialInfo().address` or, when
	 *          that is not set, to the address derived from the credential. Return the address
	 *          when one user can hold several credentials: a credential added with
	 *          `addOwnerPublicKey` derives a different, empty account.
	 */
	onCredentialSignedIn(credential: PublicKeyCredential): Promise<boolean | Hex>;
	/**
	 * Optional. Called before a connect that may replace the session (the `other-passkey` choice).
	 * Returns a function the provider calls when that connect fails after the sign-in (a passkey
	 * that is not an owner on the chain, say): it puts back the session and user that were in
	 * force, so the session never names a wallet other than the account the provider still holds.
	 */
	snapshotSession?(): () => void;
	getPublicKeyByCredentialId(rawId: ArrayBuffer): Promise<XYVector>;
	onCredentialKey(rawId: ArrayBuffer, xyVector: XYVector): Promise<void>;
	/**
	 * Override for sending user operations manually.
	 * When provided, this function will handle the submission of signed user operations
	 * instead of sending them directly to the bundler.
	 *
	 * @param signedUserOp - The complete signed user operation ready for submission
	 * @param chainId - The chain the operation was built and signed FOR. The injection is
	 *                  chain-agnostic (it holds the wallet-api session, MC-76), so the chain
	 *                  must travel with each submission — the backend resolves it against its
	 *                  configured registry before any work happens (MC-51).
	 * @returns Promise that resolves to the user operation hash
	 */
	submitUserOperation?: (
		signedUserOp: UserOperation<EPVersion>,
		chainId: number,
	) => Promise<Hash>;
};

export const isGianoProviderInjection = (
	injection: unknown,
): injection is GianoProviderInjection => {
	if (typeof injection !== "object" || !injection) {
		return false;
	}

	const typed = injection as GianoProviderInjection;

	return (
		typeof typed.getNameForCredential === "function" &&
		(typeof typed.getNameForWallet === "function" ||
			typeof typed.getNameForWallet === "undefined") &&
		typeof typed.getCredentialInfo === "function" &&
		typeof typed.onCredentialCreated === "function" &&
		typeof typed.encodeUserId === "function" &&
		typeof typed.decodeUserId === "function" &&
		typeof typed.onCredentialSignedIn === "function" &&
		typeof typed.getPublicKeyByCredentialId === "function" &&
		typeof typed.onCredentialKey === "function" &&
		(typeof typed.submitUserOperation === "function" ||
			typeof typed.submitUserOperation === "undefined") &&
		(typeof typed.snapshotSession === "function" ||
			typeof typed.snapshotSession === "undefined")
	);
};
