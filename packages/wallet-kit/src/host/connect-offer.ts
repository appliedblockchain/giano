import type { ConnectChoice } from "@appliedblockchain/giano-wallet-core";
import type { ConnectPrompt } from "@appliedblockchain/giano-wallet-transport";
import { passkeyName } from "../passkey-name";
import { hasPasskeyOnDevice } from "../passkey-on-device";
import type {
	ConnectOffer,
	ConsentDecision,
	SignedInAccount,
} from "../requests";
import { type ConnectHints, passkeyUserNameOf, sameAddress } from "./params";

/**
 * What a connect offers (see {@link ConnectOffer}): continue a session, sign in with a passkey this
 * device is known to hold, or the default for a device that has never signed in here.
 */
export function connectOfferFor(signedIn: boolean): ConnectOffer {
	if (signedIn) {
		return { primary: "session", alternative: "other-passkey" };
	}
	if (hasPasskeyOnDevice()) {
		return { primary: "held-passkey", alternative: "new-wallet" };
	}
	return { primary: "default", alternative: "held-passkey" };
}

/**
 * The offer with what guides the user to the right account: who is signed in, and which action comes
 * first. An application's hints change the order, the emphasis and the messages, never the actions.
 */
export function withSelection(
	offer: ConnectOffer,
	account: SignedInAccount | null,
	{ loginHint, prompt }: ConnectHints,
): ConnectOffer {
	const differentAccount =
		account !== null &&
		loginHint !== null &&
		!sameAddress(account.address, loginHint);
	return {
		...offer,
		selection: {
			account,
			differentAccount,
			prompt,
			lead: leadingAction(offer, prompt, differentAccount),
		},
	};
}

function leadingAction(
	offer: ConnectOffer,
	prompt: ConnectPrompt | null,
	differentAccount: boolean,
): ConsentDecision | null {
	if (offer.primary !== "session") {
		// Signing in leads, because a returning user on a new device should not be pushed into a second
		// account, unless the application knows that the user is new.
		const [signIn, create] = (
			offer.primary === "held-passkey"
				? ["primary", "alternative"]
				: ["alternative", "primary"]
		) satisfies ConsentDecision[];
		return prompt === "create" ? create : signIn;
	}
	if (prompt === "create") return "new-account";
	// "Use another passkey": the account signed in is not the one expected.
	if (differentAccount) return "alternative";
	return prompt === "select_account" ? null : "primary";
}

/**
 * The offer with the full name of a new passkey, when the wallet accepts applications' names, the
 * application gave a valid one, and one of the offer's actions creates a wallet.
 */
export function withNewPasskeyName(
	offer: ConnectOffer,
	brand: string | undefined,
	params: unknown,
): ConnectOffer {
	if (brand === undefined) return offer;
	const creates =
		connectChoiceFor(offer, "primary") === "new" ||
		connectChoiceFor(offer, "alternative") === "new" ||
		// With a session, account selection adds the action that creates an account.
		(offer.primary === "session" && offer.selection !== undefined);
	if (!creates) return offer;
	const newPasskeyName = passkeyName(brand, passkeyUserNameOf(params));
	return newPasskeyName === brand ? offer : { ...offer, newPasskeyName };
}

/** The injection's connect choice for the button the user pressed. */
export function connectChoiceFor(
	offer: ConnectOffer,
	decision: ConsentDecision,
): ConnectChoice | null {
	if (decision === "new-account") return "new";
	// A session decides on its own when it is valid, before "existing" or no choice. A stored token
	// wallet-api no longer accepts falls back to the choice: then a device known to hold a passkey
	// signs in with it, rather than with the stored user's credentials.
	if (offer.primary === "session") {
		if (decision === "alternative") return "other-passkey";
		return hasPasskeyOnDevice() ? "existing" : null;
	}
	if (offer.primary === "held-passkey") {
		return decision === "primary" ? "existing" : "new";
	}
	// A device that never signed in here: the primary action is labelled "Create a new account", so it
	// creates one. With no choice, the injection would sign in with the stored user's passkeys when
	// that user has some (a device whose mark was forgotten), not what the user pressed.
	return decision === "primary" ? "new" : "existing";
}
