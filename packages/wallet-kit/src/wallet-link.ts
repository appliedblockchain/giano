import { INVITE_PARAM } from "./invites";
import { CLAIM_PARAM } from "./pairing";

/** Which link of the wallet origin a URL is: a member's invite, or a new device's pairing link. */
export type WalletLinkKind = "invite" | "claim";

const names = (param: string): RegExp => new RegExp(`[#&]${param}=`);
const NAMES_INVITE = names(INVITE_PARAM);
const NAMES_CLAIM = names(CLAIM_PARAM);

/**
 * Which wallet link a URL is, by the parameter its fragment names, whether or not the value it
 * carries is valid: a link whose token does not parse (a mail client added a character) is still an
 * invite link, and its page says the link is not valid instead of showing the plain sign-in page.
 * `inviteTokenFromUrl` and `claimCodeFromUrl` read the value. Null for any other URL.
 *
 * An invite comes first when a fragment names both, as the management view opens it first.
 */
export function walletLinkFromUrl(url: string): WalletLinkKind | null {
	let hash: string;
	try {
		hash = new URL(url).hash;
	} catch {
		return null;
	}
	if (NAMES_INVITE.test(hash)) return "invite";
	if (NAMES_CLAIM.test(hash)) return "claim";
	return null;
}
