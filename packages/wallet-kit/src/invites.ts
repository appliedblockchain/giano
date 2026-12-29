/**
 * The link a member opens to join a wallet they were invited to (openspec member-invites): the
 * wallet origin with the invite token in the URL fragment.
 *
 * The token sits in the fragment because a browser never sends the fragment to a server, so it
 * stays out of server and proxy logs. It identifies the invite, on that tenant's wallet origin
 * only. It is single-use, and the passkey it lets the member set up stays inert until the
 * wallet's admin approves it on-chain.
 */

export const INVITE_PARAM = "invite";

/** An invite token as a link carries it: base64url, 32 bytes or so. */
const INVITE_TOKEN = /^[A-Za-z0-9_-]{20,100}$/;

/** The invite link for a token, on the given wallet origin. Only the origin is kept. */
export function inviteUrl(walletOrigin: string, inviteToken: string): string {
	return `${new URL(walletOrigin).origin}/#${INVITE_PARAM}=${encodeURIComponent(inviteToken)}`;
}

/** True when `value` has the shape of an invite token; anything else is a broken link. */
export function isInviteToken(value: string): boolean {
	return INVITE_TOKEN.test(value);
}

/** The invite token a link carries, or null when the URL carries none. */
export function inviteTokenFromUrl(url: string): string | null {
	try {
		const fragment = new URL(url).hash.replace(/^#/, "");
		const token = new URLSearchParams(fragment).get(INVITE_PARAM);
		return token && INVITE_TOKEN.test(token) ? token : null;
	} catch {
		return null;
	}
}
