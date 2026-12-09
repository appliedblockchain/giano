/**
 * The link without its token, for the ledger. The token is a bearer secret: whoever opens the link
 * first registers a passkey under the member's label, so it must not reach localStorage or the
 * exported ledger. Only the card shows the full link.
 */
export function redactInviteUrl(inviteUrl: string): string {
	try {
		const url = new URL(inviteUrl);
		const hash = url.hash.slice(1);
		const name = hash.includes("=") ? hash.slice(0, hash.indexOf("=") + 1) : "";
		return `${url.origin}${url.pathname}${hash ? `#${name}<redacted>` : ""}`;
	} catch {
		return "<redacted>";
	}
}
