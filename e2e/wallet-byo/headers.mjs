/**
 * The response headers of the wallet's own pages and files: the serving contract a wallet origin
 * must reproduce (specs/INTEGRATION.md), the same one the stock wallet's nginx sets.
 *
 * - `X-Frame-Options` and `frame-ancestors 'none'`: the wallet is a popup and is never framed. A
 *   framed wallet could be overlaid by the page around it, and its consent buttons clicked blind.
 * - The rest of the policy keeps the page to its own origin: this wallet loads its script and
 *   styles from itself and reaches wallet-api, the chain and the bundler through its own `/api`.
 * - `nosniff`: a file is only ever what its content type says.
 * - `no-referrer`: the wallet's URLs can carry an invite or pairing code.
 *
 * `Cross-Origin-Opener-Policy` is deliberately not set: the popup needs `window.opener` to talk
 * to the application that opened it.
 */
export const SECURITY_HEADERS = Object.freeze({
	"X-Frame-Options": "DENY",
	"Content-Security-Policy":
		"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
	"X-Content-Type-Options": "nosniff",
	"Referrer-Policy": "no-referrer",
});

/** Sets {@link SECURITY_HEADERS} on a response. Call it before the body is written. */
export function setSecurityHeaders(res) {
	for (const [name, value] of Object.entries(SECURITY_HEADERS))
		res.setHeader(name, value);
}
