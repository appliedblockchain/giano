// node --test e2e/wallet-byo/headers.test.mjs
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { SECURITY_HEADERS, setSecurityHeaders } from "./headers.mjs";

describe("the BYO wallet's response headers", () => {
	it("refuse framing, by both headers", () => {
		assert.equal(SECURITY_HEADERS["X-Frame-Options"], "DENY");
		assert.match(
			SECURITY_HEADERS["Content-Security-Policy"],
			/(^|; )frame-ancestors 'none'(;|$)/,
		);
	});

	it("keep scripts to the wallet's own origin, with no inline or eval", () => {
		const policy = SECURITY_HEADERS["Content-Security-Policy"];
		assert.match(policy, /(^|; )script-src 'self'(;|$)/);
		assert.match(policy, /(^|; )default-src 'self'(;|$)/);
		assert.doesNotMatch(policy, /unsafe-eval/);
	});

	it("stop content sniffing and referrers", () => {
		assert.equal(SECURITY_HEADERS["X-Content-Type-Options"], "nosniff");
		assert.equal(SECURITY_HEADERS["Referrer-Policy"], "no-referrer");
	});

	it("leave Cross-Origin-Opener-Policy unset: the popup needs window.opener", () => {
		assert.equal(
			Object.keys(SECURITY_HEADERS).some(
				(name) => name.toLowerCase() === "cross-origin-opener-policy",
			),
			false,
		);
	});

	it("are all set on a response", () => {
		const set = new Map();
		setSecurityHeaders({ setHeader: (name, value) => set.set(name, value) });
		assert.deepEqual(Object.fromEntries(set), { ...SECURITY_HEADERS });
	});
});
