import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { redactInviteUrl } from "../src/lib/invites.ts";

describe("redactInviteUrl", () => {
	it("keeps the wallet origin and the parameter name, and drops the token", () => {
		const url = "https://wallet.example.test/#invite=abc_DEF-123";
		assert.equal(
			redactInviteUrl(url),
			"https://wallet.example.test/#invite=<redacted>",
		);
	});

	it("drops a hash that has no parameter name", () => {
		assert.equal(
			redactInviteUrl("https://wallet.example.test/path#secret"),
			"https://wallet.example.test/path#<redacted>",
		);
	});

	it("never returns the input when it is not a URL", () => {
		assert.equal(redactInviteUrl("not a url invite=secret"), "<redacted>");
	});
});
