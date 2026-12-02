import { describe, expect, it } from "vitest";
import { inviteTokenFromUrl, inviteUrl } from "../src/invites";

const TOKEN = "test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx";

describe("the invite link (openspec member-invites)", () => {
	it("carries the token in the fragment of the wallet origin", () => {
		expect(inviteUrl("https://wallet.example.com/manage?x=1", TOKEN)).toBe(
			`https://wallet.example.com/#invite=${TOKEN}`,
		);
	});

	it("reads the token back from the link", () => {
		expect(
			inviteTokenFromUrl(inviteUrl("http://wallet.localhost", TOKEN)),
		).toBe(TOKEN);
	});

	it("reads nothing from a link without a token, with a short one, or with a query string", () => {
		expect(inviteTokenFromUrl("http://wallet.localhost/")).toBeNull();
		expect(
			inviteTokenFromUrl("http://wallet.localhost/#invite=short"),
		).toBeNull();
		expect(
			inviteTokenFromUrl(`http://wallet.localhost/?invite=${TOKEN}`),
		).toBeNull();
		expect(inviteTokenFromUrl("not a url")).toBeNull();
	});
});
