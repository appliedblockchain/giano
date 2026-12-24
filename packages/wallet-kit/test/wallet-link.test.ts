import { describe, expect, it } from "vitest";
import { inviteTokenFromUrl, inviteUrl } from "../src/invites";
import { claimCodeFromUrl, pairingUrl } from "../src/pairing";
import { walletLinkFromUrl } from "../src/wallet-link";

const WALLET = "https://wallet.example";
const TOKEN = "abcdefghijklmnopqrstuvwxyz012345";

describe("which wallet link a URL is", () => {
	it("knows the links the kit makes", () => {
		expect(walletLinkFromUrl(inviteUrl(WALLET, TOKEN))).toBe("invite");
		expect(walletLinkFromUrl(pairingUrl(WALLET, "ABCD-1234"))).toBe("claim");
	});

	it("still calls a link with a broken value by its kind", () => {
		const broken = `${WALLET}/#invite=${TOKEN}.`;
		expect(inviteTokenFromUrl(broken)).toBeNull();
		expect(walletLinkFromUrl(broken)).toBe("invite");
		expect(walletLinkFromUrl(`${WALLET}/#invite=`)).toBe("invite");
		const brokenClaim = `${WALLET}/#claim=!`;
		expect(claimCodeFromUrl(brokenClaim)).toBeNull();
		expect(walletLinkFromUrl(brokenClaim)).toBe("claim");
	});

	it("reads the parameter anywhere in the fragment, an invite first", () => {
		expect(walletLinkFromUrl(`${WALLET}/#a=1&claim=ABCD-1234`)).toBe("claim");
		expect(
			walletLinkFromUrl(`${WALLET}/#claim=ABCD-1234&invite=${TOKEN}`),
		).toBe("invite");
	});

	it("is null for any other URL", () => {
		expect(walletLinkFromUrl(WALLET)).toBeNull();
		expect(walletLinkFromUrl(`${WALLET}/#section`)).toBeNull();
		// the parameter with no value sign is not a link
		expect(walletLinkFromUrl(`${WALLET}/#invite`)).toBeNull();
		// only the fragment counts: a query is sent to the server, a link never puts it there
		expect(walletLinkFromUrl(`${WALLET}/?invite=${TOKEN}`)).toBeNull();
		expect(walletLinkFromUrl(`${WALLET}/#reinvite=${TOKEN}`)).toBeNull();
		expect(walletLinkFromUrl("not a url")).toBeNull();
	});
});
