import { type BrowserContext, expect, type Page, test } from "@playwright/test";
import {
	connectWallet,
	expectOutContains,
	openWalletPopup,
	TENANTS,
} from "./helpers";

/**
 * An application's own sign-out and the wallet session (openspec app-sign-out): `signOut()` ends it on
 * this browser, `disconnect()` does not. What the next person finds is read on the connect screen.
 */

const tenant = TENANTS.stock;

/** Fails the test if the wallet opens a window from here on. */
function countPopups(context: BrowserContext): () => number {
	let opened = 0;
	context.on("page", () => {
		opened += 1;
	});
	return () => opened;
}

/** The connect screen the next person gets, once it has read who is signed in. */
async function nextConnect(dapp: Page): Promise<Page> {
	const connect = await openWalletPopup(dapp, "#connect");
	await expect(connect.getByTestId("connect-title")).toBeVisible();
	return connect;
}

test("signOut() ends the wallet session with no popup: the next person is asked to sign in", async ({
	page,
}) => {
	await connectWallet(page, tenant);
	const popups = countPopups(page.context());
	await page.click("#sign-out");
	await expectOutContains(page, 'signed-out: {"ended":true}');
	await expectOutContains(page, "event:disconnect");
	expect(popups()).toBe(0);

	const connect = await nextConnect(page);
	await expect(connect.getByTestId("connect-primary")).toContainText(
		"Sign in with my passkey",
	);
	await expect(connect.getByTestId("connect-account")).toHaveCount(0);
	await expect(connect.getByTestId("connect-other-passkey")).toHaveCount(0);
});

test("signOut() ends the wallet session also when the application leaves the page at once", async ({
	page,
}) => {
	await connectWallet(page, tenant);
	await page.click("#sign-out-and-leave");
	await page.waitForURL("**/?signed-out");

	// The wallet still holds the token: wallet-api is the one that refuses it.
	const wallet = await page.context().newPage();
	await wallet.goto(tenant.walletUrl);
	await expect(wallet.getByTestId("manage-sign-in")).toBeVisible();
	await wallet.close();
});

test("disconnect() keeps the wallet session, and a signOut() after it still ends it", async ({
	page,
}) => {
	const { address } = await connectWallet(page, tenant);
	await page.click("#disconnect");
	const kept = await nextConnect(page);
	await expect(kept.getByTestId("connect-account")).toContainText(
		new RegExp(`${address.slice(0, 6)}…${address.slice(-4)}`, "i"),
	);
	await kept.getByTestId("connect-cancel").click();
	// Until the cancelled connect has settled, the connector cannot tell which session the wallet has,
	// and signOut() answers `ended: false`.
	await expectOutContains(page, "connect:error: rpc:4001");

	await page.click("#sign-out");
	await expectOutContains(page, 'signed-out: {"ended":true}');
	const connect = await nextConnect(page);
	await expect(connect.getByTestId("connect-account")).toHaveCount(0);
});
