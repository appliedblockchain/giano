import { expect, type Page, test } from "@playwright/test";
import {
	addVirtualAuthenticator,
	closePasskeyCreated,
	connectWallet,
	openWalletPopup,
	seedCredentials,
	TENANTS,
	trackResidentCredentials,
} from "./helpers";

/**
 * How a connect signs in when there is no session. The external user id a browser stores names
 * whom it last knew, not which passkeys it holds, so the connect screen offers both choices:
 * sign in with a passkey the device holds (any user, any wallet), or create a new wallet.
 */

const tenant = TENANTS.stock;

/** Every address the dApp has reported from a connect, in order. */
async function connectedAddresses(dapp: Page): Promise<string[]> {
	const out = (await dapp.getByTestId("out").textContent()) ?? "";
	return [...out.matchAll(/accounts: \["(0x[0-9a-fA-F]{40})"/g)].map(
		(match) => match[1],
	);
}

test("a returning user on a fresh browser signs in with the passkey they hold, through 'Use a passkey I already have'", async ({
	page,
	browser,
}) => {
	const { credentials, address } = await connectWallet(page, tenant);

	// The same passkey, synced to a browser that has never seen this wallet origin.
	const fresh = await browser.newContext();
	try {
		const dapp = await fresh.newPage();
		await dapp.goto(tenant.dappUrl);
		const connect = await openWalletPopup(dapp, "#connect");
		const { cdp, authenticatorId } = await addVirtualAuthenticator(connect);
		await seedCredentials(cdp, authenticatorId, credentials);
		const created = trackResidentCredentials(cdp);

		await connect.getByTestId("connect-existing-passkey").click();

		await expect
			.poll(() => connectedAddresses(dapp), { timeout: 90_000 })
			.toEqual([address]);
		expect(created).toHaveLength(0);
	} finally {
		await fresh.close();
	}
});

test("a signed-out device that holds a passkey can still create a new wallet, through 'Create a new account'", async ({
	page,
}) => {
	const { address } = await connectWallet(page, tenant);

	// Sign out on the wallet origin: the device keeps its passkey, but has no session.
	const wallet = await page.context().newPage();
	await wallet.goto(tenant.walletUrl);
	const storedUser = () =>
		wallet.evaluate(() => localStorage.getItem("giano:external-user-id"));
	const userBefore = await storedUser();
	await wallet
		.getByRole("button", { name: "Log out (revoke session)" })
		.click();
	await expect(wallet.getByTestId("manage-sign-in")).toBeVisible();

	const connect = await openWalletPopup(page, "#connect");
	const { cdp } = await addVirtualAuthenticator(connect);
	const created = trackResidentCredentials(cdp);
	// The device is known to hold a passkey: signing in is the default, creating the alternative.
	await expect(connect.getByTestId("connect-explanation")).toContainText(
		"Welcome back",
	);
	await connect.getByTestId("connect-new-wallet").click();
	await closePasskeyCreated(connect);

	await expect
		.poll(async () => (await connectedAddresses(page)).length, {
			timeout: 90_000,
		})
		.toBe(2);
	const [first, second] = await connectedAddresses(page);
	expect(first).toBe(address);
	expect(second.toLowerCase()).not.toBe(address.toLowerCase());
	expect(created).toHaveLength(1);
	// The new wallet belongs to a new user: the old one already had a wallet.
	expect(await storedUser()).not.toBe(userBefore);
});

test("an app gives a name for its user: the screen shows it, the new passkey gets it, and wallet-api never does", async ({
	page,
}) => {
	const user = "maria@example.com";
	await page.goto(tenant.dappUrl);
	await page.evaluate((name) => {
		(
			window as unknown as { giano: { passkeyUserName?: string } }
		).giano.passkeyUserName = name;
	}, user);

	// Every request to the wallet origin, which serves wallet-api under /api.
	const walletOrigin = new URL(tenant.walletUrl).origin;
	const apiRequests: string[] = [];
	page.context().on("request", (request) => {
		if (new URL(request.url()).origin === walletOrigin)
			apiRequests.push(`${request.url()} ${request.postData() ?? ""}`);
	});

	const connect = await openWalletPopup(page, "#connect");
	const { cdp } = await addVirtualAuthenticator(connect);
	const created = trackResidentCredentials(cdp);
	await expect(connect.getByTestId("connect-new-passkey-name")).toHaveText(
		`Giano E2E · ${user}`,
	);
	await connect.getByTestId("connect-new-wallet").click();
	await closePasskeyCreated(connect);
	await expect
		.poll(async () => (await connectedAddresses(page)).length, {
			timeout: 90_000,
		})
		.toBe(1);
	expect(created).toHaveLength(1);
	expect(created[0].userName).toBe(`Giano E2E · ${user}`);
	expect(apiRequests.some((request) => request.includes("/api/"))).toBe(true);
	expect(apiRequests.filter((request) => request.includes("maria"))).toEqual(
		[],
	);

	// Signed in now: the screen still offers to create an account, so it still shows the name.
	const again = await openWalletPopup(page, "#connect");
	await expect(again.getByTestId("connect-other-passkey")).toBeVisible();
	await expect(again.getByTestId("connect-new-wallet")).toBeVisible();
	await expect(again.getByTestId("connect-new-passkey-name")).toHaveText(
		`Giano E2E · ${user}`,
	);
	// Nor did the wallet keep it in its storage.
	expect(
		await again.evaluate(() => JSON.stringify({ ...localStorage })),
	).not.toContain("maria");
});

/** What the dApp asks of its next connects (openspec account-selection-on-connect). */
async function setConnectHints(
	dapp: Page,
	hints: { loginHint?: string; prompt?: string },
) {
	await dapp.evaluate((given) => {
		Object.assign((window as unknown as { giano: object }).giano, {
			loginHint: undefined,
			prompt: undefined,
			...given,
		});
	}, hints);
}

const short = (address: string) =>
	new RegExp(`${address.slice(0, 6)}…${address.slice(-4)}`, "i");

test("a new user signs up where someone else is signed in: the app asks to create, and they get their own account", async ({
	page,
}) => {
	const { address: someoneElse } = await connectWallet(page, tenant);

	await setConnectHints(page, { prompt: "create" });
	const connect = await openWalletPopup(page, "#connect");
	const { cdp } = await addVirtualAuthenticator(connect);
	const created = trackResidentCredentials(cdp);
	await expect(connect.getByTestId("connect-title")).toHaveText(
		"Create your account",
	);
	// The other user's account is named, so that the new user does not take it for theirs.
	await expect(connect.getByTestId("connect-account")).toHaveText(
		short(someoneElse),
	);
	const actions = connect.locator(".choices button");
	await expect(actions.first()).toHaveAttribute(
		"data-testid",
		"connect-new-wallet",
	);
	await expect(actions).toHaveCount(3);
	await connect.getByTestId("connect-new-wallet").click();
	await closePasskeyCreated(connect);

	await expect
		.poll(async () => (await connectedAddresses(page)).length, {
			timeout: 90_000,
		})
		.toBe(2);
	const [, own] = await connectedAddresses(page);
	expect(own.toLowerCase()).not.toBe(someoneElse.toLowerCase());
	expect(created).toHaveLength(1);

	// The new account is the one signed in now.
	await setConnectHints(page, {});
	const again = await openWalletPopup(page, "#connect");
	await expect(again.getByTestId("connect-account")).toHaveText(short(own));
	await again.getByTestId("connect-cancel").click();
});

test("an app that gives no hint: continuing during a sign-up still gives the app the signed-in account", async ({
	page,
}) => {
	// Giano cannot tell a new user from the one signed in. The app must check the address it gets.
	const { address, credentials } = await connectWallet(page, tenant);
	const connect = await openWalletPopup(page, "#connect");
	const { cdp, authenticatorId } = await addVirtualAuthenticator(connect);
	await seedCredentials(cdp, authenticatorId, credentials);
	await expect(connect.getByTestId("connect-account")).toHaveText(
		short(address),
	);
	const first = connect.locator(".choices button").first();
	await expect(first).toHaveText(/^Continue with this account/);
	await first.click();
	await expect
		.poll(() => connectedAddresses(page), { timeout: 90_000 })
		.toEqual([address, address]);
});

test("the app expects another account: the user hears it before the passkey prompt, and again after a wrong passkey", async ({
	page,
}) => {
	const first = await connectWallet(page, tenant);
	// A second account, whose passkey the same user holds.
	await setConnectHints(page, { prompt: "create" });
	const creating = await openWalletPopup(page, "#connect");
	const { cdp: creatingCdp } = await addVirtualAuthenticator(creating);
	const secondPasskey = trackResidentCredentials(creatingCdp);
	await creating.getByTestId("connect-new-wallet").click();
	await closePasskeyCreated(creating);
	await expect
		.poll(async () => (await connectedAddresses(page)).length, {
			timeout: 90_000,
		})
		.toBe(2);
	const [, second] = await connectedAddresses(page);

	// Signed in with the second account; the app expects the first.
	await setConnectHints(page, { loginHint: first.address });
	const connect = await openWalletPopup(page, "#connect");
	const { cdp, authenticatorId } = await addVirtualAuthenticator(connect);
	await expect(connect.getByTestId("connect-title")).toHaveText(
		"You’re signed in with a different account",
	);
	await expect(connect.locator(".choices button").first()).toHaveAttribute(
		"data-testid",
		"connect-other-passkey",
	);

	// The only passkey offered is the wrong one again.
	await seedCredentials(cdp, authenticatorId, secondPasskey);
	await connect.getByTestId("connect-other-passkey").click();
	await expect(connect.getByTestId("account-mismatch")).toBeVisible({
		timeout: 60_000,
	});
	await expect(connect.getByTestId("account-mismatch-chosen")).toHaveText(
		short(second),
	);
	await expect(connect.getByTestId("account-mismatch-expected")).toHaveText(
		short(first.address),
	);
	// The app has not heard of it.
	expect(await connectedAddresses(page)).toHaveLength(2);

	// "Try again" with the right passkey.
	await cdp.send("WebAuthn.clearCredentials", { authenticatorId });
	await seedCredentials(cdp, authenticatorId, first.credentials);
	await connect.getByTestId("account-mismatch-retry").click();
	await expect
		.poll(() => connectedAddresses(page), { timeout: 90_000 })
		.toEqual([first.address, second, first.address]);
});

test("hints the wallet does not understand are ignored, and never block the connect", async ({
	page,
}) => {
	const { address, credentials } = await connectWallet(page, tenant);
	await setConnectHints(page, { loginHint: "maria", prompt: "login" });
	const connect = await openWalletPopup(page, "#connect");
	const { cdp, authenticatorId } = await addVirtualAuthenticator(connect);
	await seedCredentials(cdp, authenticatorId, credentials);
	await expect(connect.getByTestId("connect-title")).toHaveText(
		"Connect your account",
	);
	await connect.getByTestId("connect-primary").click();
	await expect
		.poll(() => connectedAddresses(page), { timeout: 90_000 })
		.toEqual([address, address]);
});
