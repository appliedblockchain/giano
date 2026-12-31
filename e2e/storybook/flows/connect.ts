import { expect, type Page } from "@playwright/test";
import { CHAINS } from "../../origins.mjs";
import {
	addVirtualAuthenticator,
	approveConnect,
	connectWallet,
	expectOutContains,
	openActionPopup,
	openWalletPopup,
	seedCredentials,
	TENANTS,
	trackResidentCredentials,
} from "../../tests/helpers";
import { fail, hold } from "../conditions";
import { defineLane } from "../lane";

const tenant = TENANTS.stock;

/** An account that is not the user's: what the app says it expected. */
const SOMEONE_ELSE = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

/** Cancels, and waits for the popup to go: until then the app reuses it, and Connect opens no other. */
async function cancel(popup: Page) {
	await Promise.all([
		popup.waitForEvent("close"),
		popup.getByTestId("connect-cancel").click(),
	]);
}

/** What the app asks of its next connects: which account it expects, and what to start with. */
const askFor = (
	app: Page,
	hints: {
		loginHint?: `0x${string}`;
		prompt?: "create" | "select_account";
	},
) =>
	app.evaluate((given) => {
		Object.assign(window.giano, {
			loginHint: undefined,
			prompt: undefined,
			...given,
		});
	}, hints);

/** Signs out on the wallet's own page: the browser still knows that it holds a passkey. */
async function signOut(app: Page): Promise<void> {
	const wallet = await app.context().newPage();
	await wallet.goto(tenant.walletUrl);
	await wallet
		.getByRole("button", { name: "Log out (revoke session)" })
		.click();
	await expect(wallet.getByTestId("manage-sign-in")).toBeVisible();
	await wallet.close();
}

export const connect = defineLane({
	id: "connect",
	title: "Connect",
	summary:
		"A user presses Connect in an app. The app gets the account's address, and nothing else.",
	screens: {
		app: {
			title: "The app asks to connect",
			description: "The user presses Connect in the app.",
			app: true,
		},
		waiting: {
			title: "Waiting for the app",
			description:
				"The popup is open and has no request to show yet. Usually visible for a moment only.",
		},
		"new-device": {
			title: "First time in this browser",
			description:
				"No one has signed in here before. The user creates an account, or signs in with a passkey they have on another device or in a password manager.",
		},
		"held-passkey": {
			title: "Welcome back",
			description:
				"Someone signed in here before and signed out. Signing in comes first, and a new account is for a second, separate one.",
		},
		"phone-guidance": {
			title: "Welcome back, phone preferred",
			description:
				"The same screen when the wallet is set up to prefer passkeys on a phone: a line above says what the browser may offer.",
			simulated: "The wallet's configuration prefers phone passkeys.",
		},
		"signed-in": {
			title: "Already signed in",
			description:
				"The screen names the account that is signed in. The user continues with it, picks another passkey, or creates a new account.",
		},
		"account-unknown": {
			title: "Signed in, account not checked",
			description:
				"The wallet could not read which account is signed in, and says so. The user can still continue.",
			simulated: "The wallet's server fails to answer who is signed in.",
		},
		"choose-account": {
			title: "The app asks which account",
			description:
				"The app asked the user to choose, so another passkey comes first.",
		},
		"sign-up": {
			title: "The app asks for a new account",
			description:
				"The app is signing up a new user while someone else is signed in. Creating an account comes first, and the screen warns whose account is in use.",
		},
		"other-account": {
			title: "Not the account the app expects",
			description:
				"The app expected another account than the one signed in. The user hears it before any passkey prompt.",
		},
		prompt: {
			title: "Passkey prompt",
			description:
				"The browser asks for the passkey in its own window, and the popup says what to do.",
		},
		ready: {
			title: "Account ready, not backed up",
			description:
				"A new account was created. The user can name the passkey, and is warned that it exists only on this device.",
		},
		"ready-synced": {
			title: "Account ready, synced",
			description:
				"The same step when the passkey is saved in a password manager that syncs.",
		},
		"wrong-account": {
			title: "Another account's passkey",
			description:
				"The user picked a passkey of an account the app did not expect. They try again, or continue with it.",
		},
		refused: {
			title: "Passkey not accepted on this network",
			description:
				"The passkey was added to the account before the account existed on this network, so it does not work here. The screen says how to fix it.",
		},
		"name-failed": {
			title: "Name not saved",
			description:
				"The account works, and the name can be set later when managing the account.",
			simulated: "The wallet's server fails to save the name.",
			// Next to "Account ready, not backed up", which leads here.
			row: 3,
		},
		back: {
			title: "Back to the app",
			description:
				"The popup closes. The app has the address, or knows that the user did not connect.",
			app: true,
		},
	},
	arrows: [
		["app", "waiting", "Connect"],
		["waiting", "new-device", "new here"],
		["waiting", "held-passkey", "was here before"],
		["waiting", "phone-guidance", "phones preferred"],
		["waiting", "signed-in", "signed in"],
		["waiting", "account-unknown", "account not read"],
		["waiting", "choose-account", "app: choose"],
		["waiting", "sign-up", "app: new user"],
		["waiting", "other-account", "app: other account"],
		["new-device", "prompt", "Create or sign in"],
		["held-passkey", "prompt", "Sign in or create"],
		["phone-guidance", "prompt", "Sign in or create"],
		["signed-in", "prompt", "Any choice"],
		["account-unknown", "prompt", "Any choice"],
		["choose-account", "prompt", "Any choice"],
		["sign-up", "prompt", "Create"],
		["other-account", "prompt", "Use another passkey"],
		["prompt", "ready", "new account"],
		["prompt", "ready-synced", "new, synced passkey"],
		["prompt", "back", "signed in"],
		["prompt", "wrong-account", "other account"],
		["prompt", "refused", "not an owner here"],
		["ready", "name-failed", "Done, save fails"],
		["ready", "back", "Done or Skip"],
		["ready-synced", "back", "Done or Skip"],
		["wrong-account", "prompt", "Try again"],
		["wrong-account", "back", "Continue or Cancel"],
		["refused", "back", "Close"],
		["name-failed", "back", "Continue"],
	],
	scenarios: [
		{
			name: "a new user creates an account, and the name cannot be saved",
			run: async ({ page, shot }) => {
				await page.goto(tenant.dappUrl);
				const popup = await openWalletPopup(page, "#connect");
				await addVirtualAuthenticator(popup);
				await expect(popup.getByTestId("connect-new-wallet")).toBeVisible();
				await shot("new-device", popup);

				const api = await hold(popup, "**/api/v1/**");
				await popup.getByTestId("connect-new-wallet").click();
				await expect(popup.locator(".status")).toContainText("passkey prompt");
				await shot("prompt", popup);
				await api.release();

				await expect(
					popup.getByTestId("passkey-created-not-synced"),
				).toBeVisible({ timeout: 90_000 });
				await shot("ready", popup);

				await fail(popup, "**/v1/me/credentials/*");
				await popup.getByTestId("passkey-created-save").click();
				await expect(popup.getByTestId("passkey-created-error")).toBeVisible();
				await shot("name-failed", popup);
			},
		},
		{
			name: "a new user's passkey is synced",
			run: async ({ page, shot }) => {
				await page.goto(tenant.dappUrl);
				const popup = await openWalletPopup(page, "#connect");
				await addVirtualAuthenticator(popup, { synced: true });
				await popup.getByTestId("connect-new-wallet").click();
				await expect(popup.getByTestId("passkey-created-synced")).toBeVisible({
					timeout: 90_000,
				});
				await shot("ready-synced", popup);
			},
		},
		{
			name: "someone is signed in, and the app asks for different things",
			run: async ({ page, shot }) => {
				await connectWallet(page, tenant);

				// The popup asks wallet-api who is signed in before it shows the request.
				const me = await hold(page.context(), "**/v1/me");
				const popup = await openWalletPopup(page, "#connect");
				await expect(popup.locator(".status")).toContainText(
					"Waiting for a request from",
				);
				await shot("waiting", popup);
				await me.release();
				await expect(popup.getByTestId("connect-account")).toBeVisible();
				await shot("signed-in", popup);
				await cancel(popup);

				for (const [prompt, id, title] of [
					["select_account", "choose-account", "Choose an account"],
					["create", "sign-up", "Create your account"],
				] as const) {
					await askFor(page, { prompt });
					const asked = await openWalletPopup(page, "#connect");
					await expect(asked.getByTestId("connect-title")).toHaveText(title);
					await shot(id, asked);
					await cancel(asked);
				}
			},
		},
		{
			name: "the wallet cannot read who is signed in",
			run: async ({ page, shot }) => {
				await connectWallet(page, tenant);
				await fail(page.context(), "**/v1/me");
				const popup = await openWalletPopup(page, "#connect");
				await expect(
					popup.getByTestId("connect-account-unknown"),
				).toBeVisible();
				await shot("account-unknown", popup);
			},
		},
		{
			name: "the app expects another account",
			run: async ({ page, shot }) => {
				const { credentials } = await connectWallet(page, tenant);
				await askFor(page, { loginHint: SOMEONE_ELSE });
				const popup = await openActionPopup(page, "#connect", credentials);
				await expect(popup.getByTestId("connect-title")).toHaveText(
					"You’re signed in with a different account",
				);
				await shot("other-account", popup);
				await popup.getByTestId("connect-other-passkey").click();
				await expect(popup.getByTestId("account-mismatch")).toBeVisible({
					timeout: 60_000,
				});
				await shot("wrong-account", popup);
			},
		},
		{
			name: "a user who signed out comes back",
			run: async ({ page, shot }) => {
				await connectWallet(page, tenant);
				await signOut(page);
				const popup = await openWalletPopup(page, "#connect");
				await expect(popup.getByTestId("connect-explanation")).toContainText(
					"Welcome back",
				);
				await shot("held-passkey", popup);
				await cancel(popup);

				await page
					.context()
					.route(`${tenant.walletUrl}/config.json`, async (route) => {
						const response = await route.fetch();
						await route.fulfill({
							response,
							json: {
								...(await response.json()),
								passkeyDevicePreference: "prefer-mobile",
							},
						});
					});
				const guided = await openWalletPopup(page, "#connect");
				await expect(
					guided.getByTestId("passkey-device-guidance"),
				).toBeVisible();
				await shot("phone-guidance", guided);
			},
		},
		{
			name: "a second passkey is refused on a network the account reached later",
			run: async ({ browser, page, shot }) => {
				const { credentials } = await connectWallet(page, tenant);

				// A second passkey, added while the account exists on no other network than Devnet A.
				const manage = await openWalletPopup(page, "#manage");
				const holder = await addVirtualAuthenticator(manage);
				await seedCredentials(holder.cdp, holder.authenticatorId, credentials);
				const added = trackResidentCredentials(holder.cdp);
				await manage.getByTestId("manage-add-passkey").click();
				await manage.getByTestId("manage-add-approve").click();
				await expect(manage.getByTestId("manage-flow-done")).toBeVisible({
					timeout: 90_000,
				});
				const second = added.filter(
					({ credentialId }) => credentialId !== credentials[0].credentialId,
				);
				expect(second).toHaveLength(1);
				await manage.close();

				// The first passkey's transaction then creates the account on Devnet B, with that passkey alone.
				const connectB = await openActionPopup(
					page,
					"#connect-chain-b",
					credentials,
				);
				await approveConnect(connectB, tenant);
				await expectOutContains(page, 'accountsB: ["0x');
				const send = await openActionPopup(page, "#send-chain-b", credentials);
				await send.getByRole("button", { name: tenant.ui.approveTx }).click();
				await expectOutContains(page, `"chainId":${CHAINS.b.chainId}`);

				// The second passkey, in a browser of its own.
				const other = await browser.newContext({ deviceScaleFactor: 2 });
				try {
					const app = await other.newPage();
					await app.goto(tenant.dappUrl);
					const popup = await openWalletPopup(app, "#connect-chain-b");
					const authenticator = await addVirtualAuthenticator(popup);
					await seedCredentials(
						authenticator.cdp,
						authenticator.authenticatorId,
						second,
					);
					await popup.getByTestId("connect-existing-passkey").click();
					await expect(popup.getByTestId("connect-refused")).toBeVisible({
						timeout: 60_000,
					});
					await shot("refused", popup);
				} finally {
					await other.close();
				}
			},
		},
	],
});
