import { type Browser, expect, type Page } from "@playwright/test";
import { CHAINS } from "../origins.mjs";
import {
	addVirtualAuthenticator,
	approveConnect,
	connectWallet,
	expectOutContains,
	openActionPopup,
	openManagePopup,
	openWalletPopup,
	seedCredentials,
	TENANTS,
	trackResidentCredentials,
	type VirtualCredential,
} from "../tests/helpers";
import { platformCall, platformSignIn } from "../tests/platform-api";

/** Steps that more than one lane takes to reach its screens. */

export const tenant = TENANTS.stock;

/** An address that is not the user's: anvil's account 1, which nothing is sent from. */
export const SOMEONE_ELSE = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

/** Long enough for an owner change to confirm on every network. */
export const CHANGE = { timeout: 120_000 };

/** Signs out on the wallet's own page: the browser still knows that it holds a passkey. */
export async function signOut(app: Page): Promise<void> {
	const wallet = await app.context().newPage();
	await wallet.goto(tenant.walletUrl);
	await wallet
		.getByRole("button", { name: "Log out (revoke session)" })
		.click();
	await expect(wallet.getByTestId("manage-sign-in")).toBeVisible();
	await wallet.close();
}

/** Ends the user's session from the tenant's side, as an app's admin does. */
export async function revokeSessions(wallet: Page): Promise<void> {
	const externalUserId = await wallet.evaluate(() =>
		localStorage.getItem("giano:external-user-id"),
	);
	const revoked = await platformCall("POST", "/v1/admin/sessions/revoke", {
		body: { externalUserId },
		headers: { authorization: `Bearer ${tenant.adminKey}` },
	});
	expect(revoked.status).toBe(200);
}

/** A new account, with its management screen open and read. */
export async function manageNewAccount(page: Page) {
	const { credentials, address } = await connectWallet(page, tenant);
	const popup = await openManagePopup(page, credentials);
	await expect(popup.getByTestId("manage-owner-row")).toHaveCount(1);
	return { credentials, address, popup };
}

/** Closes the management screen, and waits for the popup to go: until then the app reuses it. */
export async function closeManage(popup: Page): Promise<void> {
	await Promise.all([
		popup.waitForEvent("close"),
		popup.getByRole("button", { name: /^(Done|Close)$/ }).click(),
	]);
}

/** Opens the management screen, and tells which passkeys are created in it. */
export async function manageAndTrack(
	page: Page,
	credentials: VirtualCredential[],
) {
	const popup = await openWalletPopup(page, "#manage");
	const { cdp, authenticatorId } = await addVirtualAuthenticator(popup);
	await seedCredentials(cdp, authenticatorId, credentials);
	const created = trackResidentCredentials(cdp);
	return { popup, created };
}

/** Creates the account on Devnet B too, with a first transaction there. */
export async function deployOnB(
	page: Page,
	credentials: VirtualCredential[],
): Promise<void> {
	const connect = await openActionPopup(page, "#connect-chain-b", credentials);
	await approveConnect(connect, tenant);
	await expectOutContains(page, 'accountsB: ["0x');
	const send = await openActionPopup(page, "#send-chain-b", credentials);
	await send.getByRole("button", { name: tenant.ui.approveTx }).click();
	await expectOutContains(page, `"chainId":${CHAINS.b.chainId}`);
}

/** Adds a passkey made on this device, from the open management screen, and returns to the list. */
export async function addPasskey(popup: Page, name?: string): Promise<void> {
	await popup.getByTestId("manage-add-passkey").click();
	await expect(popup.getByTestId("manage-add-approve")).toBeVisible();
	if (name) await popup.getByTestId("manage-add-name").fill(name);
	await popup.getByTestId("manage-add-approve").click();
	await popup.getByTestId("manage-flow-done").click(CHANGE);
	await expect(popup.getByTestId("manage-owner-row")).toHaveCount(2);
}

/** Goes from the management list to the review of an external address, ready to approve. */
export async function reviewAddress(popup: Page): Promise<void> {
	await popup.getByTestId("manage-add-address").click();
	await popup.getByTestId("manage-address-input").fill(SOMEONE_ELSE);
	await popup.getByTestId("manage-address-continue").click();
	await popup.getByTestId("manage-address-understood").check();
}

/**
 * Asks the wallet for something the fixture dApp has no button for. The answer is not waited for: the
 * scenario ends with the popup, which refuses it.
 */
export async function requestFromApp(
	app: Page,
	credentials: VirtualCredential[],
	method: string,
	params: unknown[],
): Promise<Page> {
	const [popup] = await Promise.all([
		app.waitForEvent("popup"),
		app.evaluate(
			(request) => {
				void window.giano.provider.request(request as never).catch(() => {});
			},
			{ method, params },
		),
	]);
	await popup.waitForLoadState("domcontentloaded");
	const { cdp, authenticatorId } = await addVirtualAuthenticator(popup);
	await seedCredentials(cdp, authenticatorId, credentials);
	return popup;
}

/** Refuses the request on screen, and waits for the popup to go. */
export async function reject(popup: Page): Promise<void> {
	await Promise.all([
		popup.waitForEvent("close"),
		popup.getByRole("button", { name: /^(Reject|Close|Cancel)$/ }).click(),
	]);
}

/**
 * Another device, on the wallet's own page or a link to it: a phone with a browser and passkeys of its
 * own. Close its context when done.
 */
export async function openPhone(browser: Browser, url = tenant.walletUrl) {
	const context = await browser.newContext({
		deviceScaleFactor: 2,
		viewport: { width: 420, height: 720 },
		userAgent:
			"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
	});
	const wallet = await context.newPage();
	const { cdp } = await addVirtualAuthenticator(wallet, { synced: true });
	const credentials = trackResidentCredentials(cdp);
	await wallet.goto(url);
	return { context, wallet, credentials };
}

type InviteSettings = { enabled?: boolean; fingerprintCheck?: boolean };

/** Runs `body` with the tenant's member invites as given, then puts them back as they were. */
export async function withInvites(
	settings: InviteSettings,
	body: () => Promise<void>,
): Promise<void> {
	const authorization = `Bearer ${await platformSignIn()}`;
	const path = `/v1/platform/tenants/${tenant.slug}`;
	const read = async () => {
		const response = await platformCall("GET", path, {
			headers: { authorization },
		});
		expect(response.status).toBe(200);
		return response.json<{
			tenant: { version: number; memberInvites: Required<InviteSettings> };
		}>().tenant;
	};
	const write = async (memberInvites: InviteSettings) => {
		const { version } = await read();
		const response = await platformCall("PATCH", path, {
			body: { memberInvites },
			headers: { authorization, "if-match": `"${version}"` },
		});
		expect(response.status).toBe(200);
	};
	const { enabled, fingerprintCheck } = (await read()).memberInvites;
	await write(settings);
	try {
		await body();
	} finally {
		await write({ enabled, fingerprintCheck });
	}
}

/** The signed-in admin invites a member from the app. Returns the link the app gets to send. */
export async function invite(
	app: Page,
	credentials: VirtualCredential[],
): Promise<string> {
	const links = async () =>
		[
			...((await app.getByTestId("out").textContent()) ?? "").matchAll(
				/"inviteUrl":"([^"]+)"/g,
			),
		].map(([, url]) => url);
	const before = (await links()).length;
	const popup = await openActionPopup(app, "#invite-member", credentials);
	await popup.getByTestId("invite-approve").click();
	await expect.poll(async () => (await links()).length).toBe(before + 1);
	return (await links())[before];
}

/** A member sets up a passkey from the link on a phone of their own, and waits for the admin. */
export async function joinOnPhone(browser: Browser, inviteUrl: string) {
	const phone = await openPhone(browser, inviteUrl);
	await phone.wallet.getByTestId("join-create-passkey").click();
	await expect(phone.wallet.getByTestId("join-waiting")).toBeVisible();
	return phone;
}
