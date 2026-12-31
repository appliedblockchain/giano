import { expect, type Page, test } from "@playwright/test";
import {
	addVirtualAuthenticator,
	approveConnect,
	connectWallet,
	dappOutcome,
	openManagePopup,
	openRequest,
	openWalletPopup,
	readConnectedAddress,
	seedCredentials,
	TENANTS,
} from "./helpers";
import { platformCall, platformSignIn } from "./platform-api";

/**
 * The wallet session lifecycle as the user meets it (G5, openspec change session-lifecycle):
 * sign out everywhere, and a session a tenant admin revoked. Idle expiry and the per-user cap
 * are covered in wallet-api's tests, where time can be moved.
 */

const tenant = TENANTS.stock;

/** An authenticated management action: renaming the current passkey. */
async function rename(popup: Page, name: string) {
	await popup.getByTestId("manage-rename").click();
	await popup.getByTestId("manage-rename-input").fill(name);
	await popup.getByTestId("manage-rename-save").click();
}

test("sign out everywhere ends the session on the other device too", async ({
	page,
	browser,
}) => {
	const { credentials, address } = await connectWallet(page, tenant);
	const popup = await openManagePopup(page, credentials);
	await expect(popup.getByTestId("settings-address")).toHaveText(address);

	// A second device: its own browser, the same passkey, signed in on the wallet origin.
	const other = await browser.newContext();
	try {
		const device = await other.newPage();
		await device.goto(tenant.walletUrl);
		const { cdp, authenticatorId } = await addVirtualAuthenticator(device);
		await seedCredentials(cdp, authenticatorId, credentials);
		await device.getByTestId("manage-sign-in").click();
		await expect(device.getByTestId("settings-address")).toHaveText(address);

		await popup.getByTestId("manage-logout-all").click();
		await expect(popup.getByTestId("manage-notice")).toHaveText(
			"You're signed out on every device.",
		);

		await rename(device, "after sign-out everywhere");
		await expect(device.getByTestId("manage-notice")).toHaveText(
			"Your session ended. Sign in again.",
		);
		await expect(device.getByTestId("manage-sign-in")).toBeVisible();
	} finally {
		await other.close();
	}
});

test("a tenant admin revokes the user's sessions, and the wallet asks for a sign-in", async ({
	page,
}) => {
	const { credentials, address } = await connectWallet(page, tenant);
	const popup = await openManagePopup(page, credentials);
	await expect(popup.getByTestId("settings-address")).toHaveText(address);
	const externalUserId = await popup.evaluate(() =>
		localStorage.getItem("giano:external-user-id"),
	);
	expect(externalUserId).toBeTruthy();

	const revoked = await platformCall("POST", "/v1/admin/sessions/revoke", {
		body: { externalUserId },
		headers: { authorization: `Bearer ${tenant.adminKey}` },
	});
	expect(revoked.status).toBe(200);
	expect(revoked.json<{ revoked: number }>().revoked).toBeGreaterThanOrEqual(1);

	await rename(popup, "after revocation");
	await expect(popup.getByTestId("manage-notice")).toHaveText(
		"Your session ended. Sign in again.",
	);
	await expect(popup.getByTestId("manage-sign-in")).toBeVisible();

	// The refused rename changed nothing: signed back in, the passkey keeps its old name.
	await popup.getByTestId("manage-sign-in").click();
	await expect(popup.getByTestId("settings-address")).toHaveText(address);
	await expect(popup.getByTestId("manage-owner-name").first()).toBeVisible();
	await expect(
		popup
			.getByTestId("manage-owner-name")
			.filter({ hasText: "after revocation" }),
	).toHaveCount(0);

	// The revocation is in the tenant's history, attributed to the admin key.
	const token = await platformSignIn();
	const history = await platformCall(
		"GET",
		`/v1/platform/tenants/${tenant.slug}/history`,
		{ headers: { authorization: `Bearer ${token}` } },
	);
	expect(history.status).toBe(200);
	type HistoryEntry = { action: string; detail: { value?: string } | null };
	const entry = history
		.json<{ entries: HistoryEntry[] }>()
		.entries.find(
			(row: HistoryEntry) =>
				row.action === "user-sessions-revoke" &&
				row.detail?.value === externalUserId,
		);
	expect(entry).toMatchObject({
		actor: expect.stringMatching(/^tenant-admin-key:/),
		detail: {
			selector: "externalUserId",
			revoked: revoked.json<{ revoked: number }>().revoked,
		},
	});
});

test("a session revoked while a transaction is on screen: the wallet says so, the app is told to reconnect, and reconnecting works", async ({
	page,
}) => {
	const { credentials, address } = await connectWallet(page, tenant);
	// The review screen is up and asks whether the fee is covered; the session ends at that moment.
	let revoked = 0;
	await page.context().route("**/v1/paymaster", async (route) => {
		const response = await platformCall("POST", "/v1/admin/sessions/revoke", {
			body: { walletAddress: address },
			headers: { authorization: `Bearer ${tenant.adminKey}` },
		});
		revoked += response.json<{ revoked: number }>().revoked;
		await route.continue();
	});

	const send = {
		method: "eth_sendTransaction",
		params: [{ to: address, value: "0x0" }],
	};
	const ended = await openRequest(page, credentials, send);
	await expect(ended.popup.getByTestId("session-ended")).toBeVisible({
		timeout: 30_000,
	});
	expect(revoked).toBeGreaterThanOrEqual(1);
	await page.context().unroute("**/v1/paymaster");
	await expect(
		ended.popup.getByRole("button", { name: tenant.ui.approveTx }),
	).toHaveCount(0);
	await ended.popup.getByRole("button", { name: "Close" }).click();
	// 4100, not 4001: the user did not refuse.
	expect(await dappOutcome(page, ended.label, "error")).toMatch(/^4100 /);

	// The same passkey signs back in to the same account, and the transaction goes through.
	await page.reload();
	await page.evaluate(() => window.giano.provider.disconnect());
	const popup = await openWalletPopup(page, "#connect");
	const { cdp, authenticatorId } = await addVirtualAuthenticator(popup);
	await seedCredentials(cdp, authenticatorId, credentials);
	await approveConnect(popup, tenant);
	await expect(page.getByTestId("out")).toContainText('accounts: ["0x');
	expect(await readConnectedAddress(page)).toBe(address);
	const again = await openRequest(page, credentials, send);
	await again.popup
		.getByRole("button", { name: tenant.ui.approveTx })
		.click({ timeout: 30_000 });
	expect(await dappOutcome(page, again.label, "success")).toBe("true");
});
