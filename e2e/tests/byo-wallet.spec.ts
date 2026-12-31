import { expect, test } from "@playwright/test";
import {
	accountPaidUserOperation,
	addVirtualAuthenticator,
	approveConnect,
	connectWallet,
	expectOutContains,
	openActionPopup,
	openWalletPopup,
	requestPopup,
	sendWalletRequest,
	TENANTS,
	UNDESCRIBED_DATA,
	UNDESCRIBED_TARGET,
} from "./helpers";

/**
 * Tenant "byo" end-to-end: the SAME shared backend as tenant "stock", but the wallet
 * origin serves a tenant-BUILT UI (e2e/wallet-byo/, framework-free) instead of Giano's
 * wallet-web. Every assertion on the distinct labels ("Unlock with passkey",
 * "Confirm"/"Decline", "Sign it") is proof that a different UI ran the flow — if the
 * stock UI were accidentally served on this origin, this whole file fails.
 */

const tenant = TENANTS.byo;

test("connect through the BYO UI: distinct branding, pinned dApp origin, working ceremony", async ({
	page,
}) => {
	await page.goto(tenant.dappUrl);
	const popup = await openWalletPopup(page, "#connect");
	await addVirtualAuthenticator(popup);

	// this is visibly NOT the stock Giano UI
	await expect(popup.getByTestId("byo-brand")).toHaveText("BYO Wallet");
	await expect(popup.getByText("Giano")).toHaveCount(0);
	// the pinned dApp origin is shown on the consent screen
	await expect(popup.getByTestId("dapp-origin")).toHaveText(
		new URL(page.url()).origin,
	);

	await approveConnect(popup, tenant);
	await expectOutContains(page, 'accounts: ["0x');
});

test("session resume answers eth_accounts without a popup", async ({
	page,
}) => {
	await connectWallet(page, tenant);

	await page.reload();
	let popupOpened = false;
	page.on("popup", () => (popupOpened = true));
	const accounts = await page.evaluate(() =>
		window.giano.provider.request({ method: "eth_accounts" }),
	);
	expect(Array.isArray(accounts) && (accounts as string[]).length).toBeTruthy();
	expect(popupOpened).toBe(false);
});

test("send transaction through the BYO consent screen → receipt", async ({
	page,
}) => {
	const { credentials } = await connectWallet(page, tenant);

	const popup = await openActionPopup(page, "#send", credentials);
	await expect(popup.getByTestId("byo-tx")).toHaveText(tenant.ui.txHeading);
	await expect(popup.getByTestId("dapp-origin")).toHaveText(
		new URL(page.url()).origin,
	);
	await popup.getByRole("button", { name: tenant.ui.approveTx }).click();

	await expectOutContains(page, "userOpHash: 0x");
	await expectOutContains(page, "receipt:success: true");
});

test("decline returns EIP-1193 4001", async ({ page }) => {
	const { credentials } = await connectWallet(page, tenant);

	const popup = await openActionPopup(page, "#send", credentials);
	await expect(popup.getByTestId("byo-tx")).toBeVisible();
	await popup.getByRole("button", { name: tenant.ui.rejectTx }).click();
	await expectOutContains(page, "send:error: rpc:4001");
});

test("personal_sign through the BYO sign screen", async ({ page }) => {
	const { credentials } = await connectWallet(page, tenant);

	const popup = await openActionPopup(page, "#sign", credentials);
	await expect(popup.getByText("giano e2e")).toBeVisible(); // payload rendered decoded
	await popup.getByRole("button", { name: tenant.ui.sign }).click();
	await expectOutContains(page, "signature: len=");
});

// The requests below have no screen of their own in a wallet that only knows "a signature": each
// one used to show the text "undefined", or raw JSON, above a live "Sign it". The view's own
// rendering of every request, and its refusal of the ones it does not know, is in byo-views.spec.ts.

test("typed data through the BYO sign screen", async ({ page }) => {
	const { credentials } = await connectWallet(page, tenant);

	const popup = await openActionPopup(page, "#sign-typed", credentials);
	await expect(popup.getByTestId("byo-sign-typed")).toBeVisible();
	await expect(popup.getByTestId("byo-sign-payload")).toContainText(
		"hello giano",
	);
	// The domain names this session's chain: nothing to warn about.
	await expect(popup.getByTestId("byo-chain-mismatch-warning")).toHaveCount(0);
	await popup.getByRole("button", { name: tenant.ui.sign }).click();
	await expectOutContains(page, "typedSignature: len=");
});

test("typed data sent as an object with BigInts is shown in full, with its chain mismatch", async ({
	page,
}) => {
	const { credentials } = await connectWallet(page, tenant);

	const popup = await requestPopup(
		page,
		credentials,
		"eth_signTypedData_v4",
		[
			{
				domain: { name: "E2E", version: "1", chainId: 1n },
				types: { Permit: [{ name: "value", type: "uint256" }] },
				primaryType: "Permit",
				message: { value: 123456789012345678901234567890n },
			},
		],
		{ withAccount: true },
	);
	await expect(popup.getByTestId("byo-sign-payload")).toContainText(
		'"123456789012345678901234567890"',
	);
	await expect(popup.getByTestId("byo-chain-mismatch-warning")).toBeVisible();
	await expect(popup.getByTestId("byo-permit-warning")).toBeVisible();
	await expect(popup.locator("#view")).not.toContainText("undefined");
	await expect(
		popup.getByRole("button", { name: tenant.ui.sign }),
	).toBeEnabled();
	await popup.getByRole("button", { name: tenant.ui.rejectTx }).click();
	await expectOutContains(page, "eth_signTypedData_v4:error: rpc:4001");
});

test("a user operation to sign shows its decoded call and the fee the wallet can be charged", async ({
	page,
}) => {
	const { credentials } = await connectWallet(page, tenant);

	const popup = await requestPopup(page, credentials, "eth_signUserOperation", [
		accountPaidUserOperation(),
	]);
	await expect(popup.getByTestId("byo-sign-userop")).toBeVisible();
	const fee = popup.getByTestId("byo-userop-fee");
	await expect(fee).toHaveAttribute("data-payer", "account");
	await expect(fee).toContainText("0.00105 ETH");
	// The call, decoded from the callData: where it goes and what it carries.
	const view = popup.locator("#view");
	await expect(view).toContainText(new RegExp(UNDESCRIBED_TARGET, "i"));
	await expect(view).toContainText(UNDESCRIBED_DATA);
	await expect(view).not.toContainText("undefined");
	await expect(
		popup.getByRole("button", { name: tenant.ui.sign }),
	).toBeVisible();
	await popup.getByRole("button", { name: tenant.ui.rejectTx }).click();
	await expectOutContains(page, "eth_signUserOperation:error: rpc:4001");
});

test("a user operation whose fee is far above the network's is refused before any screen", async ({
	page,
}) => {
	await connectWallet(page, tenant);

	// 1,000,000 gwei a gas: the fee is the point of this operation, not its call.
	await sendWalletRequest(page, "eth_signUserOperation", [
		accountPaidUserOperation({ maxFeePerGas: "0x38d7ea4c68000" }),
	]);
	await expectOutContains(page, "eth_signUserOperation:error: rpc:-32602");
});

test("an authenticated read shows the contract and the data it asks for", async ({
	page,
}) => {
	const { credentials } = await connectWallet(page, tenant);

	const data = `0x70a08231${"00".repeat(12)}${UNDESCRIBED_TARGET.slice(2)}`;
	const popup = await requestPopup(page, credentials, "signed_eth_call", [
		{ to: UNDESCRIBED_TARGET, data },
	]);
	await expect(popup.getByTestId("byo-sign-read")).toBeVisible();
	const payload = popup.getByTestId("byo-sign-payload");
	await expect(payload).toContainText(`contract: ${UNDESCRIBED_TARGET}`);
	await expect(payload).toContainText(data);
	await expect(popup.locator("#view")).not.toContainText("undefined");
	await popup.getByRole("button", { name: tenant.ui.rejectTx }).click();
	await expectOutContains(page, "signed_eth_call:error: rpc:4001");
});

// The reference proxy BYO tenants copy must reproduce the stock wallet's frame headers
// (specs/INTEGRATION.md), on the page, a client route, the script and the styles.
test("security headers are on every BYO wallet response", async ({
	request,
}) => {
	for (const path of ["/", "/some/route", "/main.js", "/styles.css"]) {
		const response = await request.get(
			`${tenant.walletUrl.replace(/\/$/, "")}${path}`,
		);
		expect(response.ok(), path).toBeTruthy();
		const headers = response.headers();
		expect(headers["x-frame-options"], path).toBe("DENY");
		expect(headers["content-security-policy"], path).toContain(
			"frame-ancestors 'none'",
		);
		expect(headers["x-content-type-options"], path).toBe("nosniff");
		expect(headers["referrer-policy"], path).toBe("no-referrer");
		// The popup needs window.opener.
		expect(headers["cross-origin-opener-policy"], path).toBeUndefined();
	}
});
