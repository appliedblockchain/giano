import { expect, test } from "@playwright/test";
import {
	accountPaidUserOperation,
	addVirtualAuthenticator,
	approveConnect,
	connectButton,
	connectWallet,
	expectOutContains,
	openActionPopup,
	openWalletPopup,
	requestPopup,
	seedCredentials,
	sendWalletRequest,
	TENANTS,
	UNDESCRIBED_DATA,
} from "./helpers";

/**
 * Full two-origin flows for tenant "stock" (the Stock Wallet, wallet-web): the dApp
 * Fixture uses ONLY the connector; the popup page on the wallet origin runs the
 * ceremonies against a CDP virtual authenticator.
 * Requires the e2e stack (deploy/docker-compose.e2e.yml) to be up.
 *
 * The wallet popup is EPHEMERAL: it closes itself once each connect/sign/transaction
 * resolves. Every later dApp action opens a fresh popup, and the wallet silently
 * restores the connected account from its persisted session (no extra passkey prompt
 * beyond the one needed to actually sign). Because CDP virtual authenticators are
 * per-page, the resident passkey minted during connect is captured and re-seeded into
 * each new popup's authenticator (see helpers).
 */

const tenant = TENANTS.stock;

test("create wallet + connect through the popup pins the dApp origin", async ({
	page,
}) => {
	await page.goto("/");
	const popup = await openWalletPopup(page, "#connect");
	await addVirtualAuthenticator(popup);
	await expect(popup.getByText(new URL(page.url()).origin)).toBeVisible();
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

test("send transaction: fresh popup silently restores, consent approve → receipt", async ({
	page,
}) => {
	const { credentials } = await connectWallet(page, tenant);

	const popup = await openActionPopup(page, "#send", credentials);
	await expect(popup.getByText(tenant.ui.txHeading)).toBeVisible();
	await expect(popup.getByText(new URL(page.url()).origin)).toBeVisible();
	await popup.getByRole("button", { name: tenant.ui.approveTx }).click();

	await expectOutContains(page, "userOpHash: 0x");
	await expectOutContains(page, "receipt:success: true");
});

test("reject returns EIP-1193 4001", async ({ page }) => {
	const { credentials } = await connectWallet(page, tenant);

	const popup = await openActionPopup(page, "#send", credentials);
	await expect(popup.getByText(tenant.ui.txHeading)).toBeVisible();
	await popup.getByRole("button", { name: tenant.ui.rejectTx }).click();
	await expectOutContains(page, "send:error: rpc:4001");
});

test("personal_sign and typed data through consent", async ({ page }) => {
	const { credentials } = await connectWallet(page, tenant);

	const signPopup = await openActionPopup(page, "#sign", credentials);
	// Scoped to the payload box rather than the whole page: the wallet's brand header carries the
	// tenant's name ("Giano E2E"), so a bare text match would also hit the chrome and prove nothing
	// about what is being signed.
	await expect(signPopup.getByTestId("sign-payload")).toHaveText("giano e2e");
	await signPopup.getByRole("button", { name: tenant.ui.sign }).click();
	await expectOutContains(page, "signature: len=");

	const typedPopup = await openActionPopup(page, "#sign-typed", credentials);
	await expect(typedPopup.getByTestId("sign-payload")).toContainText(
		"hello giano",
	);
	await typedPopup.getByRole("button", { name: tenant.ui.sign }).click();
	await expectOutContains(page, "typedSignature: len=");
});

test("typed data sent as an object with BigInts is shown in full, never '[object Object]'", async ({
	page,
}) => {
	const { credentials } = await connectWallet(page, tenant);

	// A dApp may send typedData as a structured-cloned object rather than a JSON string; a BigInt
	// in it must not knock the consent screen back to "[object Object]" with Sign still live.
	const [popup] = await Promise.all([
		page.waitForEvent("popup"),
		page.evaluate(() => {
			void window.giano.provider
				.request({ method: "eth_accounts" })
				.then((accounts) =>
					window.giano.provider.request({
						method: "eth_signTypedData_v4",
						params: [
							(accounts as string[])[0],
							{
								domain: { name: "E2E", version: "1", chainId: 1n },
								types: { Permit: [{ name: "value", type: "uint256" }] },
								primaryType: "Permit",
								message: { value: 123456789012345678901234567890n },
							},
						],
					}),
				)
				.catch(() => {});
		}),
	]);
	await popup.waitForLoadState("domcontentloaded");
	const { cdp, authenticatorId } = await addVirtualAuthenticator(popup);
	await seedCredentials(cdp, authenticatorId, credentials);

	const payload = popup.getByTestId("sign-payload");
	await expect(payload).toContainText('"123456789012345678901234567890"');
	await expect(payload).not.toContainText("[object Object]");
	// The domain's BigInt chain (1) differs from the session's, so the mismatch is still shown.
	await expect(popup.getByTestId("chain-mismatch-warning")).toBeVisible();
	await expect(
		popup.getByRole("button", { name: tenant.ui.sign }),
	).toBeEnabled();
	await popup.getByRole("button", { name: tenant.ui.rejectTx }).click();
});

test("a user operation to sign shows the fee the account can be charged, beside its call", async ({
	page,
}) => {
	const { credentials } = await connectWallet(page, tenant);

	// Built by hand, as an application can: the wallet did not price this operation.
	const popup = await requestPopup(page, credentials, "eth_signUserOperation", [
		accountPaidUserOperation(),
	]);
	const fee = popup.getByTestId("userop-fee");
	await expect(fee).toHaveAttribute("data-payer", "account");
	await expect(popup.getByTestId("userop-fee-amount")).toHaveText(
		"0.00105 ETH",
	);
	await expect(fee).toContainText("paid from your account");
	await expect(popup.getByTestId("userop-call")).toHaveCount(1);
	await expect(popup.getByTestId("userop-calls")).toContainText(
		UNDESCRIBED_DATA,
	);
	await expect(
		popup.getByRole("button", { name: tenant.ui.sign }),
	).toBeEnabled();
	await popup.getByRole("button", { name: tenant.ui.rejectTx }).click();
	await expectOutContains(page, "eth_signUserOperation:error: rpc:4001");
});

test("a user operation whose fee is far above the network's is refused before consent", async ({
	page,
}) => {
	await connectWallet(page, tenant);

	// 1,000,000 gwei a gas, paid by the account to whoever bundles the operation.
	await sendWalletRequest(page, "eth_signUserOperation", [
		accountPaidUserOperation({ maxFeePerGas: "0x38d7ea4c68000" }),
	]);
	await expectOutContains(page, "eth_signUserOperation:error: rpc:-32602");
});

test("hostile-origin message injection is ignored by the popup", async ({
	page,
}) => {
	await page.goto("/");
	const popup = await openWalletPopup(page, "#connect");
	await addVirtualAuthenticator(popup);
	// Inject only once the dApp's real connect request holds the popup's one request slot. Sent
	// earlier, the forged message can take the slot first, the real connect is refused ("another
	// request is already pending") and the consent screen never shows.
	const consent = connectButton(popup, tenant);
	await expect(consent).toBeVisible();

	await page.evaluate(() => {
		const w = window.open("", "giano-wallet");
		w?.postMessage(
			{
				giano: 1,
				id: "01FORGEDMSG000000000000000",
				type: "rpc",
				payload: { method: "eth_requestAccounts" },
			},
			"*",
		);
	});

	// consent still required — nothing auto-approved, and the real request is still pending
	await expect(consent).toBeVisible();
	await expect(page.getByTestId("out")).not.toContainText(
		/accounts: \[|connect:error/,
	);
});

test("ROR well-known is served on the wallet origin", async ({ request }) => {
	const response = await request.get(
		`${tenant.walletUrl}/.well-known/webauthn`,
	);
	expect(response.ok()).toBeTruthy();
	const body = (await response.json()) as { origins: string[] };
	expect(Array.isArray(body.origins)).toBe(true);
});

// A location with an add_header of its own drops the server's headers unless they are merged
// (`add_header_inherit merge` in services/wallet-web/docker/nginx.conf.template), so /config.json
// and /assets/ are checked as well as the page and a client route.
test("security headers are on every wallet response, including config and assets", async ({
	request,
}) => {
	const index = await (await request.get(tenant.walletUrl)).text();
	const asset = /\/assets\/[^"]+\.js/.exec(index)?.[0];
	expect(asset).toBeDefined();

	for (const path of ["/", "/config.json", asset as string, "/some/route"]) {
		const response = await request.get(`${tenant.walletUrl}${path}`);
		expect(response.ok(), path).toBeTruthy();
		const headers = response.headers();
		expect(headers["x-frame-options"], path).toBe("DENY");
		expect(headers["content-security-policy"], path).toContain(
			"frame-ancestors 'none'",
		);
		expect(headers["x-content-type-options"], path).toBe("nosniff");
		expect(headers["referrer-policy"], path).toBe("no-referrer");
	}
});

test("popup-blocked path yields a typed error", async ({ browser }) => {
	const context = await browser.newContext();
	const page = await context.newPage();
	await page.addInitScript(() => {
		window.open = () => null;
	});
	await page.goto(tenant.dappUrl);
	await page.click("#connect");
	await expectOutContains(page, "connect:error:", 15_000);
	await context.close();
});
