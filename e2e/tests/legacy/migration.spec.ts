import { type CDPSession, expect, type Page, test } from "@playwright/test";
import { ORIGINS } from "../../origins.mjs";
import {
	openWalletPopup,
	seedCredentials,
	trackResidentCredentials,
	type VirtualCredential,
} from "../helpers";

/**
 * The legacy-migration reference app (demos/legacy-migration) on the real stack, with the compose
 * `legacy` profile: a user of a first-generation Giano wallet embedded in "Escrow Market" moves to
 * Next Gen Giano, keeping their address, balance and escrow, then uses the stock Giano wallet
 * through the connector SDK. Run with `pnpm test:legacy`.
 *
 * Passkeys are CDP virtual authenticators: one on the app's page (its first-generation passkeys,
 * RP ID escrow.localhost), and one on each Giano wallet pop-up (RP ID wallet.localhost), seeded with
 * the Giano passkey created during the move.
 */

async function authenticator(
	page: Page,
	userVerification: boolean,
): Promise<{ cdp: CDPSession; authenticatorId: string }> {
	const cdp = await page.context().newCDPSession(page);
	await cdp.send("WebAuthn.enable");
	const { authenticatorId } = await cdp.send(
		"WebAuthn.addVirtualAuthenticator",
		{
			options: {
				protocol: "ctap2",
				transport: "internal",
				hasResidentKey: true,
				hasUserVerification: userVerification,
				isUserVerified: userVerification,
				automaticPresenceSimulation: true,
			},
		},
	);
	return { cdp, authenticatorId };
}

const activity = (page: Page, kind: "ok" | "error", text: string | RegExp) =>
	page
		.locator(`#activity li[data-kind=${kind}]`)
		.filter({ hasText: text })
		.first();

async function expectActivity(
	page: Page,
	kind: "ok" | "error",
	text: string | RegExp,
) {
	await expect(activity(page, kind, text)).toBeVisible({ timeout: 90_000 });
}

/** Creates an account, deploys it with a transfer, and opens and funds a 100 dUSD escrow. */
async function legacyUserWithEscrow(page: Page, presenceOnly: boolean) {
	await page.goto(ORIGINS.escrow);
	await authenticator(page, !presenceOnly);
	await page.fill("#name", presenceOnly ? "Pat" : "Alex");
	if (presenceOnly) await page.getByTestId("presence-only").check();
	await page.getByTestId("create-account").click();
	await expectActivity(page, "ok", "Account ready");
	await page.getByTestId("send").click();
	await expectActivity(
		page,
		"ok",
		/Send 10 dUSD to the freelancer: done.*EntryPoint v0\.7/,
	);
	await expect(page.getByTestId("account-generation")).toContainText(
		"first-generation",
	);
	await page.getByTestId("open-escrow").click();
	await expectActivity(page, "ok", "Escrow opened");
	await page.getByTestId("fund-escrow").click();
	await expectActivity(page, "ok", "Fund the escrow: done");
	await expect(page.getByTestId("escrow-state")).toHaveText("Funded");
	await expect(page.getByTestId("account-dollars")).toHaveText("890 dUSD");
	return (await page.getByTestId("account-address").textContent()) as string;
}

/** The move: Giano passkey in the stock wallet's import page, fingerprint check, one v0.7 confirm. */
async function moveToGiano(page: Page): Promise<VirtualCredential[]> {
	const importPage = await openWalletPopup(page, "[data-testid=start-move]");
	expect(new URL(importPage.url()).origin).toBe(ORIGINS.wallet);
	const { cdp } = await authenticator(importPage, true);
	const gianoCredentials = trackResidentCredentials(cdp);
	await importPage.getByTestId("import-create-passkey").click();
	const fingerprint = (await importPage
		.getByTestId("import-fingerprint")
		.textContent()) as string;
	expect(fingerprint).toMatch(/^[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$/);
	// The app shows the fingerprint of the key it is about to sign for: the same one.
	await expect(page.getByTestId("move-fingerprint")).toHaveText(fingerprint, {
		timeout: 30_000,
	});
	await importPage.close();

	await page.getByTestId("confirm-move").click();
	await expectActivity(page, "ok", /Move to Giano .*: done/);
	await expectActivity(page, "ok", "Giano now recognises your wallet");
	await expect(page.getByTestId("account-generation")).toContainText(
		"Next Gen",
	);
	await expect(page.getByTestId("owners").locator("li")).toHaveText([
		"#0 Escrow Market passkey",
		"#1 Giano passkey",
	]);
	expect(gianoCredentials).toHaveLength(1);
	return gianoCredentials;
}

/** Opens a stock-wallet pop-up from the app, with the Giano passkey on its authenticator. */
async function gianoPopup(
	page: Page,
	trigger: string,
	credentials: VirtualCredential[],
) {
	const popup = await openWalletPopup(page, trigger);
	const { cdp, authenticatorId } = await authenticator(popup, true);
	await seedCredentials(cdp, authenticatorId, credentials);
	return popup;
}

test("a first-generation wallet moves to Next Gen Giano and keeps its address, balance and escrow", async ({
	page,
}) => {
	const address = await legacyUserWithEscrow(page, false);
	const gianoCredentials = await moveToGiano(page);
	await expect(page.getByTestId("account-address")).toHaveText(address);
	await expect(page.getByTestId("account-dollars")).toHaveText("890 dUSD");
	await expect(page.getByTestId("escrow-state")).toHaveText("Funded");

	// Next Gen through the connector SDK: connecting signs in with the Giano passkey.
	const connect = await gianoPopup(
		page,
		"[data-testid=giano-connect]",
		gianoCredentials,
	);
	await connect.getByRole("button", { name: "Continue with passkey" }).click();
	await expect(page.getByTestId("giano-address")).toHaveText(address, {
		timeout: 60_000,
	});
	await expectActivity(page, "ok", "the same address as before the move");

	// The escrow the first-generation wallet funded is released by the Giano wallet, sponsored.
	const release = await gianoPopup(
		page,
		"[data-testid=giano-release]",
		gianoCredentials,
	);
	await release.getByRole("button", { name: "Approve" }).click();
	await expectActivity(
		page,
		"ok",
		/Release the escrow to the freelancer: done.*sponsored by Giano/,
	);
	await expect(page.getByTestId("escrow-state")).toHaveText("Released");

	const send = await gianoPopup(
		page,
		"[data-testid=giano-send]",
		gianoCredentials,
	);
	await send.getByRole("button", { name: "Approve" }).click();
	await expectActivity(
		page,
		"ok",
		/Send 10 dUSD to the freelancer: done \(Giano wallet.*sponsored by Giano/,
	);
	await expect(page.getByTestId("account-dollars")).toHaveText("880 dUSD");

	// A new escrow is opened and funded from the Giano wallet: two confirmations, each sponsored,
	// because the stock wallet signs one transaction per request.
	await page.getByTestId("giano-open-escrow").click();
	await expect(page.getByTestId("escrow")).toHaveCount(2, { timeout: 30_000 });
	const approve = await gianoPopup(
		page,
		"[data-testid=giano-approve-escrow]",
		gianoCredentials,
	);
	await approve.getByRole("button", { name: "Approve" }).click();
	await expectActivity(
		page,
		"ok",
		/Fund the escrow, 1 of 2.*: done.*sponsored by Giano/,
	);
	const fund = await gianoPopup(
		page,
		"[data-testid=giano-fund-escrow]",
		gianoCredentials,
	);
	await fund.getByRole("button", { name: "Approve" }).click();
	await expectActivity(
		page,
		"ok",
		/Fund the escrow, 2 of 2.*: done.*sponsored by Giano/,
	);
	await expect(page.getByTestId("escrow-state")).toHaveText([
		"Released",
		"Funded",
	]);
	await expect(page.getByTestId("account-dollars")).toHaveText("780 dUSD");

	// The account switched EntryPoints at one moment: the first-generation way is refused.
	await page.getByTestId("old-way").click();
	await expectActivity(page, "error", /Send the old way .*: refused.*AA23/);

	// The first-generation passkey verified the user, so it can still sign as an owner on Next Gen.
	await page.getByTestId("check-old-passkey").click();
	await expectActivity(page, "ok", "can still sign for this wallet");
});

test("a presence-only first-generation passkey moves the wallet, then can no longer sign for it", async ({
	page,
}) => {
	await legacyUserWithEscrow(page, true);
	await expectActivity(page, "ok", /Send 10 dUSD.*UV flag NOT set/);
	await moveToGiano(page);

	// Next Gen requires the user-verification flag: the old key is still listed, but refused.
	await page.getByTestId("check-old-passkey").click();
	await expectActivity(page, "error", /can no longer sign.*UV flag NOT set/);
	await expect(page.getByTestId("owners").locator("li")).toHaveCount(2);
});
