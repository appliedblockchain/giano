import { expect, test } from "@playwright/test";
import { ORIGINS } from "../../origins.mjs";
import {
	addVirtualAuthenticator,
	closePasskeyCreated,
	openWalletPopup,
	seedCredentials,
	trackResidentCredentials,
} from "../helpers";

/**
 * The reference dApp's Sign-in tab: a pretend app login beside the Giano session. This runs on the
 * installed connector; `signOut()` itself is covered by app-sign-out.spec.ts on the workspace's.
 */
test("signing out of the app alone leaves the Giano session to the next user, whose app refuses the account", async ({
	page,
}) => {
	await page.goto(`${ORIGINS.demo}/#sign-in`);
	const app = page.getByTestId("app-session");
	await page.getByTestId("app-user-ana").click();
	await expect(app).toContainText("Ana");

	// A new user of the app: it asks Giano to lead with creating an account.
	const signUp = await openWalletPopup(page, "[data-testid=app-connect]");
	const { cdp } = await addVirtualAuthenticator(signUp);
	const credentials = trackResidentCredentials(cdp);
	await expect(signUp.getByTestId("connect-title")).toHaveText(
		"Create your account",
	);
	await signUp.getByTestId("connect-new-wallet").click();
	await closePasskeyCreated(signUp);
	await expect(page.getByTestId("giano-session")).toContainText("open");
	await expect(app).toContainText("Account on record");

	await page.getByTestId("app-sign-out").click();
	await expect(app).toContainText("signed out");
	await expect(page.getByTestId("app-connection")).toContainText(
		"not connected",
	);
	await expect(page.getByTestId("giano-session")).toContainText("still open");

	// Ben finds Ana's account, continues with it, and the app refuses it.
	await page.getByTestId("app-user-ben").click();
	const next = await openWalletPopup(page, "[data-testid=app-connect]");
	const second = await addVirtualAuthenticator(next);
	await seedCredentials(second.cdp, second.authenticatorId, credentials);
	await expect(next.getByTestId("connect-account")).toBeVisible();
	await next.locator("button[data-approve]").click();
	await expect(page.getByTestId("app-message")).toContainText(
		"belongs to Ana",
		{ timeout: 90_000 },
	);
	await expect(page.getByTestId("app-connection")).toContainText(
		"not connected",
	);
});
