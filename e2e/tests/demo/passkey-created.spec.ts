import { expect, type Page, test } from "@playwright/test";
import { ORIGINS } from "../../origins.mjs";
import {
	addVirtualAuthenticator,
	connectButton,
	openWalletPopup,
	TENANTS,
} from "../helpers";

/**
 * openspec passkey-naming-ux: a connect that creates a wallet shows "Your account is ready" before
 * the application hears back. The user can name the passkey there, and is warned when it does not
 * sync. Runs on the reference demo (`pnpm test:demo`), tenant `stock`.
 */
const tenant = TENANTS.stock;

async function createWallet(page: Page, { synced }: { synced: boolean }) {
	await page.goto(ORIGINS.demo);
	const popup = await openWalletPopup(page, "[data-testid=connect]");
	await addVirtualAuthenticator(popup, { synced });
	await connectButton(popup, tenant).click();
	await expect(popup.getByTestId("passkey-created")).toBeVisible({
		timeout: 90_000,
	});
	// The application has not heard back yet: the popup closes once it has.
	await expect(page.getByTestId("account")).toHaveCount(0);
	return popup;
}

test("a device-only passkey is named on creation, and flagged as not backed up", async ({
	page,
}) => {
	test.setTimeout(180_000);
	const popup = await createWallet(page, { synced: false });

	await expect(popup.getByTestId("passkey-created-not-synced")).toBeVisible();
	// The step points to Manage for a backup but opens nothing while the connect waits.
	await expect(popup.getByTestId("passkey-created-skip")).toBeVisible();
	await expect(
		popup.getByRole("button", { name: /backup|manage/i }),
	).toHaveCount(0);
	// The field looks editable before any interaction, and its icon moves the focus to it.
	const name = popup.getByTestId("passkey-created-name");
	await expect(name).not.toHaveValue("");
	await expect(name).not.toBeFocused();
	const edit = popup.getByRole("button", { name: "Edit the name" });
	await expect(edit).toBeVisible();
	await edit.click();
	await expect(name).toBeFocused();
	await name.fill("Work laptop");
	await popup.getByTestId("passkey-created-save").click();

	await expect(page.getByTestId("account")).toBeVisible({ timeout: 20_000 });

	// The name is in the registry: the wallet origin's own page lists it.
	const wallet = await page.context().newPage();
	await wallet.goto(tenant.walletUrl);
	await expect(wallet.getByText("Work laptop")).toBeVisible({
		timeout: 30_000,
	});
});

test("a synced passkey says so, and skipping leaves it unnamed", async ({
	page,
}) => {
	test.setTimeout(180_000);
	const popup = await createWallet(page, { synced: true });

	await expect(popup.getByTestId("passkey-created-synced")).toBeVisible();
	await expect(popup.getByTestId("passkey-created-not-synced")).toHaveCount(0);
	await popup.getByTestId("passkey-created-skip").click();

	await expect(page.getByTestId("account")).toBeVisible({ timeout: 20_000 });
});
