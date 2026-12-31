import { expect, type Page, test } from "@playwright/test";
import { CHAINS, ORIGINS } from "../../origins.mjs";
import { connectDemo, openActionPopup, TENANTS } from "../helpers";

/**
 * The reference dApp when something is set up wrong, which is when a developer needs it most: each
 * fault is named on the Setup tab, with what to do about it. And what the page keeps for the user
 * over a reload.
 */

const tenant = TENANTS.stock;

async function openSetup(page: Page) {
	await page.goto(ORIGINS.demo);
	await page.getByTestId("tab-setup").click();
}

test("an RPC that serves another network is named, and only that chain's check fails", async ({
	page,
}) => {
	await page.route(`${CHAINS.b.rpc}/**`, async (route) => {
		const body = route.request().postDataJSON();
		if (body?.method !== "eth_chainId") return route.continue();
		await route.fulfill({
			headers: { "access-control-allow-origin": "*" },
			json: { jsonrpc: "2.0", id: body.id, result: "0x1" },
		});
	});
	await openSetup(page);
	const wrong = page.getByTestId(`preflight-rpc-${CHAINS.b.chainId}`);
	await expect(wrong).toHaveAttribute("data-state", "fail");
	await expect(wrong).toContainText(`configured ${CHAINS.b.chainId}`);
	await expect(
		page.getByTestId(`preflight-rpc-${CHAINS.a.chainId}`),
	).toHaveAttribute("data-state", "pass");
	await expect(page.getByTestId("preflight-wallet")).toHaveAttribute(
		"data-state",
		"pass",
	);
});

test("a wallet origin that does not reach wallet-api is named", async ({
	page,
}) => {
	await page.route(`${tenant.walletUrl}/api/v1/version`, (route) =>
		route.fulfill({
			status: 502,
			headers: { "access-control-allow-origin": "*" },
			body: "",
		}),
	);
	await openSetup(page);
	const wallet = page.getByTestId("preflight-wallet");
	await expect(wallet).toHaveAttribute("data-state", "fail");
	await expect(wallet).toContainText("502");
});

test("a deployment with an invalid configuration says which setting is wrong, and starts nothing", async ({
	page,
}) => {
	await page.route("**/config.js", (route) =>
		route.fulfill({
			contentType: "text/javascript",
			body: `window.__GIANO_CONFIG__ = ${JSON.stringify({
				walletUrl: tenant.walletUrl,
				chains: [
					{ chainId: CHAINS.a.chainId, name: "Devnet A", rpcUrl: "not a url" },
				],
			})};`,
		}),
	);
	await page.goto(ORIGINS.demo);
	await expect(page.getByText("chains.0.rpcUrl").first()).toBeVisible();
	await expect(page.getByTestId("connect")).toHaveCount(0);
});

test("after a reload the user is still connected and their past operations are still listed", async ({
	page,
}) => {
	const credentials = await connectDemo(page, tenant, ORIGINS.demo);
	const account = await page.getByTestId("account").textContent();
	await page.getByTestId("tab-transactions").click();
	const popup = await openActionPopup(page, "[data-testid=send]", credentials);
	await popup
		.getByRole("button", { name: tenant.ui.approveTx })
		.click({ timeout: 30_000 });
	await expect(
		page.locator("[data-testid=outcome-row][data-status=confirmed]").first(),
	).toBeVisible({ timeout: 90_000 });

	await page.reload();
	await expect(page.getByTestId("account")).toHaveText(account as string);
	await page.getByTestId("tab-ledger").click();
	await expect(
		page.locator("[data-testid=ledger-row][data-status=confirmed]").first(),
	).toContainText("eth_sendTransaction");
});
