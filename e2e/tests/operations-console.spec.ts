import * as fs from "node:fs";
import { expect, type Page, test } from "@playwright/test";
import { type Address, createWalletClient, http, parseAbi } from "viem";

import { CHAINS } from "../origins.mjs";
import { ADDRESSES, chainA, operationsFrom } from "./chain-reads";
import {
	chooseDeployment,
	installWallet,
	OPERATOR,
	openConsole,
	signInToPaymaster,
	tab,
} from "./console-wallet";
import { connectWallet, dappOutcome, openRequest, TENANTS } from "./helpers";
import { PLATFORM_ADMIN, platformCall, platformSignIn } from "./platform-api";

/**
 * The console tabs and controls an operator uses while the service runs: the relay policy, the
 * sponsorship signer, the emergency pause, the settlements list and the tenant list. Where a
 * control changes what users can do, the test is a user before, during and after the change.
 */

const tenant = TENANTS.stock;

const PAYMASTER = {
	address: ADDRESSES.sponsorshipPaymaster,
	abi: parseAbi([
		"function paused() view returns (bool)",
		"function unpause()",
	]),
} as const;

// Every sponsored spec shares this paymaster, so a failed pause test must not leave it paused. Done
// on chain, in a hook: after a timeout the console page is closed, but a hook still gets to run.
test.afterEach(async () => {
	if (!(await chainA.readContract({ ...PAYMASTER, functionName: "paused" })))
		return;
	const hash = await createWalletClient({
		account: OPERATOR as Address,
		transport: http(CHAINS.a.rpc),
	}).writeContract({ ...PAYMASTER, functionName: "unpause", chain: null });
	expect((await chainA.waitForTransactionReceipt({ hash })).status).toBe(
		"success",
	);
});

async function openAsOperator(page: Page, account?: string) {
	await installWallet(page, { known: [CHAINS.a.chainId], account });
	await openConsole(page);
	await chooseDeployment(page, CHAINS.a.chainId);
	await page.getByRole("button", { name: /^Connect wallet$/ }).click();
	await expect(page.getByRole("button", { name: /^Connected/ })).toBeVisible();
	if (account === undefined) return signInToPaymaster(page);
	await page.getByRole("button", { name: /Sign in with wallet/ }).click();
	await expect(tab(page, /Overview/)).toBeVisible();
}

const sendToSelf = (address: string) => ({
	method: "eth_sendTransaction",
	params: [{ to: address, value: "0x0" }],
});

test("the relay policy is edited, applies to the next user, and is put back, with a history", async ({
	page,
	browser,
}) => {
	const path = `/v1/platform/chain-policies/${CHAINS.a.chainId}`;
	const admin = { authorization: `Bearer ${await platformSignIn()}` };
	type Policy = {
		chainId: number;
		version: number;
		stored: Record<string, unknown>;
	};
	const read = async () => {
		const { chains } = (
			await platformCall("GET", "/v1/platform/chain-policies", {
				headers: admin,
			})
		).json<{ chains: Policy[] }>();
		const found = chains.find((chain) => chain.chainId === CHAINS.a.chainId);
		if (!found) throw new Error("chain A has no relay policy");
		return found;
	};
	const original = await read();

	const user = await browser.newContext();
	try {
		const dapp = await user.newPage();
		const { credentials, address } = await connectWallet(dapp, tenant);

		await openAsOperator(page);
		await tab(page, /Relay policy/).click();
		const card = page.getByTestId(`relay-policy-${CHAINS.a.chainId}`);
		await expect(card).toContainText("Max call gas");
		const edit = page.getByRole("button", { name: "Edit" }).first();
		await edit.click();
		const dialog = page.getByRole("dialog", { name: /^Relay policy: / });
		const maxCallGas = dialog.getByRole("textbox", { name: "Max call gas" });
		const save = dialog.getByRole("button", { name: "Save" });

		await maxCallGas.fill("a lot");
		await expect(dialog.getByText("Fix these before saving")).toBeVisible();
		await expect(save).toBeDisabled();

		await maxCallGas.fill("1");
		await save.click();
		await expect(dialog).toHaveCount(0);
		await expect(card).toContainText(
			`Saved as version ${original.version + 1}`,
		);

		// A user's next operation is over the cap: it never reaches the chain.
		const before = (await operationsFrom(address)).length;
		const { popup, label } = await openRequest(
			dapp,
			credentials,
			sendToSelf(address),
		);
		await popup
			.getByRole("button", { name: tenant.ui.approveTx })
			.click({ timeout: 30_000 });
		await dappOutcome(dapp, label, "error");
		expect(await operationsFrom(address)).toHaveLength(before);

		// Someone else changes it meanwhile: this admin's open dialog is out of date.
		await edit.click();
		const restored = await platformCall("PUT", path, {
			headers: { ...admin, "if-match": `"${original.version + 1}"` },
			body: original.stored,
		});
		expect(restored.status).toBe(200);
		await maxCallGas.fill("2");
		await save.click();
		await expect(
			dialog.getByText(
				"Close this dialog and refresh to edit the current version.",
			),
		).toBeVisible();
		expect((await read()).stored).toEqual(original.stored);
		await dialog
			.getByRole("button", { name: /Cancel|Close/ })
			.first()
			.click();

		await page.getByRole("button", { name: "Refresh relay policy" }).click();
		await page.getByRole("button", { name: "History" }).first().click();
		await expect(card.getByText("Changed by").first()).toBeVisible();
		await expect(card).toContainText('"maxCallGas":"1"');

		const again = await openRequest(dapp, credentials, sendToSelf(address));
		await again.popup
			.getByRole("button", { name: tenant.ui.approveTx })
			.click({ timeout: 30_000 });
		expect(await dappOutcome(dapp, again.label, "success")).toBe("true");
	} finally {
		await user.close();
		const now = await read();
		if (JSON.stringify(now.stored) !== JSON.stringify(original.stored))
			await platformCall("PUT", path, {
				headers: { ...admin, "if-match": `"${now.version}"` },
				body: original.stored,
			});
	}
});

test("the sponsorship signer is checked before a switch, and users are still sponsored after it", async ({
	page,
	browser,
}) => {
	await openAsOperator(page);
	await tab(page, /Sponsorship signer/).click();
	const active = page.getByTestId("sponsorship-signer-active");
	await expect(active).toContainText("Signs");
	const signer = (await active.textContent())?.match(/0x[0-9a-f]{40}/)?.[0];
	expect(signer).toBeTruthy();

	const check = page.getByRole("button", { name: "Check", exact: true });
	const change = page.getByRole("button", { name: "Switch", exact: true });
	await expect(change).toBeDisabled();
	await page
		.getByRole("textbox", { name: "Key ARN" })
		.fill("arn:aws:kms:eu-west-1:111122223333:alias/signer");
	await expect(page.getByText(/An alias ARN is refused/)).toBeVisible();
	await expect(check).toBeDisabled();

	// The key this stack already signs with: the switch stores the choice, the address stays.
	await page.getByLabel("Signer kind").selectOption("local");
	await expect(change).toBeDisabled();
	await check.click();
	const checked = page.getByTestId("sponsorship-signer-check");
	await expect(checked).toContainText("the key signed the probe");
	await expect(checked).toContainText(signer as string);
	await change.click();
	const confirm = page.getByRole("dialog", {
		name: "Switch the sponsorship signer",
	});
	await expect(confirm).toContainText(signer as string);
	await confirm.getByRole("button", { name: "Switch" }).click();
	await expect(confirm).toHaveCount(0, { timeout: 30_000 });
	await expect(page.getByTestId("sponsorship-signer-outcome")).toBeVisible();
	await expect(active).toContainText(signer as string);
	await expect(active).toContainText("admin-console");
	await expect(page.getByText(/Switched by/).first()).toBeVisible();

	const user = await browser.newContext();
	try {
		const dapp = await user.newPage();
		const { credentials, address } = await connectWallet(dapp, tenant);
		const { popup, label } = await openRequest(
			dapp,
			credentials,
			sendToSelf(address),
		);
		await popup
			.getByRole("button", { name: tenant.ui.approveTx })
			.click({ timeout: 30_000 });
		expect(await dappOutcome(dapp, label, "success")).toBe("true");
	} finally {
		await user.close();
	}
});

test("pausing stops every new sponsorship, and unpausing starts them again", async ({
	page,
	browser,
}) => {
	const user = await browser.newContext();
	const dapp = await user.newPage();
	const { credentials, address } = await connectWallet(dapp, tenant);
	await openAsOperator(page);
	await tab(page, /^Paymaster$/).click();
	await expect(page.getByText("Accepting new sponsorships")).toBeVisible();
	const unpause = page.getByRole("button", { name: "Unpause", exact: true });
	await page.getByRole("button", { name: "Pause", exact: true }).click();
	await page
		.getByRole("alertdialog", { name: "Pause the paymaster" })
		.getByRole("button", { name: "Pause" })
		.click();
	await expect(page.getByText("Paused: sponsoring nothing")).toBeVisible({
		timeout: 30_000,
	});

	const before = (await operationsFrom(address)).length;
	const { popup, label } = await openRequest(
		dapp,
		credentials,
		sendToSelf(address),
	);
	const approve = popup.getByRole("button", { name: tenant.ui.approveTx });
	const refusal = popup.getByTestId("sponsorship-refusal");
	await expect(approve.or(refusal)).toBeVisible({ timeout: 30_000 });
	if (await approve.count()) await approve.click();
	else await popup.getByRole("button", { name: "Close" }).click();
	await dappOutcome(dapp, label, "error");
	expect(await operationsFrom(address)).toHaveLength(before);
	if (!popup.isClosed()) await popup.close();
	await unpause.click();
	await expect(page.getByText("Accepting new sponsorships")).toBeVisible({
		timeout: 30_000,
	});
	const again = await openRequest(dapp, credentials, sendToSelf(address));
	await again.popup
		.getByRole("button", { name: tenant.ui.approveTx })
		.click({ timeout: 30_000 });
	expect(await dappOutcome(dapp, again.label, "success")).toBe("true");
	await user.close();
});

test("a platform admin whose wallet has no role on the paymaster can read everything and write nothing", async ({
	page,
}) => {
	await openAsOperator(page, PLATFORM_ADMIN.address);
	await tab(page, /^Paymaster$/).click();
	await expect(page.getByText("Accepting new sponsorships")).toBeVisible();
	await expect(
		page.getByRole("button", { name: "Pause", exact: true }),
	).toBeDisabled();
	await expect(page.getByText(/PAUSER_ROLE/).first()).toBeVisible();
});

test("a user's settlement is found by account, and exported with the figures shown", async ({
	page,
	browser,
}) => {
	const user = await browser.newContext();
	const { address } = await connectWallet(await user.newPage(), tenant);
	await user.close();
	const [operation] = await operationsFrom(address);
	expect(operation).toBeTruthy();

	await openAsOperator(page);
	await tab(page, /Activity/).click();
	const table = page.getByTestId("activity-table");
	await expect(table).toBeVisible({ timeout: 30_000 });
	await page.getByRole("textbox", { name: "Account" }).fill(address);
	const rows = table.locator("tbody tr");
	await expect(rows).toHaveCount(1, { timeout: 30_000 });
	await expect(rows).toContainText("succeeded");
	await expect(rows).toContainText(tenant.slug);

	await page.getByLabel("Outcome").selectOption("reverted");
	await expect(
		page.getByText("No settlement matches the filters."),
	).toBeVisible();
	await page.getByLabel("Outcome").selectOption("succeeded");
	await expect(rows).toHaveCount(1);

	const [download] = await Promise.all([
		page.waitForEvent("download"),
		page.getByRole("button", { name: "Export CSV" }).click(),
	]);
	const [header, ...lines] = fs
		.readFileSync(await download.path(), "utf8")
		.trim()
		.split(/\r?\n/);
	expect(header).toBe(
		"time,block,tenant,tenant_id,account,outcome,gas,fee,overhead,balance_after,user_op_hash,transaction",
	);
	expect(lines).toHaveLength(1);
	const line = lines[0].toLowerCase();
	expect(line).toContain(address.toLowerCase());
	expect(line).toContain(operation.args.userOpHash.toLowerCase());
	expect(line).toContain(operation.transactionHash.toLowerCase());
});

test("the tenant list is searched and filtered, and the colour mode is kept over a reload", async ({
	page,
}) => {
	await openAsOperator(page);
	await tab(page, /Tenants/).click();
	const row = (slug: string) => page.getByTestId(`tenant-row-${slug}`);
	await expect(row("stock")).toBeVisible();
	const search = page.getByRole("textbox", { name: "Search tenants" });
	await search.fill("wallet-byo.localhost");
	await expect(row("byo")).toBeVisible();
	await expect(row("stock")).toHaveCount(0);
	await search.fill("no such tenant");
	await expect(page.getByText("No tenant matches.")).toBeVisible();
	await search.fill("");
	await page.getByLabel("Show", { exact: true }).selectOption("suspended");
	await expect(row("stock")).toHaveCount(0);
	await page.getByLabel("Show", { exact: true }).selectOption("active");
	await expect(row("stock")).toBeVisible();

	const dark = page.getByRole("button", { name: "Dark mode" });
	const before = await dark.getAttribute("aria-pressed");
	await dark.click();
	await expect(dark).not.toHaveAttribute("aria-pressed", before as string);
	await page.reload();
	await expect(
		page.getByRole("button", { name: /Sign in with wallet/ }),
	).toBeVisible();
	expect(
		await page.evaluate(() =>
			document.documentElement.classList.contains("dark"),
		),
	).toBe(before !== "true");
});
