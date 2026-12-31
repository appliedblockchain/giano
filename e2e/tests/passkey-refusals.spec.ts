import { expect, test } from "@playwright/test";

import { CHAINS } from "../origins.mjs";
import { freshAddress, operationsFrom } from "./chain-reads";
import {
	addVirtualAuthenticator,
	approveConnect,
	connectButton,
	connectWallet,
	dappOutcome,
	expectOutContains,
	openRequest,
	openWalletPopup,
	setUserVerified,
	TENANTS,
} from "./helpers";

/**
 * What happens when the person at the device does not pass the passkey check, or walks away: the
 * application is told, nothing is signed or sent, and the next try works. A passkey that was only
 * present, with no fingerprint, face or PIN, never opens or uses an account.
 */

for (const tenant of Object.values(TENANTS)) {
	const accounts = () =>
		window.giano.provider.request<string[]>({ method: "eth_accounts" });
	const transfer = (to: string) => ({
		method: "eth_sendTransaction",
		params: [{ to, value: "0x0" }],
	});

	test.describe(`${tenant.slug} wallet`, () => {
		test("closing the wallet window on the connect screen connects nothing, and connecting again works", async ({
			page,
		}) => {
			await page.goto(tenant.dappUrl);
			const popup = await openWalletPopup(page, "#connect");
			await expect(connectButton(popup, tenant)).toBeVisible();
			await popup.close();
			await expectOutContains(page, "connect:error:");
			expect(await page.evaluate(accounts)).toEqual([]);

			await connectWallet(page, tenant);
		});

		test("a person who fails the passkey check gets no account", async ({
			page,
		}) => {
			await page.goto(tenant.dappUrl);
			const popup = await openWalletPopup(page, "#connect");
			const { cdp, authenticatorId } = await addVirtualAuthenticator(popup);
			await setUserVerified(cdp, authenticatorId, false);
			await connectButton(popup, tenant).click();
			await expectOutContains(page, "connect:error: rpc:4001");
			expect(await page.evaluate(accounts)).toEqual([]);

			// The same person, checked this time.
			const again = await openWalletPopup(page, "#connect");
			await addVirtualAuthenticator(again);
			await approveConnect(again, tenant);
			await expectOutContains(page, 'accounts: ["0x');
		});

		test("closing the wallet window on a transaction sends nothing", async ({
			page,
		}) => {
			const { credentials, address } = await connectWallet(page, tenant);
			const before = await operationsFrom(address);
			const { popup, label } = await openRequest(
				page,
				credentials,
				transfer(address),
			);
			await expect(
				popup.getByRole("button", { name: tenant.ui.approveTx }),
			).toBeVisible({ timeout: 30_000 });
			await popup.close();
			await dappOutcome(page, label, "error");
			expect(await operationsFrom(address)).toHaveLength(before.length);
		});

		test("a person who fails the passkey check cannot send or sign, and the owner still can", async ({
			page,
		}) => {
			const { credentials, address } = await connectWallet(page, tenant);
			const before = await operationsFrom(address);

			const send = await openRequest(page, credentials, transfer(address));
			await setUserVerified(send.cdp, send.authenticatorId, false);
			await send.popup
				.getByRole("button", { name: tenant.ui.approveTx })
				.click({ timeout: 30_000 });
			expect(await dappOutcome(page, send.label, "error")).toContain("4001");

			const sign = await openRequest(page, credentials, {
				method: "personal_sign",
				params: ["0x6869", address],
			});
			await setUserVerified(sign.cdp, sign.authenticatorId, false);
			await sign.popup
				.getByRole("button", { name: tenant.ui.sign, exact: true })
				.click();
			expect(await dappOutcome(page, sign.label, "error")).toContain("4001");
			expect(await operationsFrom(address)).toHaveLength(before.length);

			const retry = await openRequest(page, credentials, transfer(address));
			await retry.popup
				.getByRole("button", { name: tenant.ui.approveTx })
				.click({ timeout: 30_000 });
			expect(await dappOutcome(page, retry.label, "success")).toBe("true");
			expect(await operationsFrom(address)).toHaveLength(before.length + 1);
		});

		test("an application cannot send calls for an account the user did not connect", async ({
			page,
		}) => {
			const { credentials } = await connectWallet(page, tenant);
			const stranger = freshAddress();
			const { popup, label } = await openRequest(page, credentials, {
				method: "wallet_sendCalls",
				params: [
					{
						version: "2.0.0",
						chainId: `0x${CHAINS.a.chainId.toString(16)}`,
						from: stranger,
						atomicRequired: true,
						calls: [{ to: stranger, value: "0x0" }],
					},
				],
			});
			expect(await dappOutcome(page, label, "error")).toMatch(/^4100 /);
			await expect.poll(() => popup.isClosed()).toBe(true);
		});
	});
}
