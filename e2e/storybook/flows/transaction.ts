import { expect } from "@playwright/test";
import { parseEther, toHex } from "viem";
import devnet from "../../devnet/addresses.json" with { type: "json" };
import { connectWallet, openActionPopup } from "../../tests/helpers";
import { answer, fail, hold, refuseFees } from "../conditions";
import { defineLane } from "../lane";
import {
	reject,
	requestFromApp,
	revokeSessions,
	SOMEONE_ELSE,
	tenant,
} from "../steps";

export const transaction = defineLane({
	id: "transaction",
	title: "Approve a transaction",
	summary:
		"The app asks the user to send a transaction. The user reads what it does, then approves it with a passkey. The app pays the network fee.",
	screens: {
		app: {
			title: "The app sends a transaction",
			description: "The user did something in the app that needs the chain.",
			app: true,
		},
		preparing: {
			title: "Preparing the summary",
			description:
				"The wallet reads what the transaction does and asks whether its fee is covered. There is nothing to approve yet. Usually visible for a moment only.",
		},
		described: {
			title: "Review transaction",
			description:
				"The app has described its contract, so the screen says what happens in one sentence. The user can open the technical details.",
		},
		generic: {
			title: "Standard token action",
			description:
				"The app has not described its contract, but the call looks like a token transfer. The screen says so, and asks the user to check the contract.",
			simulated: "The app has published no descriptions.",
		},
		incomplete: {
			title: "A summary with something missing",
			description:
				"The app's descriptions could not be loaded, so the summary is a general one, and says so. A token whose name cannot be read has a similar note.",
			simulated: "The wallet's server fails to give the descriptions.",
		},
		batch: {
			title: "Several calls at once",
			description:
				"The app sends more than one call. Each is described, and the user approves them all together, with one passkey prompt.",
		},
		unexplained: {
			title: "A call that cannot be explained",
			description:
				"No description fits the call. The wallet says so, and shows the raw request instead of guessing.",
		},
		"batch-unexplained": {
			title: "One of several calls cannot be explained",
			description:
				"The warning names the call. Here the app does not cover its fee either, so none of the calls can be approved.",
		},
		"not-covered": {
			title: "The fee is not covered",
			description:
				"The app does not pay for this contract. The screen says who can change that, and there is no Approve button. Every reason not to pay has its own message.",
		},
		"no-credit": {
			title: "The app has run out of credit",
			description:
				"The app's balance for fees is empty. The user can try again after its team tops it up.",
			simulated: "The app's fee balance is empty.",
		},
		"fee-unknown": {
			title: "The fee could not be checked",
			description:
				"The service that covers fees did not answer. Nothing was signed, and the user can try again.",
			simulated: "The service that covers fees fails.",
		},
		"session-ended": {
			title: "Session ended",
			description:
				"The user was signed out while they read the request. They close the popup and connect again from the app.",
		},
		malformed: {
			title: "This request is malformed",
			description: "The app sent a transaction that cannot be read.",
			unreachable:
				"The wallet refuses such a request before it shows any screen. This one is a second layer.",
		},
		blocked: {
			title: "Request blocked",
			description:
				"An app asked the account to change its own settings, such as its passkeys.",
			unreachable:
				"The wallet refuses such a request before it shows any screen. This one is a second layer.",
		},
		prompt: {
			title: "Passkey prompt",
			description:
				"The browser asks for the passkey in its own window, and the popup says what to do.",
		},
		back: {
			title: "Back to the app",
			description:
				"The popup closes. The app follows the transaction, or knows that the user refused it.",
			app: true,
		},
	},
	arrows: [
		["app", "preparing", "Send"],
		["app", "malformed", "cannot be read"],
		["app", "blocked", "changes the account"],
		["preparing", "described", "described"],
		["preparing", "generic", "token action"],
		["preparing", "incomplete", "not loaded"],
		["preparing", "batch", "several calls"],
		["preparing", "unexplained", "not described"],
		["preparing", "batch-unexplained", "one not described"],
		["preparing", "not-covered", "not covered"],
		["preparing", "no-credit", "no credit"],
		["preparing", "fee-unknown", "no answer"],
		["preparing", "session-ended", "signed out"],
		["described", "prompt", "Approve"],
		["generic", "prompt", "Approve"],
		["incomplete", "prompt", "Approve"],
		["batch", "prompt", "Approve"],
		["unexplained", "prompt", "Approve"],
		["prompt", "back", "sent"],
		["batch-unexplained", "back", "Close"],
		["not-covered", "back", "Close"],
		["no-credit", "back", "Close"],
		["fee-unknown", "back", "Close"],
		["session-ended", "back", "Close"],
	],
	scenarios: [
		{
			name: "a described transaction, from the summary to the passkey prompt",
			run: async ({ page, shot }) => {
				const { credentials } = await connectWallet(page, tenant);
				const fees = await hold(page.context(), "**/v1/paymaster");
				const mappings = await hold(page.context(), "**/v1/tx-mappings*");
				const popup = await openActionPopup(page, "#send-erc20", credentials);
				await expect(popup.getByTestId("tx-describing")).toBeVisible();
				await expect(popup.getByTestId("sponsorship-checking")).toBeVisible();
				await shot("preparing", popup);
				await mappings.release();
				await fees.release();

				const approve = popup.getByRole("button", {
					name: tenant.ui.approveTx,
				});
				await expect(approve).toBeVisible();
				await expect(popup.getByTestId("tx-intent")).toBeVisible();
				await shot("described", popup);

				await hold(popup, "**/v1/bundler/**");
				await approve.click();
				await expect(popup.locator(".status")).toContainText("passkey prompt");
				await shot("prompt", popup);
			},
		},
		{
			name: "several calls, and calls that are not described",
			run: async ({ page, shot }) => {
				const { credentials, address } = await connectWallet(page, tenant);
				const approve = { name: tenant.ui.approveTx };

				const batch = await openActionPopup(page, "#send-batch", credentials);
				await expect(batch.getByRole("button", approve)).toBeVisible();
				await shot("batch", batch);
				await reject(batch);

				// A function of the demo token that the app covers and has not described.
				const unexplained = await requestFromApp(
					page,
					credentials,
					"eth_sendTransaction",
					[
						{
							from: address,
							to: devnet.testErc20,
							value: "0x0",
							data: `0x8f3c1a27${SOMEONE_ELSE.slice(2).toLowerCase().padStart(64, "0")}`,
						},
					],
				);
				await expect(unexplained.getByTestId("tx-unknown")).toBeVisible();
				await expect(unexplained.getByRole("button", approve)).toBeVisible();
				await shot("unexplained", unexplained);
				await reject(unexplained);

				const mixed = await openActionPopup(
					page,
					"#send-batch-unlisted",
					credentials,
				);
				await expect(mixed.getByTestId("batch-unknown")).toBeVisible();
				await expect(mixed.getByTestId("sponsorship-refusal")).toBeVisible();
				await shot("batch-unexplained", mixed);
			},
		},
		{
			name: "a token transfer the app has not described",
			run: async ({ page, shot }) => {
				const { credentials } = await connectWallet(page, tenant);
				await answer(page.context(), "**/v1/tx-mappings*", { mappings: [] });
				const popup = await openActionPopup(page, "#send-erc20", credentials);
				await expect(popup.getByTestId("tx-generic-note")).toBeVisible();
				await expect(
					popup.getByRole("button", { name: tenant.ui.approveTx }),
				).toBeVisible();
				await shot("generic", popup);
				await reject(popup);

				await fail(page.context(), "**/v1/tx-mappings*");
				const incomplete = await openActionPopup(
					page,
					"#send-erc20",
					credentials,
				);
				await expect(incomplete.getByTestId("tx-warning")).toBeVisible();
				await expect(
					incomplete.getByRole("button", { name: tenant.ui.approveTx }),
				).toBeVisible();
				await shot("incomplete", incomplete);
			},
		},
		{
			name: "a fee that is not covered",
			run: async ({ page, shot }) => {
				const { credentials, address } = await connectWallet(page, tenant);
				const refusal = async (
					id: "not-covered" | "no-credit" | "fee-unknown",
				) => {
					const popup = await requestFromApp(
						page,
						credentials,
						"eth_sendTransaction",
						[
							{
								from: address,
								to: SOMEONE_ELSE,
								value: toHex(parseEther("0.01")),
							},
						],
					);
					await expect(popup.getByTestId("sponsorship-refusal")).toBeVisible();
					await expect(popup.getByTestId("tx-intent")).toBeVisible();
					await shot(id, popup);
					await reject(popup);
				};
				await refusal("not-covered");
				const refused = await refuseFees(
					page.context(),
					"insufficient-balance",
				);
				await refusal("no-credit");
				await refused.stop();
				await fail(page.context(), "**/v1/paymaster");
				await refusal("fee-unknown");
			},
		},
		{
			name: "the session ends while the user reads the request",
			run: async ({ page, shot }) => {
				const { credentials } = await connectWallet(page, tenant);
				const fees = await hold(page.context(), "**/v1/paymaster");
				const popup = await openActionPopup(page, "#send-erc20", credentials);
				await expect(popup.getByTestId("tx-intent")).toBeVisible();
				await revokeSessions(popup);
				await fees.release();
				await expect(popup.getByTestId("session-ended")).toBeVisible();
				await shot("session-ended", popup);
			},
		},
	],
});
