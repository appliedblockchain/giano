import { expect } from "@playwright/test";
import { fail, hold, refuseFees } from "../conditions";
import { defineLane } from "../lane";
import { CHANGE, manageNewAccount, reviewAddress } from "../steps";

const account = {
	title: "The account",
	description: "The user starts from the screen where they manage the account.",
} as const;
const done = {
	title: "The account, with the new owner",
	description: "The list shows both owners. Either can remove the other.",
} as const;

export const addPasskeyLane = defineLane({
	id: "add-passkey",
	title: "Add a passkey on this device",
	summary:
		"A second passkey, for example on a security key, so that losing one does not lose the account. Each passkey has full control.",
	screens: {
		account,
		checking: {
			title: "Checking",
			description:
				"The wallet checks that the change is covered before it creates a passkey. Usually visible for a moment only.",
		},
		review: {
			title: "Review the new passkey",
			description:
				"The passkey exists and cannot do anything yet. The user can name it, then approves with a passkey the account has.",
		},
		"not-covered": {
			title: "Account changes are not covered",
			description:
				"The app does not pay for changes to the account. Nothing was created. Adding an address and repairing owners show the same screen.",
			simulated: "The app has switched off fees for account changes.",
		},
		error: {
			title: "Something went wrong",
			description:
				"The fee could not be checked, so no passkey was created and nothing was sent.",
			simulated: "The service that covers fees fails.",
		},
		adding: {
			title: "Adding the passkey",
			description:
				"The change runs on one network after the other, each with its own passkey prompt.",
		},
		added: {
			title: "Passkey added",
			description:
				"Where the passkey works now. A network where the account does not exist yet is skipped, and the screen says so.",
		},
		partial: {
			title: "Not added on every network",
			description:
				"One network could not be reached. The account shows the difference until it is repaired.",
			simulated: "One network cannot be reached.",
		},
		"not-saved": {
			title: "Added, but not saved yet",
			description:
				"The passkey is an owner, but the wallet has no record of it, so it cannot sign in yet. The user can try again now or later.",
			simulated: "The wallet's server fails to save the passkey.",
		},
		unsaved: {
			title: "A passkey to save later",
			description: "The account lists the passkey, with a button to save it.",
			simulated: "The wallet's server failed to save the passkey.",
		},
		"unsaved-unknown": {
			title: "Not saved, or added elsewhere",
			description:
				"The wallet could not check which of the two it is, and says so.",
			simulated:
				"The wallet's server failed to save the passkey, and now fails to say so.",
		},
		done,
	},
	arrows: [
		["account", "checking", "Add a passkey"],
		["checking", "review", "passkey created"],
		["checking", "not-covered", "not covered"],
		["checking", "error", "no answer"],
		["review", "adding", "Add passkey"],
		["adding", "added", "confirmed"],
		["adding", "partial", "one network fails"],
		["adding", "not-saved", "save fails"],
		["not-saved", "unsaved", "Later"],
		["not-saved", "unsaved-unknown", "Later, no answer"],
		["added", "done", "Back to the list"],
		["unsaved", "done", "Save"],
	],
	scenarios: [
		{
			name: "a passkey is added",
			run: async ({ page, shot }) => {
				const { popup } = await manageNewAccount(page);
				await shot("account", popup);
				const fees = await hold(popup, "**/v1/paymaster");
				await popup.getByTestId("manage-add-passkey").click();
				await expect(popup.getByText("Checking that")).toBeVisible();
				await shot("checking", popup);
				await fees.release();
				await expect(popup.getByTestId("manage-add-approve")).toBeVisible();
				await popup.getByTestId("manage-add-name").fill("Security key");
				await shot("review", popup);
				const bundler = await hold(popup, "**/v1/bundler/**");
				await popup.getByTestId("manage-add-approve").click();
				await expect(popup.getByText("checking…")).toBeVisible();
				await shot("adding", popup);
				await bundler.release();
				await expect(popup.getByTestId("manage-flow-done")).toBeVisible(CHANGE);
				await expect(
					popup.getByText("Passkey added", { exact: true }),
				).toBeVisible();
				await shot("added", popup);
				await popup.getByTestId("manage-flow-done").click();
				await expect(popup.getByTestId("manage-owner-row")).toHaveCount(2);
				await shot("done", popup);
			},
		},
		{
			name: "the change is stopped before a passkey is created",
			run: async ({ page, shot }) => {
				const { popup } = await manageNewAccount(page);
				const refused = await refuseFees(
					popup,
					"wallet-management-not-sponsored",
				);
				await popup.getByTestId("manage-add-passkey").click();
				await expect(
					popup.getByTestId("manage-sponsorship-refusal"),
				).toBeVisible();
				await shot("not-covered", popup);
				await popup.getByRole("button", { name: "Back" }).click();
				await refused.stop();
				await fail(popup, "**/v1/paymaster");
				await popup.getByTestId("manage-add-passkey").click();
				await expect(popup.getByTestId("manage-flow-error")).toBeVisible();
				await shot("error", popup);
			},
		},
		{
			name: "one network cannot be reached",
			run: async ({ page, shot }) => {
				const { popup } = await manageNewAccount(page);
				await popup.getByTestId("manage-add-passkey").click();
				await expect(popup.getByTestId("manage-add-approve")).toBeVisible();
				await fail(popup, "**/v1/rpc/31338");
				await popup.getByTestId("manage-add-approve").click();
				await expect(
					popup.getByText("Passkey added — attention needed"),
				).toBeVisible(CHANGE);
				await shot("partial", popup);
			},
		},
		{
			name: "the passkey is added and not saved",
			run: async ({ page, shot }) => {
				const { popup } = await manageNewAccount(page);
				await fail(popup, "**/v1/wallet/pending-additions/*/complete");
				const unknown = await fail(
					popup,
					"**/v1/wallet/pending-additions/unsaved",
				);
				await popup.getByTestId("manage-add-passkey").click();
				await popup.getByTestId("manage-add-approve").click();
				await expect(popup.getByTestId("manage-save-failed")).toBeVisible(
					CHANGE,
				);
				await shot("not-saved", popup);
				await popup.getByTestId("manage-save-later").click();
				const notice = popup.getByTestId("manage-unsaved-unknown");
				await expect(notice).toBeVisible();
				await shot("unsaved-unknown", popup);
				await unknown.stop();
				await notice.getByRole("button", { name: "Try again" }).click();
				await expect(popup.getByTestId("manage-owner-unsaved")).toBeVisible();
				await shot("unsaved", popup);
			},
		},
	],
});

export const addAddressLane = defineLane({
	id: "add-address",
	title: "Add an external address",
	summary:
		"An Ethereum address the user controls in another app or device can also own the account. It can act without this wallet, so the screens are strict.",
	screens: {
		account,
		checking: {
			title: "Checking",
			description:
				"The wallet checks that the change is covered. Usually visible for a moment only.",
		},
		input: {
			title: "Enter the address",
			description: "The address in full, with its checksum.",
		},
		error: {
			title: "Something went wrong",
			description: "The fee could not be checked, so nothing was sent.",
			simulated: "The service that covers fees fails.",
		},
		"input-refused": {
			title: "The address is refused",
			description:
				"The screen says why: a wrong checksum, the account's own address, or one that is already an owner.",
		},
		review: {
			title: "Review the address",
			description:
				"The whole address, and what it will be able to do. The user confirms that they checked it.",
		},
		adding: {
			title: "Adding the address",
			description:
				"The change runs on one network after the other, each with its own passkey prompt.",
		},
		added: {
			title: "External address added",
			description: "What happened on each network.",
		},
		done,
	},
	arrows: [
		["account", "checking", "Add an address"],
		["checking", "input", "covered"],
		["checking", "error", "no answer"],
		["input", "input-refused", "not valid"],
		["input", "review", "Continue"],
		["review", "adding", "Add address"],
		["adding", "added", "confirmed"],
		["added", "done", "Back to the list"],
	],
	scenarios: [
		{
			name: "an address is added",
			run: async ({ page, shot }) => {
				const { popup } = await manageNewAccount(page);
				await shot("account", popup);
				const fees = await hold(popup, "**/v1/paymaster");
				await popup.getByTestId("manage-add-address").click();
				await expect(popup.getByText("Checking that")).toBeVisible();
				await shot("checking", popup);
				await fees.release();
				const input = popup.getByTestId("manage-address-input");
				await expect(input).toBeVisible();
				await shot("input", popup);
				await input.fill("0x70997970C51812dc3A010C7d01b50e0d17dc79c8");
				await popup.getByTestId("manage-address-continue").click();
				await expect(popup.getByTestId("manage-address-error")).toBeVisible();
				await shot("input-refused", popup);
				await popup.getByRole("button", { name: "Cancel" }).click();

				await reviewAddress(popup);
				await shot("review", popup);
				const bundler = await hold(popup, "**/v1/bundler/**");
				await popup.getByTestId("manage-address-approve").click();
				await expect(popup.getByText("checking…")).toBeVisible();
				await shot("adding", popup);
				await bundler.release();
				await expect(popup.getByText("External address added")).toBeVisible(
					CHANGE,
				);
				await shot("added", popup);
				await popup.getByTestId("manage-flow-done").click();
				await expect(popup.getByTestId("manage-owner-row")).toHaveCount(2);
				await shot("done", popup);
			},
		},
		{
			name: "the fee cannot be checked",
			run: async ({ page, shot }) => {
				const { popup } = await manageNewAccount(page);
				await fail(popup, "**/v1/paymaster");
				await popup.getByTestId("manage-add-address").click();
				await expect(popup.getByTestId("manage-flow-error")).toBeVisible();
				await shot("error", popup);
			},
		},
	],
});
