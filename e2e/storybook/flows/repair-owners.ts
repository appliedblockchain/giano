import { expect, type Page } from "@playwright/test";
import {
	connectWallet,
	openManagePopup,
	type VirtualCredential,
} from "../../tests/helpers";
import { fail, hold, refuseFees } from "../conditions";
import { defineLane } from "../lane";
import {
	addPasskey,
	CHANGE,
	closeManage,
	deployOnB,
	manageAndTrack,
	tenant,
} from "../steps";

/**
 * An account with a second passkey that is an owner on Devnet A alone: it was added before the account
 * existed on Devnet B, where the first transaction creates the account with its first passkey only.
 */
async function differentOwners(page: Page) {
	const { credentials } = await connectWallet(page, tenant);
	const { popup, created } = await manageAndTrack(page, credentials);
	await addPasskey(popup, "Security key");
	await closeManage(popup);
	await deployOnB(page, credentials);
	return { credentials, created };
}

async function openDifference(page: Page, credentials: VirtualCredential[]) {
	const popup = await openManagePopup(page, credentials);
	await expect(popup.getByTestId("manage-divergence")).toBeVisible();
	return popup;
}

export const repairOwners = defineLane({
	id: "repair-owners",
	title: "Repair owners that differ",
	summary:
		"A passkey added before the account existed on a network does not work there. The account shows the difference and offers to add it.",
	screens: {
		account: {
			title: "Owners differ between networks",
			description: "Which owner is missing, and on which network.",
		},
		blocked: {
			title: "This passkey cannot repair it",
			description:
				"The user is signed in with the passkey that is missing on the network, so it cannot add owners there. The screen says which passkey can.",
		},
		checking: {
			title: "Checking",
			description:
				"The wallet checks that the change is covered. Usually visible for a moment only.",
		},
		review: {
			title: "Review the missing owners",
			description:
				"Exactly which owner is added on which network. The user confirms that each one should own the account.",
		},
		error: {
			title: "Something went wrong",
			description: "The fee could not be checked, so nothing was sent.",
			simulated: "The service that covers fees fails.",
		},
		adding: {
			title: "Adding the owners",
			description: "One owner after the other, each with its passkey prompts.",
		},
		added: {
			title: "Missing owners added",
			description: "The owners are the same on every network again.",
		},
		"not-added": {
			title: "Nothing was added",
			description:
				"The screen says why, and who can change it. The account still shows the difference.",
			simulated: "The app has switched off fees for account changes.",
		},
		done: {
			title: "The account, repaired",
			description: "The warning is gone.",
		},
	},
	arrows: [
		["account", "checking", "Add the missing"],
		["account", "blocked", "with that passkey"],
		["checking", "review", "covered"],
		["checking", "error", "no answer"],
		["review", "adding", "Add owners"],
		["adding", "added", "confirmed"],
		["adding", "not-added", "not covered"],
		["added", "done", "Back to the list"],
	],
	scenarios: [
		{
			name: "the missing owner is added",
			run: async ({ page, shot }) => {
				const { credentials } = await differentOwners(page);
				const popup = await openDifference(page, credentials);
				await shot("account", popup);

				const failed = await fail(popup, "**/v1/paymaster");
				await popup.getByTestId("manage-repair").click();
				await expect(popup.getByTestId("manage-flow-error")).toBeVisible();
				await shot("error", popup);
				await popup.getByRole("button", { name: "Back" }).click();
				await failed.stop();

				const review = async () => {
					await popup.getByTestId("manage-repair").click();
					await popup.getByTestId("manage-repair-understood").check();
				};
				await review();
				await shot("review", popup);
				const refused = await refuseFees(
					popup,
					"wallet-management-not-sponsored",
				);
				await popup.getByTestId("manage-repair-approve").click();
				await expect(popup.getByText("Nothing was added")).toBeVisible(CHANGE);
				await shot("not-added", popup);
				await refused.stop();
				await popup.getByTestId("manage-flow-done").click();

				const fees = await hold(popup, "**/v1/paymaster");
				await popup.getByTestId("manage-repair").click();
				await expect(popup.getByText("Checking that")).toBeVisible();
				await shot("checking", popup);
				await fees.release();
				await popup.getByTestId("manage-repair-understood").check();
				const bundler = await hold(popup, "**/v1/bundler/**");
				await popup.getByTestId("manage-repair-approve").click();
				await expect(popup.getByText("checking…")).toBeVisible();
				await shot("adding", popup);
				await bundler.release();
				await expect(popup.getByText("Missing owners added")).toBeVisible(
					CHANGE,
				);
				await shot("added", popup);
				await popup.getByTestId("manage-flow-done").click();
				await expect(popup.getByTestId("manage-owner-row")).toHaveCount(2);
				await expect(popup.getByTestId("manage-divergence")).toHaveCount(0);
				await shot("done", popup);
			},
		},
		{
			name: "the user is signed in with the passkey that is missing",
			run: async ({ page, shot }) => {
				const { credentials, created } = await differentOwners(page);
				const first = await openDifference(page, credentials);
				await first.getByTestId("manage-logout-all").click();
				await expect(first.getByTestId("manage-sign-in")).toBeVisible();
				await closeManage(first);
				const popup = await openManagePopup(page, created);
				await popup.getByTestId("manage-sign-in").click();
				await expect(popup.getByTestId("manage-repair-blocked")).toBeVisible();
				await shot("blocked", popup);
			},
		},
	],
});
