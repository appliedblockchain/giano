import { expect } from "@playwright/test";
import { openManagePopup } from "../../tests/helpers";
import { hold, refuseFees } from "../conditions";
import { defineLane } from "../lane";
import { addPasskey, CHANGE, closeManage, manageNewAccount } from "../steps";

export const removeOwner = defineLane({
	id: "remove-owner",
	title: "Remove a passkey or an address",
	summary:
		"For a lost device, or an owner no longer wanted. A removed passkey stays on its device and is refused.",
	screens: {
		account: {
			title: "The account",
			description:
				"Each owner has a Remove button, except when it is the only one.",
		},
		review: {
			title: "Review the removal",
			description:
				"What is removed, with its fingerprint and the networks it applies to.",
		},
		"review-own": {
			title: "Review: the passkey in use",
			description:
				"The user is removing the passkey they are signed in with. The screen warns that they will be signed out.",
		},
		removing: {
			title: "Removing",
			description:
				"The change runs on one network after the other, each with its own passkey prompt.",
		},
		error: {
			title: "Something went wrong",
			description: "A general error for this step.",
			unreachable:
				"Nothing leads here today: every failure shows in the result, network by network.",
		},
		removed: {
			title: "Credential removed",
			description: "What happened on each network.",
		},
		"not-removed": {
			title: "Nothing was removed",
			description:
				"The screen says why, and who can change it. The owner still controls the account.",
			simulated: "The app has switched off fees for account changes.",
		},
		"removed-own": {
			title: "Removed and signed out",
			description: "The passkey was the one in use, so the session ended.",
		},
		refused: {
			row: 4,
			title: "A removed passkey signs in",
			description:
				"The passkey is still on the device. The wallet says that it is no longer an owner.",
		},
		done: {
			row: 2,
			title: "The account after the removal",
			description:
				"The passkey is no longer in the list of owners. A line says that it was removed.",
		},
	},
	arrows: [
		["account", "review", "Remove"],
		["account", "review-own", "Remove, in use"],
		["review", "removing", "Remove it"],
		["review-own", "removing", "Remove it"],
		["removing", "removed", "confirmed"],
		["removing", "not-removed", "not covered"],
		["removing", "removed-own", "was in use"],
		["removing", "error", "fails"],
		["removed", "done", "Back to the list"],
		["removed-own", "refused", "Signs in again"],
	],
	scenarios: [
		{
			name: "another passkey is removed",
			run: async ({ page, shot }) => {
				const { popup } = await manageNewAccount(page);
				await addPasskey(popup, "Old phone");
				await shot("account", popup);
				const remove = popup
					.getByTestId("manage-owner-row")
					.filter({ hasText: "Old phone" })
					.getByTestId("manage-remove");
				await remove.click();
				await shot("review", popup);

				const refused = await refuseFees(
					popup,
					"wallet-management-not-sponsored",
				);
				await popup.getByTestId("manage-remove-approve").click();
				await expect(popup.getByText("Nothing was removed")).toBeVisible(
					CHANGE,
				);
				await shot("not-removed", popup);
				await refused.stop();
				await popup.getByTestId("manage-flow-done").click();

				await remove.click();
				const bundler = await hold(popup, "**/v1/bundler/**");
				await popup.getByTestId("manage-remove-approve").click();
				await expect(popup.getByText("checking…")).toBeVisible();
				await shot("removing", popup);
				await bundler.release();
				await expect(popup.getByText("Credential removed")).toBeVisible(CHANGE);
				await shot("removed", popup);
				await popup.getByTestId("manage-flow-done").click();
				await expect(popup.getByTestId("manage-owner-row")).toHaveCount(1);
				await expect(
					popup.getByTestId("manage-stray-credential"),
				).toBeVisible();
				await shot("done", popup);
			},
		},
		{
			name: "the passkey in use is removed",
			run: async ({ page, shot }) => {
				const { credentials, popup } = await manageNewAccount(page);
				await addPasskey(popup, "Security key");
				await popup
					.getByTestId("manage-owner-row")
					.filter({ has: popup.getByTestId("manage-owner-current") })
					.getByTestId("manage-remove")
					.click();
				await expect(
					popup.getByTestId("manage-remove-current-warning"),
				).toBeVisible();
				await shot("review-own", popup);
				await popup.getByTestId("manage-remove-approve").click();
				await expect(
					popup.getByTestId("manage-removed-signed-out"),
				).toBeVisible(CHANGE);
				await shot("removed-own", popup);
				await popup.getByTestId("manage-flow-done").click();
				await closeManage(popup);

				const again = await openManagePopup(page, credentials);
				await again.getByTestId("manage-sign-in").click();
				await expect(again.getByTestId("manage-error")).toContainText(
					"no longer an owner",
				);
				await shot("refused", again);
			},
		},
	],
});
