import { expect } from "@playwright/test";
import {
	connectWallet,
	openActionPopup,
	openManagePopup,
} from "../../tests/helpers";
import { fail, hold } from "../conditions";
import { defineLane } from "../lane";
import {
	addPasskey,
	CHANGE,
	closeManage,
	manageNewAccount,
	reviewAddress,
	revokeSessions,
	signOut,
	tenant,
} from "../steps";

export const manage = defineLane({
	id: "manage",
	title: "Manage the account",
	summary:
		"The user opens the account from the app, or on the wallet's own page, to see who can use it. The app learns only that they closed it.",
	screens: {
		app: {
			title: "The app opens the account",
			description:
				"The user chooses to manage their account in the app. The wallet's own page shows the same screens.",
			app: true,
		},
		"signed-out": {
			title: "Signed out",
			description:
				"The user signs in, adds this device to an account they have, or creates an account.",
		},
		loading: {
			title: "Loading",
			description: "Usually visible for a moment only.",
		},
		account: {
			title: "One passkey",
			description:
				"The account, the networks it is on, and the only passkey that can use it. The last one cannot be removed.",
		},
		owners: {
			title: "Several passkeys and an address",
			description:
				"Everything that can use the account, with where each passkey is kept and when it was added. The one in use is marked.",
		},
		unreadable: {
			title: "The account cannot be read",
			description:
				"No network answered. The screen says so, and never shows an empty list.",
			simulated: "No network can be reached.",
		},
		"one-unreachable": {
			title: "One network cannot be read",
			description:
				"The owners come from the networks that answered. The other one says that it is unreachable.",
			simulated: "One network cannot be reached.",
		},
		"not-created": {
			title: "Account on no network yet",
			description:
				"Connecting creates the account on the app's network. When that fails, owners can be managed after the first transaction.",
			simulated: "The account could not be created while connecting.",
		},
		renaming: {
			title: "Rename a passkey",
			description: "The name is for the user only, and can be empty.",
		},
		"rename-failed": {
			title: "Name not saved",
			description: "The name typed stays in the box, to try again.",
			simulated: "The wallet's server fails to save the name.",
		},
		"signed-out-everywhere": {
			title: "Signed out everywhere",
			description:
				"Every device signed in to the account is signed out, this one included.",
		},
		"sign-out-unconfirmed": {
			title: "Other devices not confirmed",
			description:
				"This device is signed out. The wallet could not confirm the others, and says what to do.",
			simulated: "The wallet's server fails to sign the other devices out.",
		},
		"session-ended": {
			title: "Session ended",
			description:
				"The app's team, or the user on another device, ended the session. The next action asks for a new sign-in.",
		},
		back: {
			title: "Back to the app",
			description: "The popup closes. The app gets no data.",
			app: true,
		},
	},
	arrows: [
		["app", "signed-out", "signed out"],
		["app", "loading", "signed in"],
		["signed-out", "loading", "Sign in"],
		["loading", "account", "one passkey"],
		["loading", "owners", "several owners"],
		["loading", "unreadable", "no answer"],
		["loading", "one-unreachable", "one has no answer"],
		["loading", "not-created", "not created"],
		["account", "renaming", "Rename"],
		["owners", "signed-out-everywhere", "Sign out everywhere"],
		["owners", "sign-out-unconfirmed", "Sign out, no answer"],
		["owners", "session-ended", "session is over"],
		["renaming", "rename-failed", "Save fails"],
		["renaming", "account", "Save"],
		["unreadable", "loading", "Try again"],
		["owners", "back", "Done"],
	],
	scenarios: [
		{
			name: "the account of a new user, and a new name for its passkey",
			run: async ({ page, shot }) => {
				const { credentials, popup } = await manageNewAccount(page);
				await expect(popup.getByTestId("manage-last-owner-note")).toBeVisible();
				await shot("account", popup);
				await popup.getByTestId("manage-rename").click();
				await popup.getByTestId("manage-rename-input").fill("My laptop");
				await shot("renaming", popup);
				await fail(popup, "**/v1/me/credentials/*");
				await popup.getByTestId("manage-rename-save").click();
				await expect(popup.getByTestId("manage-rename-error")).toBeVisible();
				await shot("rename-failed", popup);
				await popup.getByTestId("manage-rename-cancel").click();
				await closeManage(popup);

				const me = await hold(page.context(), "**/v1/me");
				const loading = await openManagePopup(page, credentials);
				await expect(loading.getByText("Loading…")).toBeVisible();
				await shot("loading", loading);
				await me.release();
				await closeManage(loading);

				const network = await fail(page.context(), "**/v1/rpc/31338");
				const partial = await openManagePopup(page, credentials);
				await expect(partial.getByText("Unreachable")).toBeVisible(CHANGE);
				await shot("one-unreachable", partial);
				await network.stop();
				await closeManage(partial);

				await fail(page.context(), "**/v1/rpc/*");
				const unreadable = await openManagePopup(page, credentials);
				await expect(unreadable.getByTestId("manage-unreadable")).toBeVisible(
					CHANGE,
				);
				await shot("unreadable", unreadable);
			},
		},
		{
			name: "an account with several owners, and signing out everywhere",
			run: async ({ page, shot }) => {
				const { popup } = await manageNewAccount(page);
				await addPasskey(popup, "Security key");
				await reviewAddress(popup);
				await popup.getByTestId("manage-address-approve").click();
				await popup.getByTestId("manage-flow-done").click(CHANGE);
				await expect(popup.getByTestId("manage-owner-row")).toHaveCount(3);
				await shot("owners", popup);
				await popup.getByTestId("manage-logout-all").click();
				await expect(popup.getByTestId("manage-notice")).toBeVisible();
				await shot("signed-out-everywhere", popup);
			},
		},
		{
			name: "an account that no network has yet",
			run: async ({ page, shot }) => {
				await fail(page.context(), "**/v1/bundler/**");
				const { credentials } = await connectWallet(page, tenant);
				const popup = await openManagePopup(page, credentials);
				await expect(
					popup.getByText("not deployed on any served network"),
				).toBeVisible();
				await shot("not-created", popup);
			},
		},
		{
			name: "the other devices could not be signed out",
			run: async ({ page, shot }) => {
				const { popup } = await manageNewAccount(page);
				await fail(popup, "**/v1/sessions/logout-all");
				await popup.getByTestId("manage-logout-all").click();
				await expect(popup.getByTestId("manage-notice")).toContainText(
					"couldn't confirm the others",
				);
				await shot("sign-out-unconfirmed", popup);
			},
		},
		{
			name: "the user is signed out",
			run: async ({ page, shot }) => {
				const { credentials, popup } = await manageNewAccount(page);
				await revokeSessions(popup);
				await popup.getByTestId("manage-rename").click();
				await popup.getByTestId("manage-rename-save").click();
				await expect(popup.getByTestId("manage-notice")).toBeVisible();
				await shot("session-ended", popup);
				await popup.getByTestId("manage-sign-in").click();
				await expect(popup.getByTestId("manage-owner-row")).toHaveCount(1);
				await closeManage(popup);

				await signOut(page);
				const signedOut = await openActionPopup(page, "#manage", credentials);
				await expect(signedOut.getByTestId("manage-sign-in")).toBeVisible();
				await shot("signed-out", signedOut);
			},
		},
	],
});
