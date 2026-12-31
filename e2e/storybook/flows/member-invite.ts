import { expect } from "@playwright/test";
import {
	connectWallet,
	openActionPopup,
	openManagePopup,
} from "../../tests/helpers";
import { fail, hold } from "../conditions";
import { defineLane } from "../lane";
import {
	CHANGE,
	closeManage,
	invite,
	joinOnPhone,
	openPhone,
	signOut,
	tenant,
	withInvites,
} from "../steps";

const STATUS = "**/v1/wallet/pending-additions/invite/status";
const INVITES = "**/v1/wallet/pending-additions?kind=invite";
const ON = { enabled: true, fingerprintCheck: true };

export const memberInvite = defineLane({
	id: "member-invite",
	title: "Invite a member",
	summary:
		"The admin of an account invites someone else to use it. The app sends the link, and the member sets up a passkey that can do nothing until the admin approves it.",
	screens: {
		app: {
			title: "The app invites a member",
			description: "The admin enters who they invite, in the app.",
			app: true,
		},
		invite: {
			title: "Admin: invite a member",
			description:
				"Who is invited, and what they will be able to do once approved.",
		},
		creating: {
			title: "Admin: creating the invite",
			description: "Usually visible for a moment only.",
		},
		link: {
			title: "The app sends the link",
			description:
				"The popup closes, and the app has a link to send to the member.",
			app: true,
		},
		checking: {
			title: "Member: checking the invite",
			description: "Usually visible for a moment only.",
		},
		join: {
			title: "Member: join the account",
			description: "What the member is about to do. They need no app account.",
		},
		"creating-passkey": {
			title: "Member: creating the passkey",
			description: "Usually visible for a moment only.",
		},
		waiting: {
			title: "Member: waiting for the admin",
			description:
				"The passkey is ready. The member can close the page, and open the link again later.",
		},
		"waiting-plain": {
			title: "Member: waiting, with no fingerprint",
			description:
				"The app can choose that nobody compares fingerprints. The screen then shows none.",
		},
		approved: {
			title: "Member: approved",
			description: "The member can sign in with their passkey.",
		},
		"approved-elsewhere": {
			title: "Member: approved on another device",
			description:
				"The link was opened on a device that does not hold the passkey.",
		},
		declined: {
			title: "Member: the invite was declined",
			description:
				"The admin declined the member, or cancelled the invite. An expired invite has its own message.",
		},
		used: {
			title: "Member: someone used the invite",
			description:
				"Someone else already set up a passkey with this link. The member should tell the admin.",
		},
		off: {
			title: "Member: invites are off",
			description: "The app's team has switched member invites off.",
		},
		unreachable: {
			title: "Member: something went wrong",
			description: "The invite could not be checked. The member can try again.",
			simulated: "The wallet's server fails.",
		},
	},
	arrows: [
		["app", "invite", "Invite"],
		["invite", "creating", "Create invite"],
		["creating", "link", "created"],
		["link", "checking", "opens the link", "other-device"],
		["checking", "join", "valid"],
		["checking", "used", "already used"],
		["checking", "off", "invites off"],
		["checking", "unreachable", "no answer"],
		["join", "creating-passkey", "Create a passkey"],
		["creating-passkey", "waiting", "created"],
		["creating-passkey", "waiting-plain", "no fingerprints"],
		["waiting", "approved", "approved", "other-device"],
		["waiting", "declined", "declined", "other-device"],
		["waiting", "approved-elsewhere", "opens it elsewhere", "other-device"],
	],
	scenarios: [
		{
			name: "from the invite to a member who can sign in",
			run: ({ page, browser, shot }) =>
				withInvites(ON, async () => {
					const { credentials } = await connectWallet(page, tenant);
					const consent = await openActionPopup(
						page,
						"#invite-member",
						credentials,
					);
					await shot("invite", consent);
					const opening = await hold(consent, "**/v1/wallet/pending-additions");
					await consent.getByTestId("invite-approve").click();
					await expect(consent.getByText("Creating the invite")).toBeVisible();
					await shot("creating", consent);
					await Promise.all([consent.waitForEvent("close"), opening.release()]);

					const link = await invite(page, credentials);
					const phone = await openPhone(browser);
					const other = await openPhone(browser);
					try {
						const { wallet } = phone;
						const status = await hold(phone.context, STATUS);
						// A new page: going from the wallet to the link would only change the fragment.
						await wallet.goto("about:blank");
						await wallet.goto(link);
						await expect(
							wallet.getByText("Checking your invite…"),
						).toBeVisible();
						await shot("checking", wallet);
						await status.release();
						const create = wallet.getByTestId("join-create-passkey");
						await expect(create).toBeVisible();
						await shot("join", wallet);
						const claim = await hold(
							wallet,
							"**/v1/wallet/pending-additions/claim",
						);
						await create.click();
						await expect(wallet.getByText("Creating passkey…")).toBeVisible();
						await shot("creating-passkey", wallet);
						await claim.release();
						await expect(wallet.getByTestId("join-fingerprint")).toBeVisible();
						await shot("waiting", wallet);

						await other.wallet.goto("about:blank");
						await other.wallet.goto(link);
						await expect(
							other.wallet.getByTestId("join-refused"),
						).toBeVisible();
						await shot("used", other.wallet);

						const popup = await openManagePopup(page, credentials);
						await popup.getByTestId("manage-review-member").click();
						await popup.getByTestId("invite-approve-member").click();
						await expect(popup.getByTestId("invite-done-note")).toBeVisible(
							CHANGE,
						);
						await expect(wallet.getByTestId("join-approved")).toBeVisible(
							CHANGE,
						);
						await shot("approved", wallet);
						await other.wallet.goto("about:blank");
						await other.wallet.goto(link);
						await expect(
							other.wallet.getByTestId("join-approved-elsewhere"),
						).toBeVisible();
						await shot("approved-elsewhere", other.wallet);
					} finally {
						await phone.context.close();
						await other.context.close();
					}
				}),
		},
		{
			name: "a member who is declined, and a link that cannot be checked",
			run: ({ page, browser, shot }) =>
				withInvites(ON, async () => {
					const { credentials } = await connectWallet(page, tenant);
					const link = await invite(page, credentials);
					const phone = await openPhone(browser);
					try {
						const { wallet } = phone;
						const failed = await fail(wallet, STATUS);
						await wallet.goto("about:blank");
						await wallet.goto(link);
						await expect(wallet.getByTestId("join-retry")).toBeVisible();
						await shot("unreachable", wallet);
						await failed.stop();
						await wallet.getByTestId("join-retry").click();
						await wallet.getByTestId("join-create-passkey").click();
						await expect(wallet.getByTestId("join-waiting")).toBeVisible();

						const popup = await openManagePopup(page, credentials);
						await popup.getByTestId("manage-review-member").click();
						await popup.getByTestId("invite-decline").click();
						await expect(wallet.getByTestId("join-refused")).toBeVisible(
							CHANGE,
						);
						await shot("declined", wallet);
					} finally {
						await phone.context.close();
					}
				}),
		},
		{
			name: "the app compares no fingerprints, then switches invites off",
			run: async ({ page, browser, shot }) => {
				let link = "";
				await withInvites(
					{ enabled: true, fingerprintCheck: false },
					async () => {
						const { credentials } = await connectWallet(page, tenant);
						link = await invite(page, credentials);
						const phone = await joinOnPhone(browser, link);
						await shot("waiting-plain", phone.wallet).finally(() =>
							phone.context.close(),
						);
					},
				);
				await withInvites({ enabled: false }, async () => {
					const phone = await openPhone(browser, link);
					try {
						await expect(
							phone.wallet.getByTestId("join-refused"),
						).toBeVisible();
						await shot("off", phone.wallet);
					} finally {
						await phone.context.close();
					}
				});
			},
		},
	],
});

export const memberApproval = defineLane({
	id: "member-approval",
	title: "Approve a member",
	summary:
		"The admin approves the passkey a member set up. They get there from the account, or from the app, which can open the pending members alone.",
	screens: {
		app: {
			title: "The app opens the pending members",
			description: "The admin chooses to review who is waiting.",
			app: true,
		},
		account: {
			title: "Pending members in the account",
			description:
				"Someone is waiting for the admin, and someone has not used their invite yet.",
			column: 2,
		},
		cancel: {
			row: 1,
			title: "Cancel an invite",
			description: "The screen asks first: the link stops working for good.",
		},
		"cancel-failed": {
			row: 1,
			title: "Invite not cancelled",
			description: "The link still works, and the screen says so.",
			simulated: "The wallet's server fails to cancel the invite.",
		},
		"signed-out": {
			title: "Signed out",
			description: "The admin signs in to see who is waiting.",
		},
		none: {
			title: "No one is waiting",
			description: "An invite that nobody has used does not count.",
		},
		several: {
			title: "Several members are waiting",
			description:
				"Each one is reviewed alone. When only one is waiting, their review opens at once.",
		},
		unknown: {
			title: "The members could not be read",
			description: "The screen never shows this as an empty list.",
			simulated: "The wallet's server fails to list the members.",
		},
		review: {
			title: "Review the member",
			description:
				"Who they are, the device they used, and the fingerprint to check with them. Once approved, they have full control.",
		},
		"review-plain": {
			title: "Review, with no fingerprint",
			description: "The app can choose that nobody compares fingerprints.",
		},
		checking: {
			title: "Checking",
			description:
				"The wallet checks that the invite is still the same before anything is signed. Usually visible for a moment only.",
		},
		error: {
			title: "The member could not be added",
			description:
				"Here the fee could not be checked. An invite that changed meanwhile shows the same screen, with its own reason.",
			simulated: "The service that covers fees fails.",
		},
		declined: {
			row: 2,
			title: "Member declined",
			description: "The invite is closed, and the member is told.",
		},
		adding: {
			title: "Adding the member",
			description:
				"The change runs on one network after the other, each with its own passkey prompt.",
		},
		added: {
			title: "Member added",
			description: "Where the member's passkey works now.",
		},
		"not-saved": {
			title: "Added, but not saved yet",
			description:
				"The member's passkey is an owner, but the wallet has no record of it, so they cannot sign in yet.",
			simulated: "The wallet's server fails to save the member.",
		},
		unsaved: {
			title: "A member to save later",
			description:
				"The pending members offer to save, never to approve a second time.",
			simulated: "The wallet's server failed to save the member.",
		},
		"unsaved-failed": {
			title: "Still not saved",
			description: "The admin can try again.",
			simulated: "The wallet's server fails to save the member.",
		},
	},
	arrows: [
		["app", "none", "no one"],
		["app", "signed-out", "signed out"],
		["app", "several", "several"],
		["app", "unknown", "no answer"],
		["signed-out", "review", "one waiting"],
		["several", "review", "Review"],
		["account", "review", "Review"],
		["account", "cancel", "Cancel invite"],
		["cancel", "cancel-failed", "fails"],
		["several", "review-plain", "no check"],
		["review", "checking", "Approve"],
		["review-plain", "checking", "Approve"],
		["review", "declined", "Decline"],
		["checking", "error", "no answer"],
		["checking", "adding", "unchanged"],
		["adding", "added", "confirmed"],
		["adding", "not-saved", "save fails"],
		["not-saved", "unsaved", "Later"],
		["unsaved", "unsaved-failed", "Save fails"],
	],
	scenarios: [
		{
			name: "from the account: an invite cancelled, a member approved",
			run: ({ page, browser, shot }) =>
				withInvites(ON, async () => {
					const { credentials } = await connectWallet(page, tenant);
					const phone = await joinOnPhone(
						browser,
						await invite(page, credentials),
					);
					await phone.context.close();
					await invite(page, credentials);
					const popup = await openManagePopup(page, credentials);
					await expect(popup.getByTestId("manage-pending-member")).toHaveCount(
						2,
					);
					await shot("account", popup);
					await popup.getByTestId("manage-cancel-invite").click();
					await shot("cancel", popup);
					await fail(popup, "**/v1/wallet/pending-additions/*/decline");
					await popup.getByTestId("manage-cancel-invite-confirm").click();
					await expect(
						popup.getByTestId("manage-cancel-invite-error"),
					).toBeVisible();
					await shot("cancel-failed", popup);

					const review = popup.getByTestId("manage-review-member");
					await review.click();
					const approve = popup.getByTestId("invite-approve-member");
					await expect(approve).toBeVisible();
					await shot("review", popup);
					const failed = await fail(popup, "**/v1/paymaster");
					await approve.click();
					await expect(
						popup.getByText("The member could not be added"),
					).toBeVisible();
					await shot("error", popup);
					await failed.stop();
					await popup.getByTestId("manage-flow-done").click();

					await review.click();
					await expect(approve).toBeVisible();
					const fees = await hold(popup, "**/v1/paymaster");
					const bundler = await hold(popup, "**/v1/bundler/**");
					await approve.click();
					await expect(popup.getByTestId("invite-preparing")).toBeVisible();
					await shot("checking", popup);
					await fees.release();
					await expect(popup.getByText("checking…")).toBeVisible();
					await shot("adding", popup);
					await bundler.release();
					await expect(popup.getByText("Member added")).toBeVisible(CHANGE);
					await shot("added", popup);
				}),
		},
		{
			name: "from the app: no one, several, and one declined",
			run: ({ page, browser, shot }) =>
				withInvites(ON, async () => {
					const { credentials } = await connectWallet(page, tenant);
					const open = () =>
						openActionPopup(page, "#review-members", credentials);
					const none = await open();
					await expect(none.getByTestId("review-members-none")).toBeVisible();
					await shot("none", none);
					await closeManage(none);

					for (let member = 0; member < 2; member++) {
						const phone = await joinOnPhone(
							browser,
							await invite(page, credentials),
						);
						await phone.context.close();
					}
					const failed = await fail(page.context(), INVITES);
					const unknown = await open();
					await expect(
						unknown.getByTestId("review-members-unknown"),
					).toBeVisible();
					await shot("unknown", unknown);
					await failed.stop();
					await closeManage(unknown);

					const several = await open();
					await expect(several.getByTestId("manage-review-member")).toHaveCount(
						2,
					);
					await shot("several", several);
					await several.getByTestId("manage-review-member").first().click();
					await several.getByTestId("invite-decline").click();
					await expect(
						several.getByTestId("invite-declined-note"),
					).toBeVisible();
					await shot("declined", several);
					await several.getByTestId("manage-flow-done").click();
					await closeManage(several);

					await signOut(page);
					const signedOut = await open();
					await expect(signedOut.getByTestId("manage-sign-in")).toBeVisible();
					await shot("signed-out", signedOut);
				}),
		},
		{
			name: "a member who is approved and not saved",
			run: ({ page, browser, shot }) =>
				withInvites({ enabled: true, fingerprintCheck: false }, async () => {
					const { credentials } = await connectWallet(page, tenant);
					const phone = await joinOnPhone(
						browser,
						await invite(page, credentials),
					);
					await phone.context.close();
					const popup = await openActionPopup(
						page,
						"#review-members",
						credentials,
					);
					const approve = popup.getByTestId("invite-approve-member");
					await expect(approve).toBeVisible();
					await shot("review-plain", popup);
					await fail(popup, "**/v1/wallet/pending-additions/*/complete");
					await approve.click();
					await expect(popup.getByTestId("manage-save-failed")).toBeVisible(
						CHANGE,
					);
					await shot("not-saved", popup);
					await popup.getByTestId("manage-save-later").click();
					const save = popup.getByTestId("review-member-save");
					await expect(save).toBeVisible();
					await shot("unsaved", popup);
					await save.click();
					await expect(
						popup.getByTestId("review-member-save-error"),
					).toBeVisible();
					await shot("unsaved-failed", popup);
				}),
		},
	],
});
