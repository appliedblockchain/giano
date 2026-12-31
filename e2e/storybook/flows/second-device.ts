import { type Browser, expect, type Page } from "@playwright/test";
import { answer, hold } from "../conditions";
import { defineLane } from "../lane";
import { CHANGE, manageNewAccount, openPhone } from "../steps";

const CLAIM = "**/v1/wallet/pending-additions/claim";
const EXPIRED = { error: "pending-expired", message: "simulated" };

/** Opens a pending addition on the first device. Returns the code it shows. */
async function openCode(popup: Page): Promise<string> {
	await popup.getByTestId("manage-add-device").click();
	const code = await popup.getByTestId("manage-claim-code").textContent();
	return (code as string).trim();
}

/** Both devices up to the fingerprints: the phone has its passkey, and nothing is signed. */
async function compare(popup: Page, browser: Browser) {
	const code = await openCode(popup);
	const phone = await openPhone(browser);
	await phone.wallet.getByTestId("manage-claim-entry").click();
	await phone.wallet.getByTestId("manage-claim-input").fill(code);
	await phone.wallet.getByTestId("manage-claim-continue").click();
	await expect(
		phone.wallet.getByTestId("manage-claim-fingerprint"),
	).toBeVisible();
	await expect(popup.getByTestId("manage-consent-fingerprint")).toBeVisible();
	return { ...phone, code };
}

export const secondDevice = defineLane({
	id: "second-device",
	title: "Add a passkey on another device",
	summary:
		"The user has the account on one device and wants it on a phone too. The first device shows a code, the phone creates a passkey, and the user compares the two screens before they approve.",
	screens: {
		account: {
			title: "First device: the account",
			description:
				"The user starts from the screen where they manage the account.",
		},
		code: {
			title: "First device: the code",
			description:
				"A QR code and the same code to type. It brings the phone here, and cannot add anything by itself.",
		},
		"code-expired": {
			title: "First device: the code expired",
			description: "Nobody used the code for a few minutes. Nothing was added.",
			simulated: "The code's time has passed.",
		},
		enter: {
			title: "Phone: enter the code",
			description:
				"The QR code opens this screen with the code filled in. The user can also open the wallet and type it.",
		},
		creating: {
			title: "Phone: creating the passkey",
			description: "Usually visible for a moment only.",
		},
		"code-wrong": {
			title: "Phone: the code does not work",
			description:
				"No addition waits for this code. The screen says what to check. A code that expired or was already used has its own message.",
		},
		"phone-waiting": {
			title: "Phone: compare the fingerprints",
			description:
				"The fingerprint of the passkey the phone created. The screen waits for the first device.",
		},
		compare: {
			title: "First device: compare the fingerprints",
			description:
				"The user approves only if both devices show the same one. This stops anyone from putting their own passkey in between.",
		},
		adding: {
			title: "First device: adding the passkey",
			description:
				"The change runs on one network after the other, each with its own passkey prompt.",
		},
		added: {
			title: "First device: passkey added",
			description: "Where the phone's passkey works now.",
		},
		declined: {
			title: "First device: nothing was added",
			description:
				"The fingerprints did not match, or the user did not want to add a device.",
		},
		"phone-added": {
			title: "Phone: this device was added",
			description: "The phone says so by itself, and how to sign in.",
		},
		"phone-declined": {
			title: "Phone: declined",
			description:
				"The phone says that nothing was added, and that its new passkey can be deleted.",
		},
		"phone-expired": {
			title: "Phone: the code expired",
			description:
				"The approval did not come in time. The screen keeps checking for a few minutes, in case it was approved at the last moment.",
			simulated: "The code's time has passed.",
		},
	},
	arrows: [
		["account", "code", "Add another device"],
		["code", "code-expired", "no one uses it"],
		["code", "enter", "Scans it", "other-device"],
		["enter", "creating", "Create a passkey"],
		["creating", "code-wrong", "not accepted"],
		["creating", "phone-waiting", "created"],
		["phone-waiting", "compare", "passkey arrives", "other-device"],
		["compare", "adding", "They match"],
		["compare", "declined", "They don't match"],
		["adding", "added", "confirmed"],
		["added", "phone-added", "is told", "other-device"],
		["declined", "phone-declined", "is told", "other-device"],
		["phone-waiting", "phone-expired", "no answer in time"],
	],
	scenarios: [
		{
			name: "the phone is added",
			run: async ({ page, browser, shot }) => {
				const { popup } = await manageNewAccount(page);
				await shot("account", popup);
				const code = await openCode(popup);
				await shot("code", popup);

				const phone = await openPhone(
					browser,
					`${new URL("/", popup.url())}#claim=${code}`,
				);
				try {
					const { wallet } = phone;
					await expect(wallet.getByTestId("manage-claim-input")).toHaveValue(
						code,
					);
					await shot("enter", wallet);
					const claim = await hold(wallet, CLAIM);
					await wallet.getByTestId("manage-claim-continue").click();
					await expect(wallet.getByText("Creating passkey…")).toBeVisible();
					await shot("creating", wallet);
					await claim.release();
					await expect(
						wallet.getByTestId("manage-claim-fingerprint"),
					).toBeVisible();
					await shot("phone-waiting", wallet);

					await expect(
						popup.getByTestId("manage-consent-fingerprint"),
					).toBeVisible();
					await shot("compare", popup);
					const bundler = await hold(popup, "**/v1/bundler/**");
					await popup.getByTestId("manage-fingerprint-approve").click();
					await expect(popup.getByText("checking…")).toBeVisible();
					await shot("adding", popup);
					await bundler.release();
					await expect(
						popup.getByText("Passkey added", { exact: true }),
					).toBeVisible(CHANGE);
					await shot("added", popup);
					await expect(wallet.getByTestId("manage-claim-approved")).toBeVisible(
						CHANGE,
					);
					await shot("phone-added", wallet);
				} finally {
					await phone.context.close();
				}
			},
		},
		{
			name: "the fingerprints do not match",
			run: async ({ page, browser, shot }) => {
				const { popup } = await manageNewAccount(page);
				const phone = await compare(popup, browser);
				try {
					await popup.getByTestId("manage-fingerprint-decline").click();
					await expect(popup.getByTestId("manage-declined-note")).toBeVisible();
					await shot("declined", popup);
					await expect(
						phone.wallet.getByTestId("manage-claim-declined"),
					).toBeVisible(CHANGE);
					await shot("phone-declined", phone.wallet);
				} finally {
					await phone.context.close();
				}
			},
		},
		{
			name: "a code that is wrong, or whose time has passed",
			run: async ({ page, browser, shot }) => {
				const { popup } = await manageNewAccount(page);
				const phone = await compare(popup, browser);
				try {
					const { wallet } = phone;
					await answer(wallet, CLAIM, EXPIRED, { status: 410 });
					await expect(wallet.getByTestId("manage-claim-expired")).toBeVisible(
						CHANGE,
					);
					await shot("phone-expired", wallet);
				} finally {
					await phone.context.close();
				}
				await popup.getByTestId("manage-fingerprint-cancel").click();

				await openCode(popup);
				await answer(popup, /\/v1\/wallet\/pending-additions\/[0-9a-f-]{36}$/, {
					status: "expired",
				});
				await expect(popup.getByTestId("manage-expired-note")).toBeVisible();
				await shot("code-expired", popup);

				const other = await openPhone(browser);
				try {
					const { wallet } = other;
					await wallet.getByTestId("manage-claim-entry").click();
					await wallet.getByTestId("manage-claim-input").fill("AB3D-9KFM");
					await wallet.getByTestId("manage-claim-continue").click();
					await expect(wallet.getByTestId("manage-claim-error")).toBeVisible();
					await shot("code-wrong", wallet);
				} finally {
					await other.context.close();
				}
			},
		},
	],
});
