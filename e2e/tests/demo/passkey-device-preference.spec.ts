import { type BrowserContext, expect, type Page, test } from "@playwright/test";
import { ORIGINS } from "../../origins.mjs";
import {
	addVirtualAuthenticator,
	openActionPopup,
	openWalletPopup,
	TENANTS,
	trackResidentCredentials,
	type VirtualCredential,
} from "../helpers";

/**
 * The stock wallet's passkey device preference (openspec prefer-mobile-passkeys, tasks 3.3 and 4.1),
 * through the reference dApp. The e2e wallet-web runs `browser-default`; a test switches it to
 * `prefer-mobile` by rewriting the popup's `/config.json`, which is where the wallet deployment, and
 * only it, sets the value (the dApp has no say). Each WebAuthn call the popup makes is recorded
 * before it reaches the virtual authenticator, so the request options are asserted, not inferred.
 *
 * A virtual authenticator answers whatever it is asked: this proves the options and the guidance,
 * not the browser's native chooser, which needs a real device (task 4.3).
 */
const tenant = TENANTS.stock;
const GUIDANCE = "passkey-device-guidance";

type Ceremony = {
	kind: "get" | "create";
	origin: string;
	hints: string[] | null;
	userVerification: string | null;
	authenticatorAttachment: string | null;
	allowCredentials: number | null;
};

/** Records every navigator.credentials.get/create the context's pages make, with its options. */
async function recordCeremonies(context: BrowserContext): Promise<Ceremony[]> {
	const ceremonies: Ceremony[] = [];
	await context.exposeBinding("__recordCeremony", (_source, ceremony) => {
		ceremonies.push(ceremony as Ceremony);
	});
	await context.addInitScript(() => {
		const credentials = navigator.credentials;
		if (!credentials) return;
		for (const kind of ["get", "create"] as const) {
			const original = credentials[kind].bind(credentials);
			credentials[kind] = (async (options?: CredentialRequestOptions) => {
				const publicKey = options?.publicKey as
					| (PublicKeyCredentialRequestOptions &
							PublicKeyCredentialCreationOptions & { hints?: string[] })
					| undefined;
				await (
					window as unknown as {
						__recordCeremony: (ceremony: unknown) => Promise<void>;
					}
				).__recordCeremony({
					kind,
					origin: location.origin,
					hints: publicKey?.hints ?? null,
					userVerification:
						publicKey?.userVerification ??
						publicKey?.authenticatorSelection?.userVerification ??
						null,
					authenticatorAttachment:
						publicKey?.authenticatorSelection?.authenticatorAttachment ?? null,
					allowCredentials: publicKey?.allowCredentials?.length ?? null,
				});
				return original(options as never);
			}) as never;
		}
	});
	return ceremonies;
}

/** Serves the stock wallet's own `/config.json` with `passkeyDevicePreference: "prefer-mobile"`. */
async function preferMobile(context: BrowserContext): Promise<void> {
	await context.route(`${ORIGINS.wallet}/config.json`, async (route) => {
		const response = await route.fetch();
		const config = await response.json();
		await route.fulfill({
			response,
			json: { ...config, passkeyDevicePreference: "prefer-mobile" },
		});
	});
}

/** The wallet's ceremonies since `from`, so each step is checked on its own calls. */
function walletCeremonies(ceremonies: Ceremony[], from: number): Ceremony[] {
	return ceremonies.slice(from).filter((c) => c.origin === ORIGINS.wallet);
}

/** Connects a new wallet from the demo's header, approving with the keyboard. */
async function connect(
	page: Page,
	expectGuidance: boolean,
): Promise<VirtualCredential[]> {
	await page.goto(ORIGINS.demo);
	const popup = await openWalletPopup(page, "[data-testid=connect]");
	const { cdp } = await addVirtualAuthenticator(popup);
	const credentials = trackResidentCredentials(cdp);
	const approve = popup.getByRole("button", { name: tenant.ui.connect });
	await expect(approve).toBeVisible();
	await expect(popup.getByTestId(GUIDANCE)).toHaveCount(expectGuidance ? 1 : 0);
	// The guidance is text, not a control: the approve button stays reachable and operable from the keyboard.
	await approve.focus();
	await expect(approve).toBeFocused();
	await approve.press("Enter");
	await expect(page.getByTestId("account")).toBeVisible({ timeout: 20_000 });
	return credentials;
}

test("prefer-mobile: hinted ceremonies with guidance; enrollment stays unhinted", async ({
	page,
	context,
}) => {
	test.setTimeout(360_000);
	await preferMobile(context);
	const ceremonies = await recordCeremonies(context);

	// Registration: the hybrid hint is added, nothing that narrows the authenticator is.
	const credentials = await connect(page, true);
	const [registration] = walletCeremonies(ceremonies, 0);
	expect(registration).toMatchObject({
		kind: "create",
		hints: ["hybrid"],
		userVerification: "required",
		authenticatorAttachment: null,
	});

	// A signature: the consent screen shows the guidance and the assertion carries the hint.
	await page.getByTestId("tab-transactions").click();
	await page
		.locator("#signing")
		.getByLabel("Method", { exact: true })
		.selectOption("personal_sign");
	let from = ceremonies.length;
	const sign = await openActionPopup(page, "[data-testid=sign]", credentials);
	await expect(
		sign.getByRole("button", { name: tenant.ui.sign }),
	).toBeVisible();
	await expect(sign.getByTestId(GUIDANCE)).toBeVisible();
	await sign.getByRole("button", { name: tenant.ui.sign, exact: true }).click();
	await expect(
		page.locator("#signing [data-testid=outcome-row]").first(),
	).toHaveAttribute("data-status", "ok", { timeout: 60_000 });
	const signing = walletCeremonies(ceremonies, from);
	expect(signing.length).toBeGreaterThan(0);
	for (const ceremony of signing) {
		expect(ceremony).toMatchObject({
			kind: "get",
			hints: ["hybrid"],
			userVerification: "required",
		});
	}

	// Adding a passkey on this device: the new credential is created unhinted (design D3, the
	// user is told to use this device), and the owner signature that authorises it is hinted.
	await page.getByTestId("tab-wallet").click();
	const manage = await openActionPopup(
		page,
		"[data-testid=manage]",
		credentials,
	);
	await expect(manage.getByTestId("manage-owner-row")).toHaveCount(1);
	from = ceremonies.length;
	await manage.getByTestId("manage-add-passkey").click();
	await expect(manage.getByTestId("manage-consent-fingerprint")).toBeVisible({
		timeout: 30_000,
	});
	// The enrollment step names this device and shows no phone guidance.
	await expect(manage.getByTestId(GUIDANCE)).toHaveCount(0);
	await manage.getByTestId("manage-add-approve").click();
	await expect(manage.getByTestId(GUIDANCE)).toBeVisible();
	await expect(manage.getByTestId("manage-flow-done")).toBeVisible({
		timeout: 90_000,
	});
	const addition = walletCeremonies(ceremonies, from);
	const enrollment = addition.filter((c) => c.kind === "create");
	const authorisation = addition.filter((c) => c.kind === "get");
	expect(enrollment).toHaveLength(1);
	expect(enrollment[0].hints).toBeNull();
	expect(authorisation.length).toBeGreaterThan(0);
	for (const ceremony of authorisation) {
		expect(ceremony.hints).toEqual(["hybrid"]);
	}
});

test("browser-default: no hint and no guidance", async ({ page, context }) => {
	test.setTimeout(180_000);
	const ceremonies = await recordCeremonies(context);

	const credentials = await connect(page, false);
	const [registration] = walletCeremonies(ceremonies, 0);
	expect(registration).toMatchObject({ kind: "create", hints: null });

	await page.getByTestId("tab-transactions").click();
	await page
		.locator("#signing")
		.getByLabel("Method", { exact: true })
		.selectOption("personal_sign");
	const from = ceremonies.length;
	const sign = await openActionPopup(page, "[data-testid=sign]", credentials);
	await expect(
		sign.getByRole("button", { name: tenant.ui.sign }),
	).toBeVisible();
	await expect(sign.getByTestId(GUIDANCE)).toHaveCount(0);
	await sign.getByRole("button", { name: tenant.ui.sign, exact: true }).click();
	await expect(
		page.locator("#signing [data-testid=outcome-row]").first(),
	).toHaveAttribute("data-status", "ok", { timeout: 60_000 });
	const signing = walletCeremonies(ceremonies, from);
	expect(signing.length).toBeGreaterThan(0);
	for (const ceremony of signing) expect(ceremony.hints).toBeNull();
});
