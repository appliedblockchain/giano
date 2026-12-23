import {
	type Browser,
	type BrowserContext,
	expect,
	type Page,
	test,
} from "@playwright/test";
import { ORIGINS } from "../../origins.mjs";
import {
	addVirtualAuthenticator,
	closePasskeyCreated,
	connectButton,
	openActionPopup,
	openWalletPopup,
	seedCredentials,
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

type Recorder = {
	ceremonies: Ceremony[];
	/**
	 * Holds every WebAuthn call made from now on (after recording it) until the returned
	 * function is called. The `applying` step of a management flow lasts only while its
	 * authorising prompts are open, so a check on it is made while they are held.
	 */
	hold: () => () => void;
};

/** Records every navigator.credentials.get/create the context's pages make, with its options. */
async function recordCeremonies(context: BrowserContext): Promise<Recorder> {
	const ceremonies: Ceremony[] = [];
	let held: Promise<void> | null = null;
	await context.exposeBinding("__recordCeremony", (_source, ceremony) => {
		ceremonies.push(ceremony as Ceremony);
		return held ?? undefined;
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
	return {
		ceremonies,
		hold: () => {
			let release = () => {};
			held = new Promise<void>((resolve) => {
				release = resolve;
			});
			return () => {
				held = null;
				release();
			};
		},
	};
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
	const approve = connectButton(popup, tenant);
	await expect(approve).toBeVisible();
	await expect(popup.getByTestId(GUIDANCE)).toHaveCount(expectGuidance ? 1 : 0);
	// The guidance is text, not a control: the approve button stays reachable and operable from the keyboard.
	await approve.focus();
	await expect(approve).toBeFocused();
	await approve.press("Enter");
	// A new wallet: the stock wallet asks to name the passkey before the app hears back.
	await closePasskeyCreated(popup);
	await expect(page.getByTestId("account")).toBeVisible({ timeout: 20_000 });
	return credentials;
}

/**
 * Clicks `approve` with the WebAuthn calls held, then checks the `applying` step titled
 * `title` while its authorising prompt is open: the guidance is there exactly when
 * `expectGuidance`. Releases the prompts and waits for the flow to finish.
 */
async function checkApplying(
	popup: Page,
	recorder: Recorder,
	approve: string,
	title: string,
	expectGuidance: boolean,
): Promise<Ceremony[]> {
	const from = recorder.ceremonies.length;
	const release = recorder.hold();
	try {
		await popup.getByTestId(approve).click();
		// The kit's consent gate: no signature is asked for before the approval.
		await expect
			.poll(
				() =>
					walletCeremonies(recorder.ceremonies, from).filter(
						(c) => c.kind === "get",
					).length,
				{ timeout: 30_000 },
			)
			.toBeGreaterThan(0);
		await expect(popup.getByRole("heading", { name: title })).toBeVisible();
		await expect(popup.getByTestId(GUIDANCE)).toHaveCount(
			expectGuidance ? 1 : 0,
		);
	} finally {
		release();
	}
	await expect(popup.getByTestId("manage-flow-done")).toBeVisible({
		timeout: 90_000,
	});
	return walletCeremonies(recorder.ceremonies, from);
}

/** Adds the EOA as an owner, checking the authorising step. */
async function addAddress(
	manage: Page,
	recorder: Recorder,
	expectGuidance: boolean,
): Promise<Ceremony[]> {
	const from = recorder.ceremonies.length;
	await manage.getByTestId("manage-add-address").click();
	await manage.getByTestId("manage-address-input").fill(EOA);
	await manage.getByTestId("manage-address-continue").click();
	await expect(manage.getByTestId("manage-address-full")).toHaveText(EOA);
	// The acknowledgement still gates the approval, and nothing was signed yet.
	await expect(manage.getByTestId("manage-address-approve")).toBeDisabled();
	await manage.getByTestId("manage-address-understood").check();
	expect(walletCeremonies(recorder.ceremonies, from)).toHaveLength(0);
	return checkApplying(
		manage,
		recorder,
		"manage-address-approve",
		"Adding the external address…",
		expectGuidance,
	);
}

/**
 * The management sign-in, in a fresh browser (no session): the signed-out view shows the
 * guidance exactly when `expectGuidance`. With `credentials`, signs in with them and
 * returns the sign-in's ceremonies.
 */
async function signedOutView(
	browser: Browser,
	expectGuidance: boolean,
	credentials?: VirtualCredential[],
): Promise<Ceremony[]> {
	const fresh = await browser.newContext();
	try {
		if (expectGuidance) await preferMobile(fresh);
		const recorder = await recordCeremonies(fresh);
		const wallet = await fresh.newPage();
		await wallet.goto(tenant.walletUrl);
		await expect(wallet.getByTestId("manage-sign-in")).toBeVisible({
			timeout: 30_000,
		});
		await expect(wallet.getByTestId(GUIDANCE)).toHaveCount(
			expectGuidance ? 1 : 0,
		);
		if (!credentials) return [];
		const { cdp, authenticatorId } = await addVirtualAuthenticator(wallet);
		await seedCredentials(cdp, authenticatorId, credentials);
		await wallet.getByTestId("manage-sign-in").click();
		await expect(wallet.getByTestId("settings-address")).toBeVisible({
			timeout: 30_000,
		});
		return walletCeremonies(recorder.ceremonies, 0);
	} finally {
		await fresh.close();
	}
}

/** Anvil account #1, checksummed: an owner that needs no second authenticator. */
const EOA = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

test("prefer-mobile: hinted ceremonies with guidance; enrollment stays unhinted", async ({
	page,
	context,
	browser,
}) => {
	test.setTimeout(600_000);
	await preferMobile(context);
	const recorder = await recordCeremonies(context);
	const { ceremonies } = recorder;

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
	await expect(
		manage.getByRole("heading", { name: "Review: add this passkey" }),
	).toBeVisible();
	await expect(
		manage.getByText("A new passkey was created on this device."),
	).toBeVisible();
	await expect(manage.getByTestId(GUIDANCE)).toHaveCount(0);
	// Only the enrollment ran so far: the authorising signature waits for the approval.
	expect(walletCeremonies(ceremonies, from).map((c) => c.kind)).toEqual([
		"create",
	]);
	const addition = [
		...walletCeremonies(ceremonies, from),
		...(await checkApplying(
			manage,
			recorder,
			"manage-add-approve",
			"Adding the passkey…",
			true,
		)),
	];
	const enrollment = addition.filter((c) => c.kind === "create");
	const authorisation = addition.filter((c) => c.kind === "get");
	expect(enrollment).toHaveLength(1);
	expect(enrollment[0].hints).toBeNull();
	expect(authorisation.length).toBeGreaterThan(0);
	for (const ceremony of authorisation) {
		expect(ceremony.hints).toEqual(["hybrid"]);
	}

	// Adding an address, then removing it: each authorising signature is hinted, with the guidance.
	await manage.getByTestId("manage-flow-done").click();
	const address = await addAddress(manage, recorder, true);
	await manage.getByTestId("manage-flow-done").click();
	await manage
		.locator("[data-testid=manage-owner-row]", { hasText: "External address" })
		.getByTestId("manage-remove")
		.click();
	const removal = await checkApplying(
		manage,
		recorder,
		"manage-remove-approve",
		"Removing…",
		true,
	);
	for (const step of [address, removal]) {
		expect(step.length).toBeGreaterThan(0);
		for (const ceremony of step) {
			expect(ceremony).toMatchObject({ kind: "get", hints: ["hybrid"] });
		}
	}

	// The management sign-in: the signed-out view shows the guidance, and the sign-in is hinted.
	const signIn = await signedOutView(browser, true, credentials);
	expect(signIn.length).toBeGreaterThan(0);
	for (const ceremony of signIn) {
		expect(ceremony).toMatchObject({ kind: "get", hints: ["hybrid"] });
	}
});

test("browser-default: no hint and no guidance", async ({
	page,
	context,
	browser,
}) => {
	test.setTimeout(300_000);
	const recorder = await recordCeremonies(context);
	const { ceremonies } = recorder;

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

	// An owner change: no guidance on its authorising step, and the signature is unhinted.
	await page.getByTestId("tab-wallet").click();
	const manage = await openActionPopup(
		page,
		"[data-testid=manage]",
		credentials,
	);
	await expect(manage.getByTestId("manage-owner-row")).toHaveCount(1);
	const address = await addAddress(manage, recorder, false);
	expect(address.length).toBeGreaterThan(0);
	for (const ceremony of address) expect(ceremony.hints).toBeNull();

	// The management sign-in shows no guidance either.
	await signedOutView(browser, false);
});
