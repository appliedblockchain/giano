import {
	type Browser,
	type BrowserContext,
	expect,
	type Page,
	test,
} from "@playwright/test";
import { CHAINS, ORIGINS } from "../origins.mjs";
import {
	addVirtualAuthenticator,
	approveConnect,
	connectWallet,
	expectOutContains,
	openActionPopup,
	openManagePopup,
	openWalletPopup,
	readOnChainOwners,
	seedCredentials,
	TENANTS,
	trackResidentCredentials,
	type VirtualCredential,
} from "./helpers";
import { platformCall, platformSignIn } from "./platform-api";

/**
 * Member invites, security level 1 for adding a passkey (openspec member-invites, PS-3). The admin
 * invites a member from the tenant's app and closes the dApp page; the member sets up a passkey from
 * the link with no admin present, and closes the page; the admin comes back, reviews it and approves
 * it on-chain; the member opens the link again, signs in to the admin's wallet and transacts.
 */

const tenant = TENANTS.stock;
const WALLET_API = process.env.WALLET_API_URL ?? ORIGINS.api;
const LABEL = "Maria (maria@example.com)";

let platformToken: string;

type InviteSettings = { enabled: boolean; fingerprintCheck: boolean };

/** The tenant's settings as they were before these tests, restored after them. */
let invitesBefore: InviteSettings = { enabled: false, fingerprintCheck: true };

async function readInvites(): Promise<InviteSettings> {
	const read = await platformCall(
		"GET",
		`/v1/platform/tenants/${tenant.slug}`,
		{
			headers: { authorization: `Bearer ${platformToken}` },
		},
	);
	expect(read.status).toBe(200);
	const { memberInvites } = read.json<{
		tenant: { memberInvites: InviteSettings };
	}>().tenant;
	return {
		enabled: memberInvites.enabled,
		fingerprintCheck: memberInvites.fingerprintCheck,
	};
}

const escapeRegExp = (value: string) =>
	value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** The status wallet-api gives the invite's token on the stock tenant's origin. */
async function inviteStatus(token: string, origin = tenant.walletUrl) {
	const response = await fetch(
		`${WALLET_API}/v1/wallet/pending-additions/invite/status`,
		{
			method: "POST",
			headers: {
				"content-type": "application/json",
				origin: origin.replace(/\/$/, ""),
			},
			body: JSON.stringify({ inviteToken: token }),
		},
	);
	return {
		status: response.status,
		body: (await response.json()) as Record<string, string>,
	};
}

const setInvites = (enabled: boolean) => patchInvites({ enabled });

async function patchInvites(memberInvites: Partial<InviteSettings>) {
	const read = await platformCall(
		"GET",
		`/v1/platform/tenants/${tenant.slug}`,
		{
			headers: { authorization: `Bearer ${platformToken}` },
		},
	);
	expect(read.status).toBe(200);
	const { version } = read.json<{ tenant: { version: number } }>().tenant;
	const patched = await platformCall(
		"PATCH",
		`/v1/platform/tenants/${tenant.slug}`,
		{
			body: { memberInvites },
			headers: {
				authorization: `Bearer ${platformToken}`,
				"if-match": `"${version}"`,
			},
		},
	);
	expect(patched.status, "the platform admin switches member invites").toBe(
		200,
	);
}

/** The admin, signed in on the dApp; invites from it and returns the link the dApp received. */
async function invite(
	page: Page,
	credentials: VirtualCredential[],
): Promise<string> {
	const out = page.getByTestId("out");
	const answers = async () =>
		((await out.textContent()) ?? "").match(/invite: \{|invite:error/g)
			?.length ?? 0;
	const before = await answers();
	const popup = await openActionPopup(page, "#invite-member", credentials);
	await expect(popup.getByTestId("invite-label")).toHaveText(LABEL);
	await popup.getByTestId("invite-approve").click();
	await expect.poll(answers, { timeout: 30_000 }).toBe(before + 1);
	const text = (await out.textContent()) ?? "";
	const url = [...text.matchAll(/"inviteUrl":"([^"]+)"/g)].at(-1)?.[1];
	if (!url) throw new Error(`the dApp received no invite link:\n${text}`);
	return url;
}

/** The member: a browser of their own that has never seen the wallet, holding the invite link. */
async function openInvite(browser: Browser, inviteUrl: string) {
	const context = await browser.newContext();
	const wallet = await context.newPage();
	// Opened straight from the link, as from an email: the wallet reads the token on load. (Going
	// to the wallet first and then to the link would only change the fragment, with no new load.)
	await wallet.goto(inviteUrl);
	const { cdp } = await addVirtualAuthenticator(wallet, { synced: true });
	const credentials = trackResidentCredentials(cdp);
	cdp.on(
		"WebAuthn.credentialAsserted" as never,
		((event: { credential: VirtualCredential }) => {
			const index = credentials.findIndex(
				(credential) =>
					credential.credentialId === event.credential.credentialId,
			);
			if (index !== -1) credentials[index] = event.credential;
		}) as never,
	);
	return { context, wallet, credentials };
}

test.describe("member invites (PS-3)", () => {
	let member: BrowserContext | undefined;

	test.beforeAll(async () => {
		platformToken = await platformSignIn();
		invitesBefore = await readInvites();
		await patchInvites({ enabled: true, fingerprintCheck: true });
	});

	test.afterAll(async () => {
		await patchInvites(invitesBefore);
	});

	test.afterEach(async () => {
		await member?.close();
		member = undefined;
	});

	test("the admin invites, the member joins while the admin is away, the admin approves later, and the member signs in and transacts", async ({
		page,
		browser,
	}) => {
		const admin = await connectWallet(page, tenant);
		const inviteUrl = await invite(page, admin.credentials);
		expect(inviteUrl).toMatch(
			new RegExp(
				`^${escapeRegExp(tenant.walletUrl.replace(/\/$/, ""))}/#invite=[A-Za-z0-9_-]{40,}$`,
			),
		);
		// The admin goes away: their dApp page closes.
		const adminContext = page.context();
		const adminPage = await adminContext.newPage();
		await page.close();

		// The member sets up a passkey from the link. It can do nothing yet.
		const m = await openInvite(browser, inviteUrl);
		member = m.context;
		await m.wallet.getByTestId("join-create-passkey").click();
		await expect(m.wallet.getByTestId("join-waiting")).toBeVisible({
			timeout: 30_000,
		});
		await expect(m.wallet.getByTestId("join-label")).toHaveText(LABEL);
		// The brand, then the label the admin approved (openspec app-passkey-names).
		expect(m.credentials[0].userName).toBe(`Giano E2E · ${LABEL}`);
		const fingerprint =
			(await m.wallet.getByTestId("join-fingerprint").textContent()) ?? "";
		expect(fingerprint).toMatch(/^[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$/);
		// The token is out of the address bar.
		expect(m.wallet.url()).not.toContain("#invite=");
		// The member closes the page, as the waiting screen allows.
		await m.wallet.close();

		// The admin comes back, sees the pending member, and approves after comparing.
		await adminPage.goto(tenant.dappUrl);
		const manage = await openManagePopup(adminPage, admin.credentials);
		const pending = manage.getByTestId("manage-pending-member");
		await expect(pending).toHaveAttribute("data-status", "filled", {
			timeout: 30_000,
		});
		await expect(pending).toContainText(LABEL);
		await manage.getByTestId("manage-review-member").click();
		await expect(manage.getByTestId("invite-confirm-fingerprint")).toHaveText(
			fingerprint,
		);
		await expect(manage.getByTestId("invite-confirm-warning")).toContainText(
			"full control",
		);
		await manage.getByTestId("invite-approve-member").click();
		await expect(manage.getByTestId("invite-done-note")).toBeVisible({
			timeout: 90_000,
		});
		// On-chain: the member's passkey is the wallet's second owner (WM-67).
		expect(
			(await readOnChainOwners(admin.address, CHAINS.a)).owners,
		).toHaveLength(2);
		const onB = await readOnChainOwners(admin.address, CHAINS.b);
		if (onB.deployed) expect(onB.owners).toHaveLength(2);

		// The member opens the link again on the same device: it knows the passkey it set up, says
		// it was approved, and signs in to the admin's wallet.
		const back = await m.context.newPage();
		await back.goto(inviteUrl);
		const { cdp: backCdp, authenticatorId: backAuth } =
			await addVirtualAuthenticator(back);
		await seedCredentials(backCdp, backAuth, m.credentials);
		await expect(back.getByTestId("join-approved")).toBeVisible({
			timeout: 30_000,
		});
		await back.getByTestId("join-sign-in").click();
		await expect(back.getByTestId("settings-address")).toHaveText(
			admin.address,
			{ timeout: 30_000 },
		);

		// The member transacts from the tenant's app with their own passkey.
		const dapp = await m.context.newPage();
		await dapp.goto(tenant.dappUrl);
		const connect = await openWalletPopup(dapp, "#connect");
		const { cdp, authenticatorId } = await addVirtualAuthenticator(connect);
		await seedCredentials(cdp, authenticatorId, m.credentials);
		await approveConnect(connect, tenant);
		await expectOutContains(dapp, `accounts: ["${admin.address}"`);
		const send = await openActionPopup(dapp, "#send", m.credentials);
		await send.getByRole("button", { name: tenant.ui.approveTx }).click();
		await expectOutContains(dapp, "receipt:success: true");
	});

	test("an invite the admin cancelled cannot be used", async ({
		page,
		browser,
	}) => {
		const admin = await connectWallet(page, tenant);
		const inviteUrl = await invite(page, admin.credentials);
		const manage = await openManagePopup(page, admin.credentials);
		await expect(manage.getByTestId("manage-pending-member")).toHaveAttribute(
			"data-status",
			"open",
			{ timeout: 30_000 },
		);
		// Cancelling spends the link for good, so it asks first.
		await manage.getByTestId("manage-cancel-invite").click();
		await manage.getByTestId("manage-cancel-invite-confirm").click();
		await expect(manage.getByTestId("manage-pending-members")).toHaveCount(0, {
			timeout: 30_000,
		});

		const m = await openInvite(browser, inviteUrl);
		member = m.context;
		await expect(m.wallet.getByTestId("join-refused")).toContainText(
			"declined or cancelled",
			{ timeout: 30_000 },
		);
		// wallet-api refuses the claim itself, not only the screen.
		const claim = await fetch(
			`${WALLET_API}/v1/wallet/pending-additions/claim`,
			{
				method: "POST",
				headers: {
					"content-type": "application/json",
					origin: tenant.walletUrl.replace(/\/$/, ""),
				},
				body: JSON.stringify({
					inviteToken: new URL(inviteUrl).hash.replace("#invite=", ""),
				}),
			},
		);
		expect(claim.status).toBe(409);
		await expect(m.wallet.getByTestId("join-create-passkey")).toHaveCount(0);
	});

	test("a declined member is told so, and a spent link sets up no second passkey", async ({
		page,
		browser,
	}) => {
		const admin = await connectWallet(page, tenant);
		const inviteUrl = await invite(page, admin.credentials);
		const m = await openInvite(browser, inviteUrl);
		member = m.context;
		await m.wallet.getByTestId("join-create-passkey").click();
		await expect(m.wallet.getByTestId("join-waiting")).toBeVisible({
			timeout: 30_000,
		});

		// The same link, opened by someone else, offers no passkey, and says it was used: whoever
		// opened it last must warn the admin before the passkey is approved.
		const other = await browser.newContext();
		try {
			const page2 = await other.newPage();
			await page2.goto(inviteUrl);
			await expect(page2.getByTestId("join-refused")).toContainText(
				"tell the account's admin not to approve it",
				{ timeout: 30_000 },
			);
			await expect(page2.getByTestId("join-create-passkey")).toHaveCount(0);
		} finally {
			await other.close();
		}
		// The member who set it up, opening the link again, still waits with it: the device knows it.
		const again = await m.context.newPage();
		await again.goto(inviteUrl);
		await expect(again.getByTestId("join-waiting")).toBeVisible({
			timeout: 30_000,
		});
		await again.close();

		const manage = await openManagePopup(page, admin.credentials);
		await expect(manage.getByTestId("manage-pending-member")).toHaveAttribute(
			"data-status",
			"filled",
			{ timeout: 30_000 },
		);
		await manage.getByTestId("manage-review-member").click();
		await manage.getByTestId("invite-decline").click();
		await expect(manage.getByTestId("invite-declined-note")).toBeVisible();
		await expect(m.wallet.getByTestId("join-refused")).toContainText(
			"declined or cancelled",
			{ timeout: 30_000 },
		);
	});

	test("a token means nothing on another tenant's wallet origin", async ({
		page,
	}) => {
		const admin = await connectWallet(page, tenant);
		const inviteUrl = await invite(page, admin.credentials);
		const token = new URL(inviteUrl).hash.replace("#invite=", "");
		// On its own origin the token names an open invite: the refusal below is the tenant boundary.
		expect((await inviteStatus(token)).body.status).toBe("open");
		const response = await fetch(
			`${WALLET_API}/v1/wallet/pending-additions/claim`,
			{
				method: "POST",
				headers: {
					"content-type": "application/json",
					origin: TENANTS.byo.walletUrl.replace(/\/$/, ""),
				},
				body: JSON.stringify({ inviteToken: token }),
			},
		);
		expect(response.status).toBe(404);
		expect(((await response.json()) as { error: string }).error).toBe(
			"invite-unknown",
		);
	});

	test("with invites off, the app is refused before any screen", async ({
		page,
	}) => {
		await setInvites(false);
		try {
			await connectWallet(page, tenant);
			// No passkey is needed, and the connector closes the popup on the refusal: the 4200 in
			// the dApp's output is the proof, since a consent screen would have held it back.
			await openWalletPopup(page, "#invite-member");
			await expectOutContains(
				page,
				"invite:error: rpc:4200:invites-not-enabled",
			);
		} finally {
			await setInvites(true);
		}
	});

	test("turning invites off stops an invite already open, until they are on again", async ({
		page,
		browser,
	}) => {
		const admin = await connectWallet(page, tenant);
		const inviteUrl = await invite(page, admin.credentials);
		await setInvites(false);
		try {
			const m = await openInvite(browser, inviteUrl);
			member = m.context;
			await expect(m.wallet.getByTestId("join-refused")).toContainText(
				"turned off",
				{ timeout: 30_000 },
			);
			await expect(m.wallet.getByTestId("join-create-passkey")).toHaveCount(0);
		} finally {
			await setInvites(true);
		}
		const token = new URL(inviteUrl).hash.replace("#invite=", "");
		expect((await inviteStatus(token)).body.status).toBe("open");
	});

	test("with the fingerprint check off, neither side sees one, and only the admin's passkey adds the member (openspec invite-fingerprint-option)", async ({
		page,
		browser,
	}) => {
		await patchInvites({ fingerprintCheck: false });
		try {
			const admin = await connectWallet(page, tenant);
			const m = await openInvite(
				browser,
				await invite(page, admin.credentials),
			);
			member = m.context;
			await m.wallet.getByTestId("join-create-passkey").click();
			await expect(m.wallet.getByTestId("join-waiting")).toBeVisible({
				timeout: 30_000,
			});
			await expect(m.wallet.getByTestId("join-label")).toHaveText(LABEL);
			await expect(m.wallet.getByTestId("join-fingerprint")).toHaveCount(0);
			await expect(m.wallet.locator("body")).not.toContainText(/fingerprint/i);

			const manage = await openManagePopup(page, admin.credentials);
			await manage.getByTestId("manage-review-member").click();
			// Everything else the admin decides by is still there.
			await expect(manage.getByTestId("invite-confirm-label")).toHaveText(
				LABEL,
			);
			await expect(manage.locator("body")).toContainText("Set up on");
			await expect(manage.getByTestId("invite-confirm-warning")).toContainText(
				"full control",
			);
			await expect(
				manage.getByTestId("invite-confirm-fingerprint"),
			).toHaveCount(0);
			await expect(manage.locator("body")).not.toContainText(/fingerprint/i);
			expect(
				(await readOnChainOwners(admin.address, CHAINS.a)).owners.length,
				"nothing is added before the admin approves",
			).toBeLessThan(2);

			await manage.getByTestId("invite-approve-member").click();
			await expect(manage.getByTestId("invite-done-note")).toBeVisible({
				timeout: 90_000,
			});
			expect(
				(await readOnChainOwners(admin.address, CHAINS.a)).owners,
			).toHaveLength(2);
			await expect(m.wallet.getByTestId("join-approved")).toBeVisible({
				timeout: 90_000,
			});
		} finally {
			await patchInvites({ fingerprintCheck: true });
		}
	});

	test.describe("the app opens the pending members (openspec pending-members-screen)", () => {
		/** A member who sets up a passkey from the link and leaves; returns its fingerprint. */
		async function fill(browser: Browser, inviteUrl: string): Promise<string> {
			const m = await openInvite(browser, inviteUrl);
			try {
				await m.wallet.getByTestId("join-create-passkey").click();
				await expect(m.wallet.getByTestId("join-waiting")).toBeVisible({
					timeout: 30_000,
				});
				return (
					(await m.wallet.getByTestId("join-fingerprint").textContent()) ?? ""
				);
			} finally {
				await m.context.close();
			}
		}

		test("no one waiting: it says so, and an invite no one used does not count", async ({
			page,
		}) => {
			const admin = await connectWallet(page, tenant);
			await invite(page, admin.credentials);
			const review = await openActionPopup(
				page,
				"#review-members",
				admin.credentials,
			);
			await expect(review.getByTestId("review-members-none")).toBeVisible({
				timeout: 30_000,
			});
			await expect(review.getByTestId("manage-pending-member")).toHaveCount(0);
			await review.getByTestId("manage-close").click();
			await expectOutContains(page, "review:closed: (no data returned)");
		});

		test("one waiting, admin signed out: they sign in, land on the review, and approve; the app learns nothing", async ({
			page,
			browser,
		}) => {
			const admin = await connectWallet(page, tenant);
			const fingerprint = await fill(
				browser,
				await invite(page, admin.credentials),
			);
			const wallet = await page.context().newPage();
			await wallet.goto(tenant.walletUrl);
			await wallet
				.getByRole("button", { name: "Log out (revoke session)" })
				.click();
			await expect(wallet.getByTestId("manage-sign-in")).toBeVisible();
			await wallet.close();
			const outBefore = (await page.getByTestId("out").textContent()) ?? "";

			const review = await openActionPopup(
				page,
				"#review-members",
				admin.credentials,
			);
			await review.getByTestId("manage-sign-in").click();
			await expect(review.getByTestId("invite-confirm-label")).toHaveText(
				LABEL,
				{ timeout: 30_000 },
			);
			await expect(review.getByTestId("invite-confirm-fingerprint")).toHaveText(
				fingerprint,
			);
			await review.getByTestId("invite-approve-member").click();
			await expect(review.getByTestId("invite-done-note")).toBeVisible({
				timeout: 90_000,
			});
			expect(
				(await readOnChainOwners(admin.address, CHAINS.a)).owners,
			).toHaveLength(2);
			await review.getByTestId("manage-flow-done").click();
			await expect(review.getByTestId("review-members-none")).toBeVisible({
				timeout: 30_000,
			});
			await review.getByTestId("manage-close").click();
			await expectOutContains(page, "review:closed: (no data returned)");
			const out = (await page.getByTestId("out").textContent()) ?? "";
			// Whatever the app heard since: the account at most, never the member or the decision.
			expect(out.slice(outBefore.length)).not.toMatch(/Maria|owner|approv/i);
		});

		test("approved but not saved: the screen offers the save, never a second approval", async ({
			page,
			browser,
		}) => {
			const admin = await connectWallet(page, tenant);
			await fill(browser, await invite(page, admin.credentials));
			const review = await openActionPopup(
				page,
				"#review-members",
				admin.credentials,
			);
			let failSave = true;
			await review.route(
				"**/v1/wallet/pending-additions/*/complete",
				async (route) => {
					if (failSave) {
						await route.fulfill({
							status: 503,
							contentType: "application/json",
							body: JSON.stringify({
								error: "unavailable",
								message: "unavailable",
							}),
						});
					} else {
						await route.continue();
					}
				},
			);
			await review.getByTestId("invite-approve-member").click();
			await expect(review.getByTestId("manage-save-failed")).toBeVisible({
				timeout: 90_000,
			});
			await review.getByTestId("manage-save-later").click();

			await expect(review.getByTestId("review-member-unsaved")).toContainText(
				LABEL,
				{ timeout: 30_000 },
			);
			await expect(review.getByTestId("manage-review-member")).toHaveCount(0);
			await expect(review.getByTestId("review-members-none")).toHaveCount(0);

			await review.getByTestId("review-member-save").click();
			await expect(review.getByTestId("review-member-save-error")).toBeVisible({
				timeout: 30_000,
			});
			failSave = false;
			await review.getByTestId("review-member-save").click();
			await expect(review.getByTestId("review-members-none")).toBeVisible({
				timeout: 30_000,
			});
			await expect(review.getByTestId("review-member-unsaved")).toHaveCount(0);
			// One approval, one new owner.
			expect(
				(await readOnChainOwners(admin.address, CHAINS.a)).owners,
			).toHaveLength(2);
		});

		test("several waiting: each one is reviewed on its own, and declined or approved", async ({
			page,
			browser,
		}) => {
			const admin = await connectWallet(page, tenant);
			await fill(browser, await invite(page, admin.credentials));
			await fill(browser, await invite(page, admin.credentials));

			const review = await openActionPopup(
				page,
				"#review-members",
				admin.credentials,
			);
			const rows = review.getByTestId("manage-pending-member");
			await expect(rows).toHaveCount(2, { timeout: 30_000 });
			await expect(review.getByTestId("manage-review-member")).toHaveCount(2);

			await review.getByTestId("manage-review-member").first().click();
			await review.getByTestId("invite-decline").click();
			await expect(review.getByTestId("invite-declined-note")).toBeVisible({
				timeout: 30_000,
			});
			await review.getByTestId("manage-flow-done").click();
			await expect(rows).toHaveCount(1, { timeout: 30_000 });

			await review.getByTestId("manage-review-member").click();
			await review.getByTestId("invite-approve-member").click();
			await expect(review.getByTestId("invite-done-note")).toBeVisible({
				timeout: 90_000,
			});
			await review.getByTestId("manage-flow-done").click();
			await expect(review.getByTestId("review-members-none")).toBeVisible({
				timeout: 30_000,
			});
			// The declined passkey is not an owner; the approved one is.
			expect(
				(await readOnChainOwners(admin.address, CHAINS.a)).owners,
			).toHaveLength(2);
		});
	});
});
