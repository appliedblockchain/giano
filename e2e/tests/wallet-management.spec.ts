import { expect, type Page, test } from "@playwright/test";
import {
	type Address,
	createPublicClient,
	createWalletClient,
	defineChain,
	http,
	parseAbi,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { CHAINS } from "../origins.mjs";
import {
	approveConnect,
	connectWallet,
	expectOutContains,
	openActionPopup,
	openManagePopup,
	readOnChainOwners,
	TENANTS,
	type VirtualCredential,
} from "./helpers";

/**
 * Wallet management, end to end (WM-67, WM-68). Each scenario asserts the ON-CHAIN owner
 * set after the change — never only that a transaction succeeded — and refusals are
 * asserted where the user meets them.
 *
 * The management interface is opened from the dApp through the SDK function (WM-63): the
 * popup runs the whole flow on the wallet origin, and the CDP virtual authenticator on
 * that popup page holds the connected credential and creates the new one within the same
 * authenticator — so one popup carries the create-then-sign of a same-session addition.
 */

const tenant = TENANTS.stock;

/** Reaches a connected wallet with its management view open. */
async function openManagement(
	page: Page,
): Promise<{ credentials: VirtualCredential[]; address: string; popup: Page }> {
	const { credentials, address } = await connectWallet(page, tenant);
	const popup = await openManagePopup(page, credentials);
	await expect(popup.getByTestId("settings-address")).toHaveText(address);
	return { credentials, address, popup };
}

test("the application opens the interface with no parameters and gets no owner data back (WM-39, WM-40)", async ({
	page,
}) => {
	const { popup } = await openManagement(page);
	await expect(popup.getByTestId("manage-owner-row")).toHaveCount(1);
	// The user's words: an "account", and "external address" for the other kind of owner.
	await expect(popup).toHaveTitle("Giano");
	await expect(
		popup.getByRole("heading", { name: "Account", exact: true }),
	).toBeVisible();
	await expect(popup.getByTestId("manage-add-address")).toHaveText(
		"Add an external Ethereum address",
	);
	await popup.getByTestId("manage-close").click();
	// WM-40: the only thing the dApp learns is that the view closed — no owner set returned.
	await expectOutContains(page, "manage:closed: (no data returned)");
});

test("view: one credential on-chain, current session marked (WM-01, WM-10)", async ({
	page,
}) => {
	const { address, popup } = await openManagement(page);

	const onChain = await readOnChainOwners(address);
	expect(onChain.deployed).toBe(true);
	expect(onChain.owners).toHaveLength(1);
	expect(onChain.owners[0].kind).toBe("passkey");

	await expect(popup.getByTestId("manage-owner-row")).toHaveCount(1);
	// The wallet card says where the wallet exists, in plain words.
	await expect(popup.getByTestId("settings-chain-31337")).toContainText(
		"Deployed · 1 owner",
	);
	await expect(popup.getByTestId("settings-chain-31338")).toContainText(
		"Not deployed yet",
	);
	// WM-10: the credential in use is marked as such.
	await expect(popup.getByTestId("manage-owner-current")).toBeVisible();
	// PS-1: where the passkey is stored. The virtual authenticator names no known provider, and
	// its passkey cannot be synced.
	await expect(popup.getByTestId("manage-owner-storage")).toHaveText(
		"This device only",
	);
	// WM-03: a stable fingerprint derived from the owner bytes is shown.
	await expect(popup.getByTestId("manage-owner-fingerprint")).toHaveText(
		/^[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$/,
	);
});

test("rename a credential; the name persists (WM-07)", async ({ page }) => {
	const { credentials, popup } = await openManagement(page);
	await popup.getByTestId("manage-rename").click();
	await popup.getByTestId("manage-rename-input").fill("My security key");
	await popup.getByTestId("manage-rename-save").click();
	await expect(popup.getByTestId("manage-owner-name")).toHaveText(
		"My security key",
	);

	// Close this popup (it shares the 'giano-wallet' window name, so a second must not
	// overlap it) and reopen the view — the session persists, so no reconnect is needed.
	// The name is still there because it lives in the registry (WM-08).
	await Promise.all([
		popup.waitForEvent("close"),
		popup.getByTestId("manage-close").click(),
	]);
	const reopened = await openManagePopup(page, credentials);
	await expect(reopened.getByTestId("manage-owner-name")).toHaveText(
		"My security key",
		{ timeout: 30_000 },
	);
});

test("add a passkey in the current session: two owners on-chain, address unchanged (WM-12, WM-14)", async ({
	page,
}) => {
	const { address, popup } = await openManagement(page);
	expect((await readOnChainOwners(address)).owners).toHaveLength(1);

	await popup.getByTestId("manage-add-passkey").click();
	// WM-17: the consent screen shows a fingerprint before the authorising signature.
	await expect(popup.getByTestId("manage-consent-fingerprint")).toHaveText(
		/^[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$/,
		{ timeout: 30_000 },
	);
	await popup.getByTestId("manage-add-approve").click();

	// per-chain progress; chain A confirms, the undeployed chain is skipped (WM-44, WM-46)
	await expect(popup.getByTestId("manage-flow-done")).toBeVisible({
		timeout: 90_000,
	});

	// WM-67: assert the on-chain owner set, not just a succeeding transaction.
	const after = await readOnChainOwners(address);
	expect(after.owners).toHaveLength(2);
	// WM-12: the wallet's address did not change.
	const me = await page.evaluate(() =>
		window.giano.provider.request<string[]>({ method: "eth_accounts" }),
	);
	expect((me as string[])[0].toLowerCase()).toBe(address.toLowerCase());
});

test("add an externally-owned account: full address shown, then present on-chain (WM-24, WM-25, WM-26)", async ({
	page,
}) => {
	const { address, popup } = await openManagement(page);
	// Anvil account #1 — a checksummed EOA.
	const eoa = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

	await popup.getByTestId("manage-add-address").click();
	await popup.getByTestId("manage-address-input").fill(eoa);
	await popup.getByTestId("manage-address-continue").click();
	// WM-25: shown in full and unabbreviated before consent.
	await expect(popup.getByTestId("manage-address-full")).toHaveText(eoa);
	// WM-26: what is granted is stated, and confirmation is a separate explicit step.
	await expect(popup.getByTestId("manage-address-grant-note")).toContainText(
		"full and equal control",
	);
	await popup.getByTestId("manage-address-understood").check();
	await popup.getByTestId("manage-address-approve").click();

	await expect(popup.getByTestId("manage-flow-done")).toBeVisible({
		timeout: 90_000,
	});
	const after = await readOnChainOwners(address);
	expect(
		after.owners.some(
			(owner) =>
				owner.kind === "address" &&
				owner.ownerBytes.toLowerCase().endsWith(eoa.slice(2).toLowerCase()),
		),
	).toBe(true);
});

test("remove a credential: gone on-chain; last owner cannot be removed (WM-27, WM-28)", async ({
	page,
}) => {
	const { address, popup } = await openManagement(page);

	// With one owner, removal is not offered and the last-owner note explains why (WM-28).
	await expect(popup.getByTestId("manage-last-owner-note")).toBeVisible();
	await expect(popup.getByTestId("manage-remove")).toBeDisabled();

	// Add a second owner (an EOA is simplest to add without a second authenticator), then
	// remove the first — asserting the on-chain set shrinks.
	const eoa = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
	await popup.getByTestId("manage-add-address").click();
	await popup.getByTestId("manage-address-input").fill(eoa);
	await popup.getByTestId("manage-address-continue").click();
	await popup.getByTestId("manage-address-understood").check();
	await popup.getByTestId("manage-address-approve").click();
	await popup.getByTestId("manage-flow-done").click({ timeout: 90_000 });
	expect((await readOnChainOwners(address)).owners).toHaveLength(2);

	// remove the EOA owner (not the session's own credential, so no sign-out)
	const eoaRow = popup.locator("[data-testid=manage-owner-row]", {
		hasText: "External address",
	});
	await eoaRow.getByTestId("manage-remove").click();
	await popup.getByTestId("manage-remove-approve").click();
	await expect(popup.getByTestId("manage-flow-done")).toBeVisible({
		timeout: 90_000,
	});

	const after = await readOnChainOwners(address);
	expect(after.owners).toHaveLength(1);
	expect(after.owners[0].kind).toBe("passkey");
});

test("BYO Wallet: view, add and remove reachable through the tenant’s own interface (WM-61)", async ({
	browser,
}) => {
	const byo = TENANTS.byo;
	const context = await browser.newContext();
	const page = await context.newPage();
	const { credentials, address } = await connectWallet(page, byo);

	const popup = await openManagePopup(page, credentials);
	// a visibly different UI ran the flow — the BYO test-ids, not the stock ones
	await expect(popup.getByTestId("byo-manage-address")).toHaveText(address, {
		timeout: 30_000,
	});
	await expect(popup.getByTestId("byo-manage-owner")).toHaveCount(1);
	await expect(popup.getByTestId("byo-manage-last-owner")).toBeVisible();

	// the BYO reference adds a passkey on this device; then assert the on-chain set
	await popup.getByTestId("byo-manage-add").click();
	await expect(popup.getByTestId("byo-manage-fingerprint")).toHaveText(
		/^[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$/,
		{ timeout: 30_000 },
	);
	await popup.getByTestId("byo-manage-add-approve").click();
	await expect(popup.getByTestId("byo-manage-flow-done")).toBeVisible({
		timeout: 90_000,
	});
	expect((await readOnChainOwners(address)).owners).toHaveLength(2);

	// remove the passkey just added (not this session's), through the BYO UI
	await popup.getByTestId("byo-manage-flow-done").click();
	const added = popup.locator("[data-testid=byo-manage-owner]", {
		hasNot: popup.getByTestId("byo-manage-owner-current"),
	});
	await expect(added).toHaveCount(1, { timeout: 30_000 });
	await added.getByTestId("byo-manage-remove").click();
	await expect(popup.getByTestId("byo-manage-remove-current")).toHaveCount(0);
	await popup.getByTestId("byo-manage-remove-approve").click();
	await expect(popup.getByTestId("byo-manage-flow-done")).toBeVisible({
		timeout: 90_000,
	});
	expect((await readOnChainOwners(address)).owners).toHaveLength(1);

	await context.close();
});

/** The wallet's direct entry point for an owner, outside the EntryPoint. */
const EXECUTE_ABI = parseAbi([
	"function execute(address target, uint256 value, bytes data) payable",
]);

/**
 * Anvil accounts #5 and #6: funded on every devnet, and used by no service (docs/E2E-DEV-KEYS.md
 * names #0 and #1 only), so sending from them here cannot disturb a service's nonce.
 */
const OWNER_KEY =
	"0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba" as const;
const STRANGER_KEY =
	"0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e" as const;

test("an added external address can then sign for the wallet on its own, and a stranger cannot (WM-24, WM-26)", async ({
	page,
}) => {
	const { address, popup } = await openManagement(page);
	const owner = privateKeyToAccount(OWNER_KEY);

	await popup.getByTestId("manage-add-address").click();
	await popup.getByTestId("manage-address-input").fill(owner.address);
	await popup.getByTestId("manage-address-continue").click();
	await popup.getByTestId("manage-address-understood").check();
	await popup.getByTestId("manage-address-approve").click();
	await expect(popup.getByTestId("manage-flow-done")).toBeVisible({
		timeout: 90_000,
	});

	// WM-26 says it plainly: the account acts directly, without the EntryPoint and the relay.
	const chain = defineChain({
		id: CHAINS.a.chainId,
		name: CHAINS.a.name,
		nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
		rpcUrls: { default: { http: [CHAINS.a.rpc] } },
	});
	const publicClient = createPublicClient({ chain, transport: http() });
	const call = {
		address: address as Address,
		abi: EXECUTE_ABI,
		functionName: "execute",
		args: [owner.address, 0n, "0x"],
	} as const;

	// A stranger is refused by the wallet itself.
	await expect(
		publicClient.simulateContract({
			...call,
			account: privateKeyToAccount(STRANGER_KEY),
		}),
	).rejects.toThrow();

	const ownerClient = createWalletClient({
		account: owner,
		chain,
		transport: http(),
	});
	const hash = await ownerClient.writeContract(call);
	const receipt = await publicClient.waitForTransactionReceipt({ hash });
	expect(receipt.status).toBe("success");
});

test("an owner change applies on every chain where the wallet is deployed, and is skipped where it is not (WM-41, WM-44, WM-46)", async ({
	page,
}) => {
	const { credentials, address } = await connectWallet(page, tenant);
	// Deploy the wallet on chain B too: connect there, then send once.
	const connectB = await openActionPopup(page, "#connect-chain-b", credentials);
	await approveConnect(connectB, tenant);
	await expectOutContains(page, 'accountsB: ["0x');
	const sendB = await openActionPopup(page, "#send-chain-b", credentials);
	await sendB.getByRole("button", { name: tenant.ui.approveTx }).click();
	await expectOutContains(page, `"chainId":${CHAINS.b.chainId}`);
	expect((await readOnChainOwners(address, CHAINS.b)).deployed).toBe(true);

	const popup = await openManagePopup(page, credentials);
	await expect(popup.getByTestId("settings-address")).toHaveText(address);
	const eoa = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
	await popup.getByTestId("manage-add-address").click();
	await popup.getByTestId("manage-address-input").fill(eoa);
	await popup.getByTestId("manage-address-continue").click();
	await popup.getByTestId("manage-address-understood").check();
	await popup.getByTestId("manage-address-approve").click();
	await expect(popup.getByTestId("manage-flow-done")).toBeVisible({
		timeout: 120_000,
	});

	// Per chain: confirmed on A and B, skipped on the chain where the wallet does not exist.
	await expect(
		popup.getByTestId(`manage-chain-progress-${CHAINS.a.chainId}`),
	).toHaveAttribute("data-state", "confirmed");
	await expect(
		popup.getByTestId(`manage-chain-progress-${CHAINS.b.chainId}`),
	).toHaveAttribute("data-state", "confirmed");
	await expect(
		popup.getByTestId(`manage-chain-progress-${CHAINS.sd.chainId}`),
	).toHaveAttribute("data-state", "skipped");

	for (const chain of [CHAINS.a, CHAINS.b]) {
		const { owners } = await readOnChainOwners(address, chain);
		expect(owners).toHaveLength(2);
		expect(
			owners.some((owner) =>
				owner.ownerBytes.toLowerCase().endsWith(eoa.slice(2).toLowerCase()),
			),
		).toBe(true);
	}
});

test.describe("refusals and failures the user meets (PS-1 leftovers)", () => {
	const EOA = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

	async function addAddress(popup: Page, address: string) {
		await popup.getByTestId("manage-add-address").click();
		await popup.getByTestId("manage-address-input").fill(address);
		await popup.getByTestId("manage-address-continue").click();
	}

	test("an address that already controls the wallet is refused before any passkey prompt", async ({
		page,
	}) => {
		const { popup } = await openManagement(page);
		await addAddress(popup, EOA);
		await popup.getByTestId("manage-address-understood").check();
		await popup.getByTestId("manage-address-approve").click();
		await popup.getByTestId("manage-flow-done").click({ timeout: 90_000 });

		await addAddress(popup, EOA);
		// Still on the input, with the reason: nothing to sign.
		await expect(popup.getByTestId("manage-address-input")).toBeVisible();
		await expect(
			popup.getByText("already controls this account"),
		).toBeVisible();
	});

	test("a network that cannot be read is a failure, not a skipped chain, and the change is not reported complete", async ({
		page,
	}) => {
		const { popup } = await openManagement(page);
		// Chain B's reads fail from now on: the wallet does not know whether it exists there.
		await popup.route("**/v1/rpc/31338", (route) => route.abort());
		await addAddress(popup, EOA);
		await popup.getByTestId("manage-address-understood").check();
		await popup.getByTestId("manage-address-approve").click();
		await expect(popup.getByTestId("manage-flow-done")).toBeVisible({
			timeout: 90_000,
		});
		await expect(
			popup.getByTestId("manage-chain-progress-31337"),
		).toHaveAttribute("data-state", "confirmed");
		await expect(
			popup.getByTestId("manage-chain-progress-31338"),
		).toHaveAttribute("data-state", "failed");
	});

	test("a failure of wallet-api is shown in the Stock Wallet's own words, with the raw text in the console", async ({
		page,
	}) => {
		const { popup } = await openManagement(page);
		const errors: string[] = [];
		popup.on("console", (message) => {
			if (message.type() === "error") errors.push(message.text());
		});
		await popup.route("**/v1/wallet/pending-additions", (route) =>
			route.fulfill({
				status: 500,
				contentType: "application/json",
				body: JSON.stringify({ message: "wallet database is down" }),
			}),
		);
		await popup.getByTestId("manage-add-passkey").click();
		await expect(popup.getByTestId("manage-flow-error")).toHaveText(
			"Something went wrong. Try again in a moment.",
			{ timeout: 30_000 },
		);
		await expect
			.poll(() => errors.join("\n"))
			.toContain("wallet database is down");
	});

	test("when sponsorship cannot be checked, nothing is prompted and the user is told to try again", async ({
		page,
	}) => {
		const { popup } = await openManagement(page);
		await popup.route("**/v1/paymaster", async (route) => {
			if (route.request().postData()?.includes("pm_getPaymasterStubData")) {
				await route.fulfill({ status: 503, body: "unavailable" });
			} else {
				await route.continue();
			}
		});
		await popup.getByTestId("manage-add-passkey").click();
		await expect(popup.getByTestId("manage-flow-error")).toContainText(
			"could not be checked",
			{ timeout: 30_000 },
		);
		// No pending addition was opened and no passkey created.
		await expect(popup.getByTestId("manage-consent-fingerprint")).toHaveCount(
			0,
		);
	});

	test("when saving the new passkey fails after it is added on-chain, the wallet says so and saves it on retry", async ({
		page,
	}) => {
		const { address, popup } = await openManagement(page);
		let failOnce = true;
		await popup.route(
			"**/v1/wallet/pending-additions/*/complete",
			async (route) => {
				if (failOnce) {
					failOnce = false;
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
		await popup.getByTestId("manage-add-passkey").click();
		await expect(popup.getByTestId("manage-consent-fingerprint")).toBeVisible({
			timeout: 30_000,
		});
		await popup.getByTestId("manage-add-approve").click();
		await expect(popup.getByTestId("manage-save-failed")).toBeVisible({
			timeout: 90_000,
		});
		// The owner is on-chain already.
		expect((await readOnChainOwners(address)).owners).toHaveLength(2);

		await popup.getByTestId("manage-retry-save").click();
		await expect(popup.getByText("Passkey added", { exact: true })).toBeVisible(
			{
				timeout: 30_000,
			},
		);
		await popup.getByTestId("manage-flow-done").click();
		// Saved: the new passkey is a known row, not "added elsewhere".
		await expect(popup.getByTestId("manage-owner-row")).toHaveCount(2, {
			timeout: 30_000,
		});
		await expect(popup.getByText("Added elsewhere")).toHaveCount(0);
	});

	test("a passkey whose save failed can be saved later from the passkey list", async ({
		page,
	}) => {
		const { address, popup } = await openManagement(page);
		let failSave = true;
		let failUnsavedCheck = true;
		await popup.route(
			"**/v1/wallet/pending-additions/unsaved",
			async (route) => {
				if (failUnsavedCheck) {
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
		await popup.route(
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
		await popup.getByTestId("manage-add-passkey").click();
		await expect(popup.getByTestId("manage-consent-fingerprint")).toBeVisible({
			timeout: 30_000,
		});
		await popup.getByTestId("manage-add-approve").click();
		await expect(popup.getByTestId("manage-save-failed")).toBeVisible({
			timeout: 90_000,
		});
		expect((await readOnChainOwners(address)).owners).toHaveLength(2);

		// Leaving keeps the way to save it: the list offers it on the passkey's row. When the list
		// cannot check, it says so, and checks again on request.
		await popup.getByTestId("manage-save-later").click();
		await expect(popup.getByTestId("manage-unsaved-unknown")).toBeVisible({
			timeout: 30_000,
		});
		failUnsavedCheck = false;
		await popup
			.getByTestId("manage-unsaved-unknown")
			.getByRole("button", { name: "Try again" })
			.click();
		await expect(popup.getByTestId("manage-owner-unsaved")).toBeVisible({
			timeout: 30_000,
		});
		await expect(popup.getByTestId("manage-unsaved-unknown")).toHaveCount(0);
		await expect(popup.getByText("Added elsewhere")).toHaveCount(0);

		// Saving asks for a name, in the same box as Rename. Still failing: the row says so, once,
		// and the box stays open with the name typed.
		await popup.getByTestId("manage-save-unsaved").click();
		await popup.getByTestId("manage-rename-input").fill("Backup key");
		await popup.getByTestId("manage-rename-save").click();
		await expect(popup.getByTestId("manage-save-unsaved-error")).toBeVisible({
			timeout: 30_000,
		});
		await expect(popup.getByTestId("manage-error")).toHaveCount(0);
		await expect(popup.getByTestId("manage-rename-input")).toHaveValue(
			"Backup key",
		);

		failSave = false;
		await popup.getByTestId("manage-rename-save").click();
		await expect(popup.getByTestId("manage-owner-unsaved")).toHaveCount(0, {
			timeout: 30_000,
		});
		await expect(popup.getByTestId("manage-owner-row")).toHaveCount(2);
		await expect(popup.getByText("Backup key", { exact: true })).toBeVisible();
		await expect(popup.getByTestId("manage-rename")).toHaveCount(2);
	});

	test("a rename that fails keeps the box open with the name typed, and says it was not saved", async ({
		page,
	}) => {
		const { popup } = await openManagement(page);
		await popup.route("**/v1/me/credentials/*", async (route) => {
			if (route.request().method() === "PATCH") {
				await route.fulfill({
					status: 500,
					contentType: "application/json",
					body: JSON.stringify({ error: "boom", message: "boom" }),
				});
			} else {
				await route.continue();
			}
		});
		await popup.getByTestId("manage-rename").click();
		await popup.getByTestId("manage-rename-input").fill("My laptop");
		await popup.getByTestId("manage-rename-save").click();
		await expect(popup.getByTestId("manage-rename-error")).toBeVisible();
		await expect(popup.getByTestId("manage-rename-input")).toHaveValue(
			"My laptop",
		);
	});
});
