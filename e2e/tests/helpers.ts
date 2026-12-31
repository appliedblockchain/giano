import { type CDPSession, expect, type Page } from "@playwright/test";
import {
	type Address,
	createPublicClient,
	type Hex,
	http,
	size,
	slice,
} from "viem";

import { CHAINS, ORIGINS } from "../origins.mjs";

/** The two MultiOwnable views this suite reads — inlined to avoid a build-order dependency. */
const OWNER_SET_ABI = [
	{
		type: "function",
		name: "nextOwnerIndex",
		stateMutability: "view",
		inputs: [],
		outputs: [{ type: "uint256" }],
	},
	{
		type: "function",
		name: "ownerAtIndex",
		stateMutability: "view",
		inputs: [{ type: "uint256" }],
		outputs: [{ type: "bytes" }],
	},
] as const;

/**
 * Tenant descriptors for the two-tenant e2e topology. UI labels differ per tenant on
 * purpose: asserting them proves which Wallet Origin app actually ran the flow (tenant A serves
 * the Stock Wallet, wallet-web; tenant B serves wallet-byo, in e2e/wallet-byo/).
 */
export type Tenant = {
	slug: "stock" | "byo";
	walletUrl: string;
	dappUrl: string;
	adminKey: string;
	ui: {
		connect: string;
		approveTx: string;
		rejectTx: string;
		sign: string;
		txHeading: string;
	};
};

export const TENANTS: Record<"stock" | "byo", Tenant> = {
	stock: {
		slug: "stock",
		walletUrl: process.env.WALLET_URL ?? ORIGINS.wallet,
		dappUrl: process.env.DAPP_URL ?? ORIGINS.dapp,
		adminKey: "e2e-admin-key-stock",
		ui: {
			connect: "Continue with passkey",
			approveTx: "Approve",
			rejectTx: "Reject",
			sign: "Sign",
			txHeading: "Review transaction",
		},
	},
	byo: {
		slug: "byo",
		walletUrl: process.env.WALLET_BYO_URL ?? ORIGINS.walletByo,
		dappUrl: process.env.DAPP_BYO_URL ?? ORIGINS.dappByo,
		adminKey: "e2e-admin-key-byo00",
		ui: {
			connect: "Unlock with passkey",
			approveTx: "Confirm",
			rejectTx: "Decline",
			sign: "Sign it",
			txHeading: "Confirm transaction",
		},
	},
};

export const WALLET_URL = TENANTS.stock.walletUrl;

/**
 * The connect screen's approve action: create a wallet on a fresh device, sign in on one known to
 * hold a passkey, continue with a session. The stock wallet labels it by outcome and, on a fresh
 * device, shows it second, so it is found by its `data-approve` mark; the BYO wallet by its label.
 */
export function connectButton(popup: Page, tenant: Tenant) {
	return tenant.slug === "stock"
		? popup.locator("button[data-approve]")
		: popup.getByRole("button", { name: tenant.ui.connect });
}

/**
 * Approves the connect screen, then closes the stock wallet's "Your account is ready" step when the
 * connect created a wallet (see {@link closePasskeyCreated}).
 */
export async function approveConnect(
	popup: Page,
	tenant: Tenant,
	options: { passkeyName?: string } = {},
): Promise<void> {
	await connectButton(popup, tenant).click();
	if (tenant.slug === "stock") await closePasskeyCreated(popup, options);
}

/**
 * When a connect creates a wallet, the stock wallet shows "Your account is ready" before the
 * application hears back (openspec passkey-naming-ux). This closes it with Done, after typing
 * `passkeyName` when one is given. Returns at once, doing nothing, once the popup has closed or
 * shows a refusal instead: a connect that signed in shows no such step.
 */
export async function closePasskeyCreated(
	popup: Page,
	{ passkeyName }: { passkeyName?: string } = {},
): Promise<void> {
	const outcome = await Promise.race([
		popup
			.getByTestId("passkey-created")
			.waitFor({ timeout: 90_000 })
			.then(
				() => "created" as const,
				() => "other" as const,
			),
		popup.waitForEvent("close", { timeout: 90_000 }).then(
			() => "closed" as const,
			() => "other" as const,
		),
		popup
			.getByTestId("connect-refused")
			.waitFor({ timeout: 90_000 })
			.then(
				() => "other" as const,
				() => "other" as const,
			),
	]);
	if (outcome !== "created") return;
	if (passkeyName !== undefined) {
		await popup.getByTestId("passkey-created-name").fill(passkeyName);
	}
	await popup.getByTestId("passkey-created-save").click();
}

/** A virtual-authenticator resident credential, as emitted by CDP `WebAuthn.credentialAdded`. */
export type VirtualCredential = Record<string, unknown>;

/**
 * Attaches a CDP virtual authenticator (resident-key P-256, user-verified) to the
 * given page — used on each POPUP page, where all WebAuthn happens.
 */
export async function addVirtualAuthenticator(
	page: Page,
	/**
	 * `synced`: the authenticator's passkeys are backup-eligible and backed up, as a passkey in a
	 * synced password manager is. Defaults to a device-only authenticator.
	 */
	{ synced = false }: { synced?: boolean } = {},
): Promise<{ cdp: CDPSession; authenticatorId: string }> {
	const cdp = await page.context().newCDPSession(page);
	await cdp.send("WebAuthn.enable");
	const { authenticatorId } = await cdp.send(
		"WebAuthn.addVirtualAuthenticator",
		{
			options: {
				protocol: "ctap2",
				transport: "internal",
				hasResidentKey: true,
				hasUserVerification: true,
				isUserVerified: true,
				automaticPresenceSimulation: true,
				...(synced
					? { defaultBackupEligibility: true, defaultBackupState: true }
					: {}),
			},
		},
	);
	return { cdp, authenticatorId };
}

/**
 * The wallet popup is ephemeral: it closes after each connect/sign/transaction, so every
 * later action opens a fresh popup with a fresh virtual authenticator. CDP authenticators
 * are per-page, so the resident passkey minted during connect must be re-seeded into each
 * new popup's authenticator (a real OS authenticator is shared across popups, so this only
 * papers over the virtual-authenticator limitation). We capture the credential from the
 * `credentialAdded` event the moment it is created — before the popup can close.
 */
export function trackResidentCredentials(cdp: CDPSession): VirtualCredential[] {
	const credentials: VirtualCredential[] = [];
	cdp.on(
		"WebAuthn.credentialAdded" as never,
		((event: { credential: VirtualCredential }) => {
			credentials.push(event.credential);
		}) as never,
	);
	return credentials;
}

/** Injects previously-captured resident credentials into a popup's virtual authenticator. */
export async function seedCredentials(
	cdp: CDPSession,
	authenticatorId: string,
	credentials: VirtualCredential[],
): Promise<void> {
	// Each popup has a new virtual authenticator. Carry assertion counters forward
	// so reconnecting behaves like a shared physical authenticator.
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
	for (const credential of credentials) {
		await cdp.send(
			"WebAuthn.addCredential" as never,
			{ authenticatorId, credential } as never,
		);
	}
}

/** Reads the resident credentials currently stored on a virtual authenticator. */
export async function getCredentials(
	cdp: CDPSession,
	authenticatorId: string,
): Promise<VirtualCredential[]> {
	const result = (await cdp.send(
		"WebAuthn.getCredentials" as never,
		{ authenticatorId } as never,
	)) as { credentials: VirtualCredential[] };
	return result.credentials;
}

/** Clicks a dApp button that opens the wallet popup and resolves the popup page. */
export async function openWalletPopup(
	dappPage: Page,
	trigger: string,
): Promise<Page> {
	const [popup] = await Promise.all([
		dappPage.waitForEvent("popup"),
		dappPage.click(trigger),
	]);
	await popup.waitForLoadState("domcontentloaded");
	return popup;
}

export async function expectOutContains(
	dappPage: Page,
	text: string,
	timeout = 90_000,
): Promise<void> {
	await dappPage
		.locator("[data-testid=out]")
		.filter({ hasText: text })
		.waitFor({ timeout });
}

/** Extracts the connected wallet address from the dApp's output log. */
export async function readConnectedAddress(dappPage: Page): Promise<string> {
	const out = await dappPage.locator("[data-testid=out]").textContent();
	const match = out?.match(/accounts: \["(0x[0-9a-fA-F]{40})"/);
	if (!match) throw new Error(`no connected address in dApp output:\n${out}`);
	return match[1];
}

/**
 * Connects a fresh wallet on the given tenant's dApp and returns the resident
 * credential(s) plus the connected address. NOTE: two dApps share the hardcoded popup
 * window name 'giano-wallet' — keep tenants in separate browser contexts.
 */
export async function connectWallet(
	page: Page,
	tenant: Tenant,
): Promise<{ credentials: VirtualCredential[]; address: string }> {
	await page.goto(tenant.dappUrl);
	const popup = await openWalletPopup(page, "#connect");
	const { cdp } = await addVirtualAuthenticator(popup);
	const credentials = trackResidentCredentials(cdp);
	await approveConnect(popup, tenant);
	await expectOutContains(page, 'accounts: ["0x');
	return { credentials, address: await readConnectedAddress(page) };
}

/** Opens a fresh popup for a signing/transaction action, seeding the connect credential. */
export async function openActionPopup(
	page: Page,
	trigger: string,
	credentials: VirtualCredential[],
): Promise<Page> {
	const popup = await openWalletPopup(page, trigger);
	const { cdp, authenticatorId } = await addVirtualAuthenticator(popup);
	await seedCredentials(cdp, authenticatorId, credentials);
	return popup;
}

/**
 * The on-chain owner set — the authority the wallet-management tests assert against
 * (WM-67 asks for the on-chain set after each change, not just a succeeding transaction).
 * Reads directly from the account contract, exactly as the interface does.
 */
export async function readOnChainOwners(
	walletAddress: string,
	chain: { chainId: number; rpc: string } = CHAINS.a,
): Promise<{
	deployed: boolean;
	owners: { index: number; ownerBytes: Hex; kind: "passkey" | "address" }[];
}> {
	const client = createPublicClient({ transport: http(chain.rpc) });
	const code = await client.getCode({ address: walletAddress as Address });
	if (!code || code === "0x") return { deployed: false, owners: [] };
	const nextOwnerIndex = await client.readContract({
		address: walletAddress as Address,
		abi: OWNER_SET_ABI,
		functionName: "nextOwnerIndex",
	});
	const owners: {
		index: number;
		ownerBytes: Hex;
		kind: "passkey" | "address";
	}[] = [];
	for (let index = 0; index < Number(nextOwnerIndex); index++) {
		const ownerBytes = (await client.readContract({
			address: walletAddress as Address,
			abi: OWNER_SET_ABI,
			functionName: "ownerAtIndex",
			args: [BigInt(index)],
		})) as Hex;
		if (!ownerBytes || ownerBytes === "0x") continue;
		owners.push({
			index,
			ownerBytes,
			kind: size(ownerBytes) === 64 ? "passkey" : "address",
		});
	}
	return { deployed: true, owners };
}

/** Extracts an Ethereum-address owner (32-byte encoding) as a checksummed hex slice. */
export function ownerAddress(ownerBytes: Hex): string {
	return slice(ownerBytes, 12, 32);
}

/** Opens the management interface via the dApp's SDK button and returns the popup page. */
export async function openManagePopup(
	page: Page,
	credentials: VirtualCredential[],
): Promise<Page> {
	const popup = await openWalletPopup(page, "#manage");
	const { cdp, authenticatorId } = await addVirtualAuthenticator(popup);
	await seedCredentials(cdp, authenticatorId, credentials);
	return popup;
}

// ── the reference demo (services/custom-example) ─────────────────────────────

/**
 * Connects a new wallet on the reference demo through its header, on the demo's first chain.
 * Returns the passkey, so later popups can sign with it.
 */
export async function connectDemo(
	page: Page,
	tenant: Tenant,
	demo: string,
): Promise<VirtualCredential[]> {
	await page.goto(demo);
	const popup = await openWalletPopup(page, "[data-testid=connect]");
	const { cdp } = await addVirtualAuthenticator(popup);
	const credentials = trackResidentCredentials(cdp);
	await approveConnect(popup, tenant);
	await expect(page.getByTestId("account")).toBeVisible({ timeout: 20_000 });
	return credentials;
}

/** Connects the demo's wallet on another chain, from the Setup tab, with the same passkey. */
export async function connectDemoOnChain(
	page: Page,
	tenant: Tenant,
	chain: { name: string },
	credentials: VirtualCredential[],
): Promise<void> {
	await page.getByTestId("tab-setup").click();
	await page.getByTestId("chain-selector").getByText(chain.name).click();
	const popup = await openActionPopup(
		page,
		"[data-testid=connect-chain]",
		credentials,
	);
	// wallet-web shows the name alone, the BYO wallet "Network: <name>".
	await expect(popup.getByTestId("consent-chain")).toContainText(chain.name);
	await approveConnect(popup, tenant);
}

// ── the sponsorship admin API ────────────────────────────────────────────────

const WALLET_API = process.env.WALLET_API_URL ?? ORIGINS.api;

/** A tenant's sponsorship position on one chain, read live from the paymaster. */
export type Position = {
	balanceWei: string;
	reservedWei: string;
	availableWei: string;
	deficitWei: string;
	feeWei: string;
	/** The block the balance was read at. */
	blockNumber: string;
};

/** A tenant's settlements on one chain, latest first, and the totals over its whole history. */
export type Spend = {
	settlements: Array<{
		useropHash: string;
		gasCostWei: string;
		feeWei: string;
		overheadWei: string;
		totalWei: string;
		success: boolean;
		blockNumber: string;
	}>;
	totals: {
		gasCostWei: string;
		feeWei: string;
		overheadWei: string;
		totalWei: string;
		count: number;
	};
};

/**
 * A read of the admin sponsorship API. Every read names its chain: rules, balances and history
 * are per (tenant, chain) (MC-66), and with more than one chain served the API refuses to guess
 * (MC-53).
 */
async function adminRead<T>(
	tenant: Tenant,
	route: string,
	chainId: number,
): Promise<T> {
	const response = await fetch(
		`${WALLET_API}/v1/admin/sponsorship/${route}?chainId=${chainId}`,
		{ headers: { authorization: `Bearer ${tenant.adminKey}` } },
	);
	expect(
		response.ok,
		`${route} on chain ${chainId} for ${tenant.slug}: HTTP ${response.status}`,
	).toBe(true);
	return (await response.json()) as T;
}

export const getPosition = (tenant: Tenant, chainId: number) =>
	adminRead<Position>(tenant, "balance", chainId);

export const getSpend = (tenant: Tenant, chainId: number) =>
	adminRead<Spend>(tenant, "spend", chainId);

// ── any EIP-1193 request, from a real click ──────────────────────────────────

/** An outcome the dApp logged for {@link openRequest}, read back from its output. */
export type DappRequest = {
	popup: Page;
	label: string;
	/** The popup's virtual authenticator, for {@link setUserVerified}. */
	cdp: CDPSession;
	authenticatorId: string;
};

let dappRequests = 0;

/**
 * Sends one EIP-1193 request from the dApp Fixture and resolves the wallet popup it opens, with the
 * connect passkey seeded. The fixture has a button for each fixed request it makes; this adds one for
 * the request given, so the popup still opens on a real click. The dApp logs the answer as
 * `<label>:result`, a refusal as `<label>:error` (its EIP-1193 code first) and, for a transaction,
 * `<label>:success` from the receipt.
 */
export async function openRequest(
	page: Page,
	credentials: VirtualCredential[],
	request: { method: string; params: unknown[] },
): Promise<DappRequest> {
	dappRequests += 1;
	const label = `request${dappRequests}`;
	await page.evaluate(
		({ request, label }) => {
			let button = document.getElementById("any-request");
			if (!button) {
				button = document.createElement("button");
				button.id = "any-request";
				button.textContent = "Send a request";
				document.body.append(button);
			}
			button.onclick = async () => {
				const { provider, log } = window.giano;
				try {
					const result = await provider.request<unknown>(request as never);
					log(`${label}:result`, result);
					if (request.method !== "eth_sendTransaction") return;
					const receipt = await provider.request<{ success: boolean }>({
						method: "waitForUserOperationReceipt",
						params: [result as string],
					});
					log(`${label}:success`, receipt.success);
				} catch (error) {
					const { code, message } = error as {
						code?: number;
						message: string;
					};
					log(`${label}:error`, `${code ?? "none"} ${message}`);
				}
			};
		},
		{ request, label },
	);
	const popup = await openWalletPopup(page, "#any-request");
	const { cdp, authenticatorId } = await addVirtualAuthenticator(popup);
	await seedCredentials(cdp, authenticatorId, credentials);
	return { popup, label, cdp, authenticatorId };
}

/** What the dApp logged under `<label>:<kind>`, once it has. */
export async function dappOutcome(
	page: Page,
	label: string,
	kind: "result" | "error" | "success",
): Promise<string> {
	const line = new RegExp(`^${label}:${kind}: (.*)$`, "m");
	const out = page.getByTestId("out");
	await expect(out).toContainText(line, { timeout: 90_000 });
	return line.exec((await out.textContent()) ?? "")?.[1] ?? "";
}

/** Makes the page's virtual authenticator pass or fail the user's fingerprint, face or PIN check. */
export async function setUserVerified(
	cdp: CDPSession,
	authenticatorId: string,
	isUserVerified: boolean,
): Promise<void> {
	await cdp.send("WebAuthn.setUserVerified", {
		authenticatorId,
		isUserVerified,
	});
}
