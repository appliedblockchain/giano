import { expect, test } from "@playwright/test";
import { CHAINS } from "../origins.mjs";
import {
	approveConnect,
	connectWallet,
	expectOutContains,
	openActionPopup,
	TENANTS,
} from "./helpers";

/**
 * Multi-chain flows against the two-chain stack (chains A=31337 and B=31338,
 * deploy/docker-compose.e2e.yml). The dApp fixture holds TWO thin-SDK providers over the
 * SAME wallet origin, one per chain — the real chain-selection mechanism, nothing
 * simulated (MC-10, MC-122).
 */

const tenant = TENANTS.stock;

/** Pulls the structured `result:` lines (MC-123) out of the fixture's output surface. */
async function readResults(page: import("@playwright/test").Page) {
	const out = (await page.locator("[data-testid=out]").textContent()) ?? "";
	return out
		.split("\n")
		.filter((line) => line.startsWith("result: "))
		.map(
			(line) =>
				JSON.parse(line.slice("result: ".length)) as {
					action: string;
					chainId: number;
					account: string;
					userOpHash: string;
					receiptSuccess: boolean;
				},
		);
}

test("one passkey transacts on both chains with an IDENTICAL account address (MC-108)", async ({
	page,
}) => {
	// Connect + send on chain A.
	const { credentials, address } = await connectWallet(page, tenant);
	const sendPopupA = await openActionPopup(page, "#send", credentials);
	await expect(sendPopupA.getByText(tenant.ui.txHeading)).toBeVisible();
	// Every consent screen names the chain, by name rather than by number (MC-80, MC-81).
	await expect(sendPopupA.getByTestId("consent-chain")).toHaveText(
		CHAINS.a.name,
	);
	await sendPopupA.getByRole("button", { name: tenant.ui.approveTx }).click();
	await expectOutContains(page, "receipt:success: true");

	// Connect on chain B: a SECOND provider, its own handshake naming chain B, its own
	// session — one authentication serves every chain (MC-77), and the sign-in ceremony uses
	// the SAME passkey minted on A (seeded into the fresh popup's virtual authenticator).
	const connectPopupB = await openActionPopup(
		page,
		"#connect-chain-b",
		credentials,
	);
	await expect(connectPopupB.getByTestId("consent-chain")).toHaveText(
		CHAINS.b.name,
	);
	await approveConnect(connectPopupB, tenant);
	await expectOutContains(page, 'accountsB: ["0x');

	// Send on chain B (lazy per-chain deployment: the first operation there deploys the
	// account as part of itself, MC-29).
	const sendPopupB = await openActionPopup(page, "#send-chain-b", credentials);
	await expect(sendPopupB.getByText(tenant.ui.txHeading)).toBeVisible();
	await expect(sendPopupB.getByTestId("consent-chain")).toHaveText(
		CHAINS.b.name,
	);
	await sendPopupB.getByRole("button", { name: tenant.ui.approveTx }).click();

	await expectOutContains(page, `"chainId":${CHAINS.b.chainId}`);
	const results = await readResults(page);
	const onA = results.find((result) => result.chainId === CHAINS.a.chainId);
	const onB = results.find((result) => result.chainId === CHAINS.b.chainId);
	if (!onA) throw new Error("a chain-A send result should have been reported");
	if (!onB) throw new Error("a chain-B send result should have been reported");
	expect(onA.receiptSuccess).toBe(true);
	expect(onB.receiptSuccess).toBe(true);

	// The heart of the matter (MC-16): the SAME address on both chains, asserted directly
	// from the fixture's own report rather than inferred.
	expect(onA.account.toLowerCase()).toBe(address.toLowerCase());
	expect(onB.account.toLowerCase()).toBe(address.toLowerCase());
	expect(onA.userOpHash).not.toBe(onB.userOpHash); // two distinct operations on two chains
});

test("a dApp requesting an unserved chain is refused at connection time, with the served chains reported (MC-109)", async ({
	page,
}) => {
	await page.goto("/");
	// The popup opens, the handshake names chain 99999, and the wallet refuses with 4902
	// BEFORE any consent screen or passkey ceremony (MC-85). The client closes the popup.
	const popupPromise = page.waitForEvent("popup");
	await page.click("#connect-unserved");
	await popupPromise;
	await expectOutContains(page, "unserved:refused:");
	const out = (await page.locator("[data-testid=out]").textContent()) ?? "";
	const line = out
		.split("\n")
		.find((entry) => entry.startsWith("unserved:refused: "));
	if (!line) throw new Error("the dApp did not log the unserved refusal");
	const refusal = JSON.parse(line.slice("unserved:refused: ".length)) as {
		code: number;
		requestedChainId: number;
		supportedChainIds: number[];
	};
	expect(refusal.code).toBe(4902);
	expect(refusal.requestedChainId).toBe(99_999);
	expect(refusal.supportedChainIds).toEqual([
		CHAINS.a.chainId,
		CHAINS.b.chainId,
		CHAINS.sd.chainId,
	]);
});

test("two providers over one wallet origin keep separate sessions and caches (MC-10)", async ({
	page,
}) => {
	const { credentials } = await connectWallet(page, tenant);

	// Provider B has no cached session yet: its eth_accounts answers empty without a popup,
	// even though provider A is connected — state for one chain never answers the other (MC-09).
	let popupOpened = false;
	page.on("popup", () => (popupOpened = true));
	const accountsB = await page.evaluate(() =>
		window.giano.providerB.request({ method: "eth_accounts" }),
	);
	expect(accountsB).toEqual([]);
	expect(popupOpened).toBe(false);

	// And each provider reports its own chain (MC-07/MC-08).
	const chainIdA = await page.evaluate(() =>
		window.giano.provider.request({ method: "eth_chainId" }),
	);
	const chainIdB = await page.evaluate(() =>
		window.giano.providerB.request({ method: "eth_chainId" }),
	);
	expect(Number(chainIdA)).toBe(CHAINS.a.chainId);
	expect(Number(chainIdB)).toBe(CHAINS.b.chainId);
	void credentials;
});

test("chain switching is refused with EIP-1193 4200, never silently ignored (MC-14)", async ({
	page,
}) => {
	await connectWallet(page, tenant);
	const error = await page.evaluate(async () => {
		try {
			await window.giano.provider.request({
				method: "wallet_switchEthereumChain",
				params: [{ chainId: "0x7a6a" }],
			});
			return null;
		} catch (err) {
			return {
				code: (err as { code?: number }).code,
				message: (err as Error).message,
			};
		}
	});
	expect(error?.code).toBe(4200);
	expect(error?.message).toContain("one chain per provider instance");
});

test("the wallet-api reports every chain and its health (MC-56)", async ({
	request,
}) => {
	const response = await request.get(
		`${process.env.WALLET_API_URL ?? "http://api.localhost"}/v1/version`,
	);
	expect(response.ok()).toBeTruthy();
	const body = (await response.json()) as {
		chainId: number | null;
		chains: Array<{ chainId: number; name: string; status: string }>;
	};
	expect(body.chainId).toBeNull(); // several chains served — no privileged one
	expect(body.chains.map((chain) => chain.chainId).sort()).toEqual([
		CHAINS.a.chainId,
		CHAINS.b.chainId,
		CHAINS.sd.chainId,
	]);
	for (const chain of body.chains) expect(chain.status).toBe("ready");
});

test("relaying to a chain the deployment does not serve is refused, and no door names no chain (MC-52, MC-53)", async ({
	page,
}) => {
	await connectWallet(page, tenant);
	const result = await page.evaluate(async () => {
		const post = async (path: string, body: unknown) => {
			const response = await fetch(`http://api.localhost${path}`, {
				method: "POST",
				headers: {
					"content-type": "application/json",
					authorization: "Bearer invalid-on-purpose",
				},
				body: JSON.stringify(body),
			});
			return response.status;
		};
		const call = { jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] };
		return {
			// Straight at the relay of an unserved chain, without a valid session.
			unserved: await post("/v1/bundler/424242", call),
			// The removed doors: the REST submission, and the relays that named no chain.
			userops: await post("/v1/userops", { chainId: 31337, userOperation: {} }),
			bundler: await post("/v1/bundler", call),
			rpc: await post("/v1/rpc", call),
		};
	});
	// 401 (no session) is acceptable ordering — the point of this probe is that nothing 500s;
	// the authoritative unserved-chain refusal is asserted through the SDK path above.
	expect([400, 401]).toContain(result.unserved);
	expect(result.userops).toBe(404);
	expect(result.bundler).toBe(404);
	expect(result.rpc).toBe(404);
});
