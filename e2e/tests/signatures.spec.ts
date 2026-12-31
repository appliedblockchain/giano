import { expect, type Page, test } from "@playwright/test";
import {
	type Address,
	createPublicClient,
	type Hex,
	http,
	stringToHex,
} from "viem";

import { CHAINS } from "../origins.mjs";
import {
	connectWallet,
	dappOutcome,
	openRequest,
	TENANTS,
	type Tenant,
	type VirtualCredential,
} from "./helpers";

/**
 * A signature the wallet gives an application is one a verifier accepts. The other specs check that
 * a signature comes back; these check it the way an application's backend or a contract does, against
 * the account on chain (ERC-1271), and that it is worth nothing for another message or account.
 */

const chain = createPublicClient({ transport: http(CHAINS.a.rpc) });

async function sign(
	page: Page,
	tenant: Tenant,
	credentials: VirtualCredential[],
	request: { method: string; params: unknown[] },
): Promise<Hex> {
	const { popup, label } = await openRequest(page, credentials, request);
	await popup
		.getByRole("button", { name: tenant.ui.sign, exact: true })
		.click();
	return (await dappOutcome(page, label, "result")) as Hex;
}

for (const tenant of Object.values(TENANTS)) {
	test(`${tenant.slug}: a personal_sign signature verifies for this account and this message only`, async ({
		page,
		browser,
	}) => {
		const { credentials, address } = await connectWallet(page, tenant);
		const message = `Sign in to the demo ${Date.now()}`;
		const signature = await sign(page, tenant, credentials, {
			method: "personal_sign",
			params: [stringToHex(message), address],
		});

		const account = address as Address;
		expect(
			await chain.verifyMessage({ address: account, message, signature }),
		).toBe(true);
		expect(
			await chain.verifyMessage({
				address: account,
				message: `${message}!`,
				signature,
			}),
		).toBe(false);

		// Another account of the same tenant, deployed too: the signature does not speak for it.
		const other = await browser.newContext();
		try {
			const stranger = await connectWallet(await other.newPage(), tenant);
			expect(
				await chain.verifyMessage({
					address: stranger.address as Address,
					message,
					signature,
				}),
			).toBe(false);
		} finally {
			await other.close();
		}
	});

	test(`${tenant.slug}: a typed data signature verifies, and not for a changed amount`, async ({
		page,
	}) => {
		const { credentials, address } = await connectWallet(page, tenant);
		const order = {
			domain: { name: "E2E shop", version: "1", chainId: CHAINS.a.chainId },
			types: {
				Order: [
					{ name: "item", type: "string" },
					{ name: "amount", type: "uint256" },
				],
			},
			primaryType: "Order",
			message: { item: "book", amount: "12" },
		} as const;
		const signature = await sign(page, tenant, credentials, {
			method: "eth_signTypedData_v4",
			params: [address, JSON.stringify(order)],
		});

		const verify = (amount: bigint) =>
			chain.verifyTypedData({
				...order,
				address: address as Address,
				message: { item: "book", amount },
				signature,
			});
		expect(await verify(12n)).toBe(true);
		expect(await verify(13n)).toBe(false);
	});
}
