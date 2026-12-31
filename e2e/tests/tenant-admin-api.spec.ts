import { expect, type Page, test } from "@playwright/test";
import { encodeFunctionData, parseAbi, toHex } from "viem";

import { CHAINS } from "../origins.mjs";
import { freshAddress } from "./chain-reads";
import {
	connectWallet,
	type DappRequest,
	dappOutcome,
	openRequest,
	TENANTS,
	type Tenant,
} from "./helpers";
import { platformCall } from "./platform-api";

/**
 * What a tenant's backend does with its admin key, and what its users see change because of it:
 * sponsorship rules, the words the wallet explains a call with, and related origins. Every write is
 * undone, and another tenant can neither read nor change any of it.
 */

const CHAIN = CHAINS.a.chainId;
const { stock, byo } = TENANTS;

const asTenant = (
	tenant: Tenant,
	method: string,
	path: string,
	body?: unknown,
	headers: Record<string, string> = {},
) =>
	platformCall(
		method,
		`/v1/admin/${path}${path.includes("?") ? "&" : "?"}chainId=${CHAIN}`,
		{
			body,
			headers: { authorization: `Bearer ${tenant.adminKey}`, ...headers },
		},
	);

const PAY = parseAbi(["function pay(uint256 invoice)"]);
const pay = (to: string, invoice: bigint) => ({
	method: "eth_sendTransaction",
	params: [
		{
			to,
			value: toHex(0n),
			data: encodeFunctionData({
				abi: PAY,
				functionName: "pay",
				args: [invoice],
			}),
		},
	],
});

/** Closes the wallet window and waits for the application to notice, so the next one can open. */
async function dismiss(page: Page, { popup, label }: DappRequest) {
	await popup.close();
	await dappOutcome(page, label, "error");
}

test("a sponsorship rule decides what users can send: added, narrowed, removed, and logged", async ({
	page,
}) => {
	const contract = freshAddress();
	const { credentials } = await connectWallet(page, stock);
	const approve = (popup: Page) =>
		popup.getByRole("button", { name: stock.ui.approveTx });
	/** What the wallet decides about the call now: covered, or the reason it is refused. */
	const decision = async (): Promise<string | null> => {
		const request = await openRequest(page, credentials, pay(contract, 1n));
		const { popup } = request;
		const refusal = popup.getByTestId("sponsorship-refusal");
		await expect(refusal.or(approve(popup))).toBeVisible({ timeout: 30_000 });
		const reason = (await refusal.count())
			? await refusal.getAttribute("data-reason")
			: "covered";
		await dismiss(page, request);
		return reason;
	};
	expect(await decision()).toBe("contract-not-allowed");

	const reference = `e2e-${Date.now()}`;
	const body = { contract, functions: "all", clientReference: reference };
	const created = await asTenant(stock, "POST", "sponsorship/rules", body);
	expect(created.status).toBe(201);
	const { id } = created.json<{ id: string }>();
	try {
		expect(await decision()).toBe("covered");

		// The same request again is the same rule, not a second one; a second rule for it is refused.
		const again = await asTenant(stock, "POST", "sponsorship/rules", body);
		expect(again.status).toBe(200);
		expect(again.json<{ id: string }>().id).toBe(id);
		const duplicate = await asTenant(stock, "POST", "sponsorship/rules", {
			contract,
			functions: "all",
		});
		expect(duplicate.status).toBe(409);
		expect(duplicate.json()).toMatchObject({ error: "duplicate-contract" });

		// Another tenant cannot see it, change it or remove it, and is not told that it exists.
		for (const [method, change] of [
			["GET", undefined],
			["PATCH", { functions: "all" }],
			["DELETE", undefined],
		] as const) {
			const foreign = await asTenant(
				byo,
				method,
				`sponsorship/rules/${id}`,
				change,
			);
			expect(foreign.status, `${method} by another tenant`).toBe(404);
		}

		const narrowed = await asTenant(stock, "PATCH", `sponsorship/rules/${id}`, {
			functions: ["refund(uint256)"],
		});
		expect(narrowed.status).toBe(200);
		expect(await decision()).toBe("function-not-allowed");
	} finally {
		expect(
			(await asTenant(stock, "DELETE", `sponsorship/rules/${id}`)).status,
		).toBe(204);
	}
	expect(await decision()).toBe("contract-not-allowed");
	expect((await asTenant(stock, "GET", `sponsorship/rules/${id}`)).status).toBe(
		404,
	);

	const events = (
		await asTenant(stock, "GET", "sponsorship/rules/events?limit=50")
	)
		.json<{
			events: {
				ruleId: string;
				action: string;
				createdByKeyHash: string | null;
			}[];
		}>()
		.events.filter((event) => event.ruleId === id);
	expect(events).toHaveLength(3);
	expect(new Set(events.map((event) => event.action)).size).toBe(3);
	for (const event of events) expect(event.createdByKeyHash).toBeTruthy();
});

test("sponsorship settings refuse an edit made from an old copy, and keep a history", async () => {
	type Settings = {
		version: number;
		config: { lowBalanceThresholdWei?: string };
	};
	const read = async () =>
		(await asTenant(stock, "GET", "sponsorship")).json<Settings>();
	const patch = (value: string | undefined, version: number) =>
		asTenant(
			stock,
			"PATCH",
			"sponsorship",
			{ lowBalanceThresholdWei: value },
			{ "if-match": `"${version}"` },
		);
	const before = await read();
	const original = before.config.lowBalanceThresholdWei;
	expect(original).toBeTruthy();

	const saved = await patch("1234567", before.version);
	expect(saved.status).toBe(200);
	try {
		const stale = await patch("7654321", before.version);
		expect(stale.status).toBe(412);
		expect(stale.json()).toMatchObject({
			error: "version-mismatch",
			currentVersion: before.version + 1,
		});
		expect((await read()).config.lowBalanceThresholdWei).toBe("1234567");

		const invalid = await patch("-1", before.version + 1);
		expect(invalid.status).toBe(400);
		expect((await read()).version).toBe(before.version + 1);

		const history = await asTenant(stock, "GET", "sponsorship/history");
		expect(history.status).toBe(200);
		expect(
			history.json<{ revisions: { config: Settings["config"] }[] }>()
				.revisions[0].config.lowBalanceThresholdWei,
		).toBe("1234567");
	} finally {
		expect((await patch(original, before.version + 1)).status).toBe(200);
	}
});

/** The descriptor that explains `pay(uint256)` on `contract` with `intent`. */
const descriptor = (contract: string, intent: string) => ({
	context: {
		contract: {
			deployments: [{ chainId: CHAIN, address: contract }],
			abi: [
				{
					type: "function",
					name: "pay",
					stateMutability: "nonpayable",
					inputs: [{ name: "invoice", type: "uint256" }],
					outputs: [],
				},
			],
		},
	},
	metadata: { owner: "E2E", contractName: "Invoices" },
	display: {
		formats: {
			"pay(uint256 invoice)": {
				intent,
				interpolatedIntent: `${intent} {invoice}`,
				fields: [{ path: "invoice", label: "Invoice", format: "raw" }],
			},
		},
	},
});

test("a published mapping puts the tenant's words on the review screen, until it is replaced or removed", async ({
	page,
}) => {
	const contract = freshAddress();
	const path = `tx-mappings/${contract}`;
	const { credentials } = await connectWallet(page, stock);
	/** Opens the review screen as a returning user would once the minute-long HTTP cache is over. */
	const review = async () => {
		const cdp = await page.context().newCDPSession(page);
		await cdp.send("Network.clearBrowserCache");
		return openRequest(page, credentials, pay(contract, 42n));
	};

	expect(
		(await asTenant(stock, "PUT", path, descriptor(contract, "Pay invoice")))
			.status,
	).toBe(200);
	try {
		let shown = await review();
		let { popup } = shown;
		await expect(popup.getByTestId("tx-intent")).toHaveText(/^Pay invoice 42/);
		await expect(popup.getByTestId("tx-intent")).toHaveAttribute(
			"data-source",
			"mapping",
		);
		await dismiss(page, shown);

		// The other tenant has none of it.
		expect((await asTenant(byo, "GET", path)).status).toBe(404);
		expect((await asTenant(byo, "DELETE", path)).status).toBe(404);

		// A descriptor for another contract is refused, and the stored one stays.
		const invalid = await asTenant(
			stock,
			"PUT",
			path,
			descriptor(freshAddress(), "Give everything away"),
		);
		expect(invalid.status).toBe(400);
		expect(invalid.json<{ issues: unknown[] }>().issues.length).toBeGreaterThan(
			0,
		);

		expect(
			(
				await asTenant(
					stock,
					"PUT",
					path,
					descriptor(contract, "Settle invoice"),
				)
			).status,
		).toBe(200);
		shown = await review();
		({ popup } = shown);
		await expect(popup.getByTestId("tx-intent")).toHaveText(
			/^Settle invoice 42/,
		);
		await dismiss(page, shown);
	} finally {
		expect((await asTenant(stock, "DELETE", path)).status).toBe(204);
	}

	const { popup } = await review();
	await expect(popup.getByText(stock.ui.txHeading)).toBeVisible();
	await expect(
		popup.getByTestId("tx-unknown").or(popup.getByTestId("tx-generic-note")),
	).toBeVisible();
	await expect(popup.locator("body")).not.toContainText("Settle invoice");

	const revisions = (await asTenant(stock, "GET", "tx-mappings/history"))
		.json<{ revisions: { contract: string; action: string }[] }>()
		.revisions.filter((revision) => revision.contract === contract);
	expect(revisions.map((revision) => revision.action)).toEqual([
		"delete",
		"put",
		"put",
	]);
});

test("a related origin is published on the wallet's own well-known document until it is removed", async ({
	request,
}) => {
	const origin = `https://related-${Date.now()}.example.com`;
	const published = async (tenant: Tenant) =>
		(
			(await (
				await request.get(`${tenant.walletUrl}/.well-known/webauthn`)
			).json()) as { origins: string[] }
		).origins;
	const added = await asTenant(stock, "POST", "ror-origins", { origin });
	expect(added.status).toBe(201);
	const { id } = added.json<{ id: string }>();
	expect(await published(stock)).toContain(origin);
	expect(await published(byo)).not.toContain(origin);

	expect((await asTenant(byo, "DELETE", `ror-origins/${id}`)).status).toBe(404);
	expect(await published(stock)).toContain(origin);
	expect((await asTenant(stock, "DELETE", `ror-origins/${id}`)).status).toBe(
		204,
	);
	expect(await published(stock)).not.toContain(origin);
});

test("a tenant ends a user's sessions by wallet address, and another tenant cannot", async ({
	page,
}) => {
	const { address } = await connectWallet(page, stock);
	await page.goto(stock.walletUrl);
	const token = await page.evaluate(() =>
		localStorage.getItem("giano:session-token"),
	);
	const me = async () =>
		(
			await platformCall("GET", "/v1/me", {
				headers: { authorization: `Bearer ${token}` },
			})
		).status;
	expect(await me()).toBe(200);

	const revoke = (tenant: Tenant) =>
		asTenant(tenant, "POST", "sessions/revoke", { walletAddress: address });
	const foreign = await revoke(byo);
	expect(foreign.status).toBe(200);
	expect(foreign.json()).toEqual({ revoked: 0 });
	expect(await me()).toBe(200);

	const own = await revoke(stock);
	expect(own.json<{ revoked: number }>().revoked).toBeGreaterThanOrEqual(1);
	expect(await me()).toBe(401);
});
