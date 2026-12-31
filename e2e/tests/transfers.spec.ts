import { expect, type Page, test } from "@playwright/test";
import {
	type Address,
	encodeFunctionData,
	erc20Abi,
	formatUnits,
	type Hex,
	parseAbi,
	parseEther,
	toHex,
} from "viem";

import { CHAINS } from "../origins.mjs";
import {
	ADDRESSES,
	chainA,
	freshAddress,
	operationsFrom,
	setBalance,
} from "./chain-reads";
import {
	connectWallet,
	dappOutcome,
	openRequest,
	readOnChainOwners,
	TENANTS,
	type Tenant,
	type VirtualCredential,
} from "./helpers";
import { platformCall } from "./platform-api";

/**
 * Money that moves. The other specs send zero, so they would pass with a wrong amount or a wrong
 * recipient. These check that the amount the wallet shows is the amount that leaves, and that it
 * reaches the address shown, read from the chain; and that an operation that fails moves nothing
 * and is reported as failed.
 */

const TOKEN = ADDRESSES.testErc20;
const mintAbi = parseAbi(["function mint(uint256 amount)"]);
const short = (address: string) =>
	`${address.slice(0, 6)}…${address.slice(-4)}`;

const balanceOf = (account: Address) =>
	chainA.readContract({
		address: TOKEN,
		abi: erc20Abi,
		functionName: "balanceOf",
		args: [account],
	});
const mint = (amount: bigint) =>
	encodeFunctionData({ abi: mintAbi, functionName: "mint", args: [amount] });
const transfer = (to: Address, amount: bigint) =>
	encodeFunctionData({
		abi: erc20Abi,
		functionName: "transfer",
		args: [to, amount],
	});

const send = (call: { to: Address; value?: bigint; data?: Hex }) => ({
	method: "eth_sendTransaction",
	params: [
		{
			to: call.to,
			value: toHex(call.value ?? 0n),
			...(call.data ? { data: call.data } : {}),
		},
	],
});

/** Approves a transaction the wallet is showing. */
const approve = (popup: Page, tenant: Tenant) =>
	popup
		.getByRole("button", { name: tenant.ui.approveTx })
		.click({ timeout: 30_000 });

/** Sends one call, approves it, and returns whether the application was told it succeeded. */
async function sendAndLand(
	page: Page,
	tenant: Tenant,
	credentials: VirtualCredential[],
	call: { to: Address; value?: bigint; data?: Hex },
): Promise<string> {
	const { popup, label } = await openRequest(page, credentials, send(call));
	await approve(popup, tenant);
	return dappOutcome(page, label, "success");
}

const intentId = (tenant: Tenant) =>
	tenant.slug === "stock" ? "tx-intent" : "byo-tx-intent";

for (const tenant of Object.values(TENANTS)) {
	test(`${tenant.slug}: a token transfer moves exactly the amount shown, to the address shown`, async ({
		page,
	}) => {
		const [decimals, symbol] = await Promise.all([
			chainA.readContract({
				address: TOKEN,
				abi: erc20Abi,
				functionName: "decimals",
			}),
			chainA.readContract({
				address: TOKEN,
				abi: erc20Abi,
				functionName: "symbol",
			}),
		]);
		const unit = 10n ** BigInt(decimals);
		const { credentials, address } = await connectWallet(page, tenant);
		const account = address as Address;
		expect(
			await sendAndLand(page, tenant, credentials, {
				to: TOKEN,
				data: mint(5n * unit),
			}),
		).toBe("true");
		expect(await balanceOf(account)).toBe(5n * unit);

		// Two and a half: a wrong scale or a dropped fraction shows.
		const amount = (5n * unit) / 2n;
		const recipient = freshAddress();
		const { popup, label } = await openRequest(
			page,
			credentials,
			send({ to: TOKEN, data: transfer(recipient, amount) }),
		);
		await expect(popup.getByTestId(intentId(tenant))).toHaveText(
			new RegExp(
				`^Send ${formatUnits(amount, decimals).replace(".", "\\.")} ${symbol} to ${short(recipient)}`,
				"i",
			),
		);
		await approve(popup, tenant);
		expect(await dappOutcome(page, label, "success")).toBe("true");
		expect(await balanceOf(recipient)).toBe(amount);
		expect(await balanceOf(account)).toBe(5n * unit - amount);
	});
}

const tenant = TENANTS.stock;

test("a transfer of native currency moves exactly the amount shown, to the address shown", async ({
	page,
}) => {
	const { credentials, address } = await connectWallet(page, tenant);
	await setBalance(address, parseEther("1"));
	const recipient = freshAddress();
	// The application pays the fee only for contracts it allows, so it has to allow this address.
	const headers = { authorization: `Bearer ${tenant.adminKey}` };
	const rules = `/v1/admin/sponsorship/rules`;
	const rule = await platformCall(
		"POST",
		`${rules}?chainId=${CHAINS.a.chainId}`,
		{
			headers,
			body: {
				contract: recipient,
				functions: "all",
				expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
			},
		},
	);
	expect(rule.status).toBe(201);
	try {
		const { popup, label } = await openRequest(
			page,
			credentials,
			send({ to: recipient, value: parseEther("0.25") }),
		);
		await expect(popup.getByTestId("tx-intent")).toHaveText(
			new RegExp(`^Send 0\\.25 ETH to ${short(recipient)}`, "i"),
		);
		await approve(popup, tenant);
		expect(await dappOutcome(page, label, "success")).toBe("true");
		expect(await chainA.getBalance({ address: recipient })).toBe(
			parseEther("0.25"),
		);
		// The application paid the fee: the user's own balance fell by the transfer alone.
		expect(await chainA.getBalance({ address: address as Address })).toBe(
			parseEther("0.75"),
		);
	} finally {
		await platformCall(
			"DELETE",
			`${rules}/${rule.json<{ id: string }>().id}?chainId=${CHAINS.a.chainId}`,
			{ headers },
		);
	}
});

test("a transfer of more than the balance moves nothing and is never reported as a success", async ({
	page,
}) => {
	const { credentials, address } = await connectWallet(page, tenant);
	const recipient = freshAddress();
	const { popup, label } = await openRequest(
		page,
		credentials,
		send({ to: TOKEN, data: transfer(recipient, 1n) }),
	);
	await approve(popup, tenant);
	// Refused by the simulation, or mined as a failure: either way the application is told.
	await expect(page.getByTestId("out")).toContainText(
		new RegExp(`${label}:(error: |success: false)`),
		{ timeout: 90_000 },
	);
	await expect(page.getByTestId("out")).not.toContainText(
		`${label}:success: true`,
	);
	expect(await balanceOf(recipient)).toBe(0n);
	expect(await balanceOf(address as Address)).toBe(0n);

	// The account still works.
	expect(
		await sendAndLand(page, tenant, credentials, { to: TOKEN, data: mint(1n) }),
	).toBe("true");
});

test("a batch whose last call fails undoes the calls before it", async ({
	page,
}) => {
	const { credentials, address } = await connectWallet(page, tenant);
	const recipient = freshAddress();
	const { popup, label } = await openRequest(page, credentials, {
		method: "wallet_sendCalls",
		params: [
			{
				version: "2.0.0",
				chainId: toHex(CHAINS.a.chainId),
				from: address,
				atomicRequired: true,
				calls: [
					{ to: TOKEN, data: mint(5n) },
					{ to: TOKEN, data: transfer(recipient, 6n) },
				],
			},
		],
	});
	await approve(popup, tenant);
	await expect(page.getByTestId("out")).toContainText(
		new RegExp(`${label}:(error|result): `),
		{ timeout: 90_000 },
	);
	const out = (await page.getByTestId("out").textContent()) ?? "";
	const id = new RegExp(`${label}:result: .*"id":"([^"]+)"`).exec(out)?.[1];
	if (id) {
		// Accepted: the application learns the outcome from the status, which must not say 200.
		await expect
			.poll(
				() =>
					page.evaluate(
						(id) =>
							window.giano.provider
								.request<{ status: number }>({
									method: "wallet_getCallsStatus",
									params: [id],
								})
								.then(({ status }) => status),
						id,
					),
				{ timeout: 60_000 },
			)
			.toBeGreaterThanOrEqual(400);
	}
	expect(await balanceOf(address as Address)).toBe(0n);
	expect(await balanceOf(recipient)).toBe(0n);
});

test("an application cannot ask for a change to the wallet's own owners", async ({
	page,
}) => {
	const { credentials, address } = await connectWallet(page, tenant);
	const owners = await readOnChainOwners(address);
	const before = (await operationsFrom(address)).length;
	const [popup] = await Promise.all([
		page.waitForEvent("popup"),
		// No passkey is attached: the refusal comes before anything could be signed.
		page
			.evaluate(
				({ request }) => {
					const button = document.createElement("button");
					button.id = "take-over";
					button.textContent = "Take over";
					button.onclick = () =>
						window.giano.provider.request(request as never).then(
							(result) => window.giano.log("take-over:result", result),
							(error: { code?: number }) =>
								window.giano.log("take-over:error", String(error.code)),
						);
					document.body.append(button);
				},
				{
					request: send({
						to: address as Address,
						data: encodeFunctionData({
							abi: parseAbi(["function addOwnerAddress(address owner)"]),
							functionName: "addOwnerAddress",
							args: [freshAddress()],
						}),
					}),
				},
			)
			.then(() => page.click("#take-over")),
	]);
	expect(await dappOutcome(page, "take-over", "error")).toBe("4100");
	await expect.poll(() => popup.isClosed(), { timeout: 15_000 }).toBe(true);
	expect(await readOnChainOwners(address)).toEqual(owners);
	expect(await operationsFrom(address)).toHaveLength(before);
	expect(credentials.length).toBeGreaterThan(0);
});
