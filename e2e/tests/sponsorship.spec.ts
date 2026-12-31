import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { expect, type Page, test } from "@playwright/test";
import { type Address, createPublicClient, getAbiItem, http } from "viem";
import { entryPoint09Abi } from "viem/account-abstraction";
import { ORIGINS } from "../origins.mjs";
import {
	connectWallet,
	expectOutContains,
	getPosition,
	getSpend,
	openActionPopup,
	openManagePopup,
	type Position,
	readOnChainOwners,
	TENANTS,
	type Tenant,
	type VirtualCredential,
} from "./helpers";

/**
 * The production paymaster, end to end.
 *
 * Two things separate this from the existing sponsored-path coverage. First, the accounting is
 * asserted rather than assumed: a sponsored transaction that lands is not evidence that the ledger
 * is right, so every scenario checks the tenant's balance fell by gas + fee + overhead, the fee
 * reached the treasury, and the invariant still holds. Second, refusals are asserted *where the
 * user meets them* — no approve button, no passkey prompt, the reason both displayed and written to
 * the console — because that is wallet-side behaviour, and it is the part a BYO Wallet has
 * to get right separately.
 */

const devnetDir = path.resolve(
	path.dirname(fileURLToPath(import.meta.url)),
	"..",
	"devnet",
);
const ADDRESSES = JSON.parse(
	fs.readFileSync(path.join(devnetDir, "addresses.json"), "utf8"),
) as {
	entryPoint: Address;
	testErc20: string;
	sponsorshipPaymaster: string;
	tenants: Array<{ slug: string; id: string }>;
};

const WALLET_API = process.env.WALLET_API_URL ?? ORIGINS.api;
// The chain these scenarios run on, named explicitly on every admin call: rules, balances
// and history are per (tenant, chain) (MC-66), and with two chains served the API refuses
// to guess (MC-53). No helper hardcodes a bare id inline (MC-130).
const CHAIN_A = Number(process.env.CHAIN_ID ?? 31337);

// ── admin API helpers ─────────────────────────────────────────────────────────

async function getConfig(tenant: Tenant): Promise<Record<string, unknown>> {
	const response = await fetch(
		`${WALLET_API}/v1/admin/sponsorship?chainId=${CHAIN_A}`,
		{ headers: { authorization: `Bearer ${tenant.adminKey}` } },
	);
	expect(
		response.ok,
		`config read failed: ${response.status} ${await response.clone().text()}`,
	).toBe(true);
	return ((await response.json()) as { config: Record<string, unknown> })
		.config;
}

async function putConfig(tenant: Tenant, config: unknown): Promise<void> {
	const response = await fetch(
		`${WALLET_API}/v1/admin/sponsorship?chainId=${CHAIN_A}`,
		{
			method: "PUT",
			headers: {
				"content-type": "application/json",
				authorization: `Bearer ${tenant.adminKey}`,
			},
			body: JSON.stringify(config),
		},
	);
	expect(
		response.ok,
		`config write failed: ${response.status} ${await response.text()}`,
	).toBe(true);
}

/**
 * Runs `body` with narrowed settings, then puts the original back whatever happens. Settings only:
 * the deprecated `allowlist` is never written back, so the tenant's rules stay as they are, and this
 * keeps working once that field is removed.
 */
async function withConfig<T>(
	tenant: Tenant,
	overrides: Record<string, unknown>,
	body: () => Promise<T>,
): Promise<T> {
	const { allowlist: _rules, ...original } = (await getConfig(
		tenant,
	)) as Record<string, unknown>;
	await putConfig(tenant, { ...original, ...overrides });
	try {
		return await body();
	} finally {
		await putConfig(tenant, original);
	}
}

/** The paymaster's own view, read straight from the chain — never from the service's books. */
async function readChain(fn: string, args: string[] = []): Promise<string> {
	// Selectors, not an ABI import, to keep this file free of a build step — but taken from
	// `cast sig` rather than written from memory, because a wrong selector reverts and reads as a
	// broken paymaster rather than a broken test.
	const selectors: Record<string, string> = {
		treasury: "0x61d027b3", // treasury()
		getDeposit: "0xc399ec88", // getDeposit()
	};
	const response = await fetch(process.env.RPC_URL ?? ORIGINS.rpc, {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({
			jsonrpc: "2.0",
			id: 1,
			method: "eth_call",
			params: [
				{
					to: ADDRESSES.sponsorshipPaymaster,
					data: selectors[fn] + args.join(""),
				},
				"latest",
			],
		}),
	});
	const body = (await response.json()) as {
		result?: string;
		error?: { message: string };
	};
	if (body.error) throw new Error(`${fn}: ${body.error.message}`);
	if (body.result === undefined) throw new Error(`${fn}: no result`);
	return body.result;
}

async function treasuryWei(): Promise<bigint> {
	return BigInt(await readChain("treasury"));
}

async function depositWei(): Promise<bigint> {
	return BigInt(await readChain("getDeposit"));
}

/** Σ tenant balances + treasury ≤ deposit. The property the whole design rests on. */
async function expectInvariantIntact(): Promise<void> {
	const claims =
		(await allPositions()).reduce((sum, p) => sum + BigInt(p.balanceWei), 0n) +
		(await treasuryWei());
	expect(
		claims,
		"claims exceed the paymaster deposit — this is an insolvency",
	).toBeLessThanOrEqual(await depositWei());
}

/**
 * Waits until no charge has landed for a few seconds. A test ends when its page has what it needs,
 * so the operation that created its wallet can still be on its way to the chain when the next test
 * starts. Its charge would then land between that test's two readings of the same balance.
 * `reservedWei` cannot tell: an authorisation nobody submits stays reserved until it expires.
 */
async function waitForQuietPaymaster(): Promise<void> {
	const quietMs = 4_000;
	const reading = async () =>
		JSON.stringify([
			(await allPositions()).map((position) => position.balanceWei),
			(await treasuryWei()).toString(),
		]);
	let last = await reading();
	let since = Date.now();
	await expect
		.poll(
			async () => {
				const now = await reading();
				if (now !== last) {
					last = now;
					since = Date.now();
				}
				return Date.now() - since;
			},
			{
				timeout: 60_000,
				intervals: [500],
				message: "charges keep landing on the paymaster",
			},
		)
		.toBeGreaterThanOrEqual(quietMs);
}

/** Every tenant this deployment actually serves. A partial local stack may not have both. */
async function allPositions(): Promise<Position[]> {
	const positions: Position[] = [];
	for (const tenant of Object.values(TENANTS)) {
		const response = await fetch(
			`${WALLET_API}/v1/admin/sponsorship/balance?chainId=${CHAIN_A}`,
			{
				headers: { authorization: `Bearer ${tenant.adminKey}` },
			},
		);
		if (response.ok) positions.push((await response.json()) as Position);
	}
	expect(
		positions.length,
		"no tenant balance was readable — the stack is not provisioned",
	).toBeGreaterThan(0);
	return positions;
}

/** Wait for the connected wallet's mined deployment, ignoring abandoned authorisations. */
async function waitForDeploymentSettlement(
	tenant: Tenant,
	address: string,
): Promise<void> {
	const client = createPublicClient({
		transport: http(process.env.RPC_URL ?? ORIGINS.rpc),
	});
	const getDeploymentLogs = () =>
		client.getLogs({
			address: ADDRESSES.entryPoint,
			event: getAbiItem({ abi: entryPoint09Abi, name: "UserOperationEvent" }),
			args: {
				sender: address as Address,
				paymaster: ADDRESSES.sponsorshipPaymaster as Address,
			},
			fromBlock: 0n,
			toBlock: "latest",
			strict: true,
		});
	let logs: Awaited<ReturnType<typeof getDeploymentLogs>> = [];
	await expect
		.poll(
			async () => {
				logs = await getDeploymentLogs();
				return logs.length;
			},
			{
				timeout: 30_000,
				intervals: [500],
				message: "the connected wallet has no mined sponsored deployment",
			},
		)
		.toBeGreaterThan(0);
	await waitForSettlements(
		tenant,
		logs.map((log) => {
			const { userOpHash } = log.args;
			if (!userOpHash)
				throw new Error("a UserOperationEvent log has no userOpHash");
			return userOpHash;
		}),
	);
}

/** Poll actual submitted hashes so another operation cannot satisfy the wait. */
async function waitForSettlements(
	tenant: Tenant,
	hashes: string[],
	timeoutMs = 30_000,
): Promise<Awaited<ReturnType<typeof getSpend>>> {
	let spend = await getSpend(tenant, CHAIN_A);
	await expect
		.poll(
			async () => {
				spend = await getSpend(tenant, CHAIN_A);
				return hashes.every((hash) =>
					spend.settlements.some(
						(settlement) =>
							settlement.useropHash.toLowerCase() === hash.toLowerCase(),
					),
				);
			},
			{
				timeout: timeoutMs,
				intervals: [500],
				message: `the watcher never observed settlements ${hashes.join(", ")}`,
			},
		)
		.toBe(true);
	return spend;
}

/**
 * Runs `body` with the tenant's rule for `contract` narrowed to `functions`, then puts the rule's
 * functions back whatever happens. Rules are records (openspec sponsorship-rules-api), so this
 * changes one rule and nothing else of the tenant's configuration.
 */
async function withRuleFunctions<T>(
	tenant: Tenant,
	contract: string,
	functions: "all" | string[],
	body: () => Promise<T>,
): Promise<T> {
	const headers = {
		"content-type": "application/json",
		authorization: `Bearer ${tenant.adminKey}`,
	};
	const list = await fetch(
		`${WALLET_API}/v1/admin/sponsorship/rules?chainId=${CHAIN_A}&contract=${contract}`,
		{ headers },
	);
	expect(
		list.ok,
		`rule list failed: ${list.status} ${await list.clone().text()}`,
	).toBe(true);
	const { rules } = (await list.json()) as {
		rules: Array<{ id: string; functions: "all" | string[] }>;
	};
	expect(rules, `no rule for ${contract}`).toHaveLength(1);
	const [rule] = rules;
	const patch = (next: "all" | string[]) =>
		fetch(
			`${WALLET_API}/v1/admin/sponsorship/rules/${rule.id}?chainId=${CHAIN_A}`,
			{
				method: "PATCH",
				headers,
				body: JSON.stringify({ functions: next }),
			},
		);
	const narrowed = await patch(functions);
	expect(narrowed.ok, `rule patch failed: ${narrowed.status}`).toBe(true);
	try {
		return await body();
	} finally {
		// A restore that fails would leave the rule narrowed and fail later tests far from here.
		const restored = await patch(rule.functions);
		expect(
			restored.ok,
			`rule restore failed: ${restored.status} ${await restored.text()}`,
		).toBe(true);
	}
}

// ── console capture ───────────────────────────────────────────────────────────

/**
 * R-17: the reason has to be written to the console as well as displayed. A transient notice is
 * gone by the time anyone investigates, and the reason is the only thing that separates "this app
 * is misconfigured" from "this app is out of credit".
 */
function captureConsole(page: Page): string[] {
	const lines: string[] = [];
	page.on("console", (message) =>
		lines.push(`${message.type()}: ${message.text()}`),
	);
	return lines;
}

// ── the sponsored path ────────────────────────────────────────────────────────

for (const slug of ["stock", "byo"] as const) {
	const tenant = TENANTS[slug];

	test.describe(`sponsored path — ${slug} Wallet Origin app`, () => {
		test("debits the tenant for gas + fee + overhead and credits the fee to the treasury", async ({
			page,
		}) => {
			// Connect FIRST, then read the baseline.
			//
			// Connecting deploys the smart account, and that deployment is itself a sponsored operation
			// — so a baseline taken before it would span two settlements while the assertions below
			// account for one. Reading after isolates the transaction actually under test.
			const { credentials, address } = await connectWallet(page, tenant);
			await waitForDeploymentSettlement(tenant, address);
			await waitForQuietPaymaster();

			const before = await getPosition(tenant, CHAIN_A);
			const treasuryBefore = await treasuryWei();

			const popup = await openActionPopup(page, "#send-erc20", credentials);

			// The pre-approval check has to have answered before an approve button exists at all.
			const approve = popup.getByRole("button", { name: tenant.ui.approveTx });
			await approve.waitFor({ state: "visible", timeout: 30_000 });
			await approve.click();

			await expectOutContains(page, "receipt:success: true");

			const output = await page.getByTestId("out").textContent();
			const hash = output?.match(/userOpHash: (0x[0-9a-fA-F]{64})/)?.[1];
			if (hash === undefined)
				throw new Error("the dApp did not report its submitted operation hash");
			const spend = await waitForSettlements(tenant, [hash]);
			const settlement = spend.settlements.find(
				(entry) => entry.useropHash.toLowerCase() === hash.toLowerCase(),
			);
			if (!settlement)
				throw new Error(`no settlement was recorded for ${hash}`);

			// Every component separately visible: what was gas, what was Giano's margin, what was overhead.
			expect(BigInt(settlement.gasCostWei)).toBeGreaterThan(0n);
			expect(BigInt(settlement.feeWei)).toBe(BigInt(before.feeWei));
			expect(BigInt(settlement.overheadWei)).toBeGreaterThan(0n);
			expect(BigInt(settlement.totalWei)).toBe(
				BigInt(settlement.gasCostWei) +
					BigInt(settlement.feeWei) +
					BigInt(settlement.overheadWei),
			);
			expect(settlement.success).toBe(true);

			const after = await getPosition(tenant, CHAIN_A);
			expect(BigInt(after.balanceWei)).toBe(
				BigInt(before.balanceWei) - BigInt(settlement.totalWei),
			);
			expect(BigInt(after.deficitWei)).toBe(0n);

			// The fee, and only the fee, reaches the treasury: gas and overhead leave the ledger.
			expect(await treasuryWei()).toBe(
				treasuryBefore + BigInt(settlement.feeWei),
			);

			await expectInvariantIntact();
		});

		test("shows that the fee is covered, and says so in the console", async ({
			page,
		}) => {
			const logs = captureConsole(page);
			const { credentials } = await connectWallet(page, tenant);
			const popup = await openActionPopup(page, "#send-erc20", credentials);
			const popupLogs = captureConsole(popup);

			await popup
				.getByRole("button", { name: tenant.ui.approveTx })
				.waitFor({ state: "visible", timeout: 30_000 });
			const covered = popup.locator(
				slug === "stock"
					? "[data-testid=sponsorship-covered]"
					: "[data-testid=byo-sponsorship-covered]",
			);
			await expect(covered).toBeVisible();
			expect(popupLogs.join("\n")).toMatch(/sponsorship available/);
			void logs;
		});
	});

	test.describe(`pre-approval refusals — ${slug} Wallet Origin app`, () => {
		const refusalLocator =
			slug === "stock"
				? "[data-testid=sponsorship-refusal]"
				: "[data-testid=byo-sponsorship-refusal]";
		const refusalActionLocator =
			slug === "stock"
				? "[data-testid=sponsorship-refusal-action]"
				: "[data-testid=byo-sponsorship-refusal-action]";

		/**
		 * The single most important assertion in this file: no approve button and no passkey prompt
		 * for a transaction that will not be sponsored. The user is never asked for a fingerprint for
		 * something that cannot be paid for.
		 */
		async function expectRefusedBeforeApproval(
			page: Page,
			trigger: string,
			reason: string,
			credentials: VirtualCredential[],
		) {
			const popup = await openActionPopup(page, trigger, credentials);
			const popupLogs = captureConsole(popup);

			const refusal = popup.locator(refusalLocator);
			await refusal.waitFor({ state: "visible", timeout: 30_000 });
			await expect(refusal).toHaveAttribute("data-reason", reason);

			// No approve button, at all.
			await expect(
				popup.getByRole("button", { name: tenant.ui.approveTx }),
			).toHaveCount(0);

			// And it names who can act. The user cannot fund a balance or edit an allowlist, so a
			// refusal that stops at "this cannot be sponsored" leaves them retrying something that will
			// never work.
			await expect(popup.locator(refusalActionLocator)).not.toBeEmpty();

			// And the reason reached the console, not only the screen.
			expect(popupLogs.join("\n")).toContain(reason);

			await popup.getByRole("button", { name: "Close" }).click();
			return popup;
		}

		test("refuses a contract that is not allow-listed", async ({ page }) => {
			// Baseline after connecting: the account deployment is itself sponsored, so it must not sit
			// inside the window this test is measuring.
			const { credentials, address } = await connectWallet(page, tenant);
			await waitForDeploymentSettlement(tenant, address);
			const before = await getPosition(tenant, CHAIN_A);

			await expectRefusedBeforeApproval(
				page,
				"#send-unlisted",
				"contract-not-allowed",
				credentials,
			);

			// Nothing charged, and nothing reserved: a refusal costs the tenant nothing at all.
			// Compared against `before` rather than against zero — an unrelated authorisation may
			// legitimately be in flight, and asserting an absolute zero would make this test depend on
			// what every other test happened to leave behind.
			const after = await getPosition(tenant, CHAIN_A);
			expect(after.balanceWei).toBe(before.balanceWei);
			expect(BigInt(after.reservedWei)).toBeLessThanOrEqual(
				BigInt(before.reservedWei),
			);
		});

		test("refuses a function that is not allowed, with a different reason from the contract case", async ({
			page,
		}) => {
			const { credentials } = await connectWallet(page, tenant);

			await withRuleFunctions(
				tenant,
				ADDRESSES.testErc20,
				["approve(address,uint256)"],
				async () => {
					await expectRefusedBeforeApproval(
						page,
						"#send-erc20",
						"function-not-allowed",
						credentials,
					);
				},
			);
		});

		test("refuses a transaction above the tenant's per-transaction cap", async ({
			page,
		}) => {
			const { credentials } = await connectWallet(page, tenant);

			await withConfig(tenant, { maxCostPerTxWei: "1" }, async () => {
				await expectRefusedBeforeApproval(
					page,
					"#send-erc20",
					"cost-exceeds-cap",
					credentials,
				);
			});
		});

		// `#send` is a plain value transfer to the wallet's own address (no calldata). The rules
		// sponsor it as wallet management, next to the owner functions, with nothing about the wallet
		// in the tenant's allowlist. The owner change itself is covered under "wallet management"
		// below, on the Stock Wallet, which has the management view.
		test("sponsors a plain value transfer to self as wallet management", async ({
			page,
		}) => {
			const { credentials } = await connectWallet(page, tenant);

			const popup = await openActionPopup(page, "#send", credentials);
			await popup
				.getByRole("button", { name: tenant.ui.approveTx })
				.waitFor({ state: "visible", timeout: 30_000 });
			await popup.getByRole("button", { name: tenant.ui.approveTx }).click();
			await expectOutContains(page, "receipt:success: true");
			await expectInvariantIntact();
		});

		test("refuses wallet management only once the tenant explicitly opts out", async ({
			page,
		}) => {
			const { credentials } = await connectWallet(page, tenant);

			await withConfig(
				tenant,
				{ walletManagement: { enabled: false } },
				async () => {
					await expectRefusedBeforeApproval(
						page,
						"#send",
						"wallet-management-not-sponsored",
						credentials,
					);
				},
			);
		});

		test("falls back cleanly to the unsponsored path when sponsorship is switched off", async ({
			page,
		}) => {
			const { credentials } = await connectWallet(page, tenant);

			await withConfig(tenant, { enabled: false }, async () => {
				// Not an error: a refusal with its own reason, shown before approval.
				await expectRefusedBeforeApproval(
					page,
					"#send-erc20",
					"sponsorship-disabled",
					credentials,
				);
			});
		});
	});
}

// ── wallet management ─────────────────────────────────────────────────────────

/** Hashes of every mined operation from `address` that the sponsorship paymaster paid for. */
async function sponsoredOperationHashes(address: string): Promise<string[]> {
	const client = createPublicClient({
		transport: http(process.env.RPC_URL ?? ORIGINS.rpc),
	});
	const logs = await client.getLogs({
		address: ADDRESSES.entryPoint,
		event: getAbiItem({ abi: entryPoint09Abi, name: "UserOperationEvent" }),
		args: {
			sender: address as Address,
			paymaster: ADDRESSES.sponsorshipPaymaster as Address,
		},
		fromBlock: 0n,
		toBlock: "latest",
		strict: true,
	});
	return logs.map((log) => log.args.userOpHash.toLowerCase());
}

test.describe("wallet management — Stock Wallet", () => {
	const tenant = TENANTS.stock;

	// The case wallet management is sponsored for: a user adding a passkey on a new device holds no
	// native token and no way to obtain one. Nothing about the wallet is in the tenant's allowlist.
	// The test proves the tenant paid, not only that the owner changed: the operation names the
	// sponsorship paymaster, and its settlement is on the tenant's books.
	test("sponsors adding a passkey with nothing about the wallet allow-listed", async ({
		page,
	}) => {
		const { credentials, address } = await connectWallet(page, tenant);
		await waitForDeploymentSettlement(tenant, address);
		const sponsoredBefore = await sponsoredOperationHashes(address);
		expect((await readOnChainOwners(address)).owners).toHaveLength(1);

		const popup = await openManagePopup(page, credentials);
		await popup.getByTestId("manage-add-passkey").click();
		await expect(popup.getByTestId("manage-consent-fingerprint")).toBeVisible({
			timeout: 30_000,
		});
		await popup.getByTestId("manage-add-approve").click();
		await expect(popup.getByTestId("manage-flow-done")).toBeVisible({
			timeout: 90_000,
		});

		expect((await readOnChainOwners(address)).owners).toHaveLength(2);
		const added = (await sponsoredOperationHashes(address)).filter(
			(hash) => !sponsoredBefore.includes(hash),
		);
		expect(
			added,
			"the owner change was not paid by the sponsorship paymaster",
		).toHaveLength(1);
		const spend = await waitForSettlements(tenant, added);
		const settlement = spend.settlements.find(
			(entry) => entry.useropHash.toLowerCase() === added[0],
		);
		if (!settlement)
			throw new Error(`no settlement was recorded for ${added[0]}`);
		expect(settlement.success).toBe(true);
		await expectInvariantIntact();
	});
});

// ── accounting and operations ─────────────────────────────────────────────────

test.describe("accounting", () => {
	test("the invariant holds and the slack is unattributed rather than owed", async () => {
		await expectInvariantIntact();

		const claims =
			(await allPositions()).reduce(
				(sum, p) => sum + BigInt(p.balanceWei),
				0n,
			) + (await treasuryWei());
		const slack = (await depositWei()) - claims;

		// Slack is expected and safe — the overhead allowance is a deliberate over-charge — but it must
		// never be negative, and it must be small relative to the deposit.
		expect(slack).toBeGreaterThanOrEqual(0n);
		expect(slack).toBeLessThan((await depositWei()) / 100n);
	});

	test("a tenant can reconcile every charge against the chain", async ({
		page,
	}) => {
		// A charge of this test's own: creating the wallet is sponsored.
		const { address } = await connectWallet(page, TENANTS.stock);
		await waitForDeploymentSettlement(TENANTS.stock, address);
		const spend = await getSpend(TENANTS.stock, CHAIN_A);
		expect(spend.settlements.length).toBeGreaterThan(0);

		// Each row is a `Sponsored` event, so its components must sum to its total, and the totals
		// must sum the rows.
		for (const row of spend.settlements) {
			expect(BigInt(row.totalWei)).toBe(
				BigInt(row.gasCostWei) + BigInt(row.feeWei) + BigInt(row.overheadWei),
			);
		}
		const summed = spend.settlements.reduce(
			(sum, r) => sum + BigInt(r.totalWei),
			0n,
		);
		expect(BigInt(spend.totals.totalWei)).toBeGreaterThanOrEqual(summed);
	});

	test("every decision is recorded, refusals included", async ({ page }) => {
		// A refusal of this test's own, so it never depends on what ran before it.
		const { credentials } = await connectWallet(page, TENANTS.stock);
		const popup = await openActionPopup(page, "#send-unlisted", credentials);
		await expect(popup.getByTestId("sponsorship-refusal")).toBeVisible({
			timeout: 30_000,
		});
		await popup.getByRole("button", { name: "Close" }).click();

		// Across both tenants: which one the refusal tests ran against depends on the grep, and the
		// property under test — that refusals are recorded rule-by-rule — is not tenant-specific.
		const all: Array<{
			reason: string | null;
			ruleResults: Array<{ rule: string; passed: boolean }>;
		}> = [];
		for (const tenant of Object.values(TENANTS)) {
			const response = await fetch(
				`${WALLET_API}/v1/admin/sponsorship/decisions?outcome=refused&chainId=${CHAIN_A}`,
				{
					headers: { authorization: `Bearer ${tenant.adminKey}` },
				},
			);
			if (!response.ok) continue;
			all.push(
				...((await response.json()) as { decisions: typeof all }).decisions,
			);
		}

		expect(
			all.length,
			"the refusal above should have left a record",
		).toBeGreaterThan(0);
		// Rule-by-rule, so "why was this refused" is answerable without re-running anything.
		expect(all[0].ruleResults.some((r) => !r.passed)).toBe(true);
		expect(all.every((d) => d.reason !== null)).toBe(true);
	});
});

test.describe("tenant isolation", () => {
	test("a session from one tenant cannot obtain sponsorship from another", async ({
		page,
	}) => {
		const { address } = await connectWallet(page, TENANTS.stock);
		await page.goto(TENANTS.stock.walletUrl);
		const session = await page.evaluate(() =>
			localStorage.getItem("giano:session-token"),
		);
		expect(session).toBeTruthy();
		const ask = (token: string | null, origin: string) =>
			fetch(`${WALLET_API}/v1/paymaster`, {
				method: "POST",
				headers: {
					"content-type": "application/json",
					authorization: `Bearer ${token}`,
					origin,
				},
				body: JSON.stringify({
					jsonrpc: "2.0",
					id: 1,
					method: "pm_getPaymasterStubData",
					params: [
						{ sender: address, nonce: "0x0", callData: "0x" },
						ADDRESSES.entryPoint,
						"0x7a69",
						{},
					],
				}),
			});

		// The session is good on its own tenant's origin, so the refusals are about the tenant.
		expect((await ask(session, TENANTS.stock.walletUrl)).status).toBe(200);
		// A plain authentication failure that reveals nothing about whether the other tenant exists.
		for (const token of [session, "not-a-real-session"]) {
			const response = await ask(token, TENANTS.byo.walletUrl);
			expect(response.status).toBe(401);
			expect(await response.json()).toEqual({
				error: "unauthorized",
				message: "invalid or expired session",
			});
		}
	});

	test("one tenant's admin key cannot read another's position", async ({
		page,
	}) => {
		await waitForQuietPaymaster();
		const byoBefore = await getPosition(TENANTS.byo, CHAIN_A);
		const stockBefore = await getPosition(TENANTS.stock, CHAIN_A);
		const { address } = await connectWallet(page, TENANTS.stock);
		await waitForDeploymentSettlement(TENANTS.stock, address);
		const stock = await getPosition(TENANTS.stock, CHAIN_A);
		const byo = await getPosition(TENANTS.byo, CHAIN_A);
		// Different tenants, different on-chain tenant ids, therefore different balances after use.
		expect(stock).not.toEqual(byo);
		// What one tenant's user spent shows in that tenant's position, and not in the other's.
		expect(BigInt(stock.balanceWei)).toBeLessThan(
			BigInt(stockBefore.balanceWei),
		);
		expect(byo.balanceWei).toBe(byoBefore.balanceWei);
	});
});

test.describe("service availability", () => {
	test("reports sponsorship health on /readyz", async () => {
		const response = await fetch(`${WALLET_API}/readyz`);
		expect(response.ok).toBe(true);
		// A deployment that cannot sponsor must not report itself ready, so this being 'ok' is the
		// assertion that the signer is actually reachable.
		expect((await response.json()) as { sponsorship?: string }).toMatchObject({
			status: "ready",
			sponsorship: "ok",
		});
	});

	test("exports the invariant and per-tenant balance metrics", async () => {
		const response = await fetch(`${WALLET_API}/metrics`);
		const body = await response.text();
		for (const metric of [
			"giano_sponsorship_decisions_total",
			"giano_paymaster_invariant_breach",
			"giano_paymaster_invariant_slack_wei",
			"giano_tenant_available_wei",
		]) {
			expect(body, `${metric} is not exported`).toContain(metric);
		}
		// A breach is an insolvency and pages: it must be zero here — on EVERY chain, since
		// each chain has its own deposit and therefore its own invariant series (MC-102).
		expect(body).toMatch(/giano_paymaster_invariant_breach\{chain="31337"\} 0/);
		expect(body).not.toMatch(
			/giano_paymaster_invariant_breach\{chain="\d+"\} 1/,
		);
	});
});
