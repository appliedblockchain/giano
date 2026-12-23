/**
 * EIP-5792 batches (openspec change wallet-send-calls, specs `wallet-call-batches` and
 * `wallet-transaction-review`).
 *
 * An application sends several calls with `wallet_sendCalls`. The user reviews them on one
 * screen and approves once, with one passkey prompt. The wallet submits one user operation,
 * and the application reads its outcome with `wallet_getCallsStatus`.
 *
 * Each claim is asserted where the user or the application meets it:
 *   - both calls are described on the review screen, in order, under one approve control;
 *   - one passkey assertion is made, counted on the virtual authenticator;
 *   - the dApp sees status 200 and one receipt, read through the connector, not the chain;
 *   - a batch with one call no rule sponsors is refused whole, with no approve control;
 *   - a batch that hides a call to the wallet itself is refused before any consent screen;
 *   - the bring-your-own wallet lists every call of the same batch in its own rendering;
 *   - viem's `sendCalls` and `waitForCallsStatus` work against the provider unchanged.
 *
 * The calls are two demo ERC-20 calls for 0 tokens (`approve`, then `transfer`). Both tenants
 * sponsor that contract and publish a description for both functions at bring-up.
 */

import { expect, type Page, test } from "@playwright/test";
import {
	addVirtualAuthenticator,
	connectWallet,
	expectOutContains,
	openActionPopup,
	openWalletPopup,
	seedCredentials,
	TENANTS,
	type VirtualCredential,
} from "./helpers";

/** The unlisted contract the fixture uses as the spender and as the call no rule allows. */
const UNLISTED = "0x000000000000000000000000000000000000dEaD";
const short = (address: string) =>
	`${address.slice(0, 6)}…${address.slice(-4)}`;
/** "Let 0x0000…dEaD spend 0 <symbol>": the approval's intent, whatever case the address is shown in. */
const APPROVAL_INTENT = new RegExp(`^Let ${short(UNLISTED)} spend 0 `, "i");

/** Opens an action popup and counts the passkey assertions made in it. */
async function openCountingPopup(
	page: Page,
	trigger: string,
	credentials: VirtualCredential[],
): Promise<{ popup: Page; assertions: () => number }> {
	const popup = await openWalletPopup(page, trigger);
	const { cdp, authenticatorId } = await addVirtualAuthenticator(popup);
	let count = 0;
	cdp.on(
		"WebAuthn.credentialAsserted" as never,
		(() => {
			count += 1;
		}) as never,
	);
	await seedCredentials(cdp, authenticatorId, credentials);
	return { popup, assertions: () => count };
}

/** One `label: {json}` line the dApp fixture wrote to its output. */
async function readResult<T>(page: Page, label: string): Promise<T> {
	const out = (await page.getByTestId("out").textContent()) ?? "";
	const line = out.split("\n").find((entry) => entry.startsWith(`${label}: {`));
	if (!line) throw new Error(`no "${label}" line in the dApp output:\n${out}`);
	return JSON.parse(line.slice(label.length + 2)) as T;
}

type BatchResult = {
	id: string;
	status: number;
	atomic: boolean;
	receipts: number;
	receiptStatus: string | null;
	transactionHash: string | null;
};

const HASH = /^0x[0-9a-fA-F]{64}$/;

test.describe("stock wallet", () => {
	const tenant = TENANTS.stock;

	test("a sponsored two-call batch: both intents, one approval, one passkey assertion, status 200", async ({
		page,
	}) => {
		const { credentials, address } = await connectWallet(page, tenant);

		const { popup, assertions } = await openCountingPopup(
			page,
			"#send-batch",
			credentials,
		);
		await expect(popup.getByText(tenant.ui.txHeading)).toBeVisible();
		await expect(popup.getByTestId("batch-count")).toHaveText("2 calls");

		// Every call, numbered, in the order the application sent them.
		const calls = popup.getByTestId("batch-call");
		await expect(calls).toHaveCount(2);
		await expect(calls.nth(0)).toHaveAttribute("data-position", "1");
		await expect(calls.nth(0)).toContainText("Call 1");
		const first = calls.nth(0).getByTestId("tx-intent");
		await expect(first).toHaveAttribute("data-source", "mapping");
		await expect(first).toContainText(APPROVAL_INTENT);
		await expect(calls.nth(1)).toHaveAttribute("data-position", "2");
		await expect(calls.nth(1)).toContainText("Call 2");
		const second = calls.nth(1).getByTestId("tx-intent");
		await expect(second).toHaveAttribute("data-source", "mapping");
		await expect(second).toContainText(/^Send 0 /);
		await expect(second).toContainText(short(address));

		// Both calls are explained: no warning, no raw data.
		await expect(popup.getByTestId("batch-unknown")).toHaveCount(0);
		await expect(popup.getByTestId("tx-unknown")).toHaveCount(0);
		await expect(popup.getByTestId("tx-raw")).toHaveCount(0);
		// No call carries value, so there is no total to show.
		await expect(popup.getByTestId("batch-total-value")).toHaveCount(0);

		// One sponsorship status for the whole batch, and one approve control.
		const covered = popup.getByTestId("sponsorship-covered");
		await expect(covered).toHaveCount(1);
		await expect(covered).toContainText("these calls");
		const approve = popup.getByRole("button", { name: tenant.ui.approveTx });
		await expect(approve).toHaveCount(1);
		expect(assertions()).toBe(0);
		await approve.click();

		// The dApp reads the outcome through wallet_getCallsStatus.
		await expectOutContains(page, "batch:status: 200");
		const result = await readResult<BatchResult>(page, "batch:result");
		expect(result.id).toMatch(HASH);
		expect(result).toMatchObject({
			status: 200,
			atomic: true,
			receipts: 1,
			receiptStatus: "0x1",
		});
		expect(result.transactionHash).toMatch(HASH);

		// One user operation, so one signature: the passkey was asked for once.
		expect(assertions()).toBe(1);
	});

	test("a batch of one call looks like a single transaction, and lands", async ({
		page,
	}) => {
		const { credentials, address } = await connectWallet(page, tenant);

		const popup = await openActionPopup(
			page,
			"#send-batch-single",
			credentials,
		);
		await expect(popup.getByText(tenant.ui.txHeading)).toBeVisible();

		// The single-transaction screen: one intent, no numbering, no batch wording.
		const intent = popup.getByTestId("tx-intent");
		await expect(intent).toHaveCount(1);
		await expect(intent).toContainText(/^Send 0 /);
		await expect(intent).toContainText(short(address));
		await expect(popup.getByTestId("batch-count")).toHaveCount(0);
		await expect(popup.getByTestId("batch-call")).toHaveCount(0);
		await expect(popup.getByTestId("batch-atomic")).toHaveCount(0);
		await expect(popup.getByTestId("sponsorship-covered")).toContainText(
			"this transaction",
		);

		await popup.getByRole("button", { name: tenant.ui.approveTx }).click();
		await expectOutContains(page, "batch-single:status: 200");
	});

	test("a batch with one call no rule sponsors is refused whole: the refusal, the unexplained call, no approve control", async ({
		page,
	}) => {
		const { credentials } = await connectWallet(page, tenant);

		// Registered on the context before the popup opens: the refusal is logged once, and a fast
		// response can log it before a listener attached to the popup itself exists.
		const popupLogs: string[] = [];
		page
			.context()
			.on("console", (message) =>
				popupLogs.push(`${message.type()}: ${message.text()}`),
			);
		const { popup, assertions } = await openCountingPopup(
			page,
			"#send-batch-unlisted",
			credentials,
		);

		// One refusal for the batch, in batch wording, naming who can act.
		const refusal = popup.getByTestId("sponsorship-refusal");
		await refusal.waitFor({ state: "visible", timeout: 30_000 });
		await expect(refusal).toHaveCount(1);
		await expect(refusal).toHaveAttribute(
			"data-reason",
			"contract-not-allowed",
		);
		await expect(refusal).toContainText("these calls");
		await expect(refusal).not.toContainText("this transaction");
		await expect(
			popup.getByTestId("sponsorship-refusal-action"),
		).not.toBeEmpty();
		await expect(popup.getByTestId("sponsorship-covered")).toHaveCount(0);

		// The call the wallet cannot explain is named above the calls, and its raw data is shown.
		const warning = popup.getByTestId("batch-unknown");
		await expect(warning).toBeVisible();
		await expect(warning).toHaveAttribute("data-calls", "2");
		await expect(warning).toContainText("Call 2 cannot be explained");
		const calls = popup.getByTestId("batch-call");
		await expect(calls).toHaveCount(2);
		await expect(calls.nth(0)).toHaveAttribute("data-kind", "described");
		await expect(calls.nth(0).getByTestId("tx-intent")).toContainText(
			/^Send 0 /,
		);
		await expect(calls.nth(1)).toHaveAttribute("data-kind", "unknown");
		await expect(calls.nth(1).getByTestId("tx-raw")).toHaveText("0xa9059cbb");
		await expect(calls.nth(1).getByTestId("tx-intent")).toHaveCount(0);

		// No approve control at all, and no passkey prompt.
		await expect(
			popup.getByRole("button", { name: tenant.ui.approveTx }),
		).toHaveCount(0);
		expect(assertions()).toBe(0);

		// The reason reached the console, not only the screen.
		expect(popupLogs.join("\n")).toContain("contract-not-allowed");

		await popup.getByRole("button", { name: "Close" }).click();
		await expectOutContains(page, "batch-unlisted:error: rpc:4001");
		await expect(page.getByTestId("out")).not.toContainText(
			"batch-unlisted:id",
		);
	});

	test("a batch that hides a call to the wallet itself is refused before any consent screen", async ({
		page,
	}) => {
		// Records every consent screen any page of this context shows, including a popup that has
		// closed by the time the test looks.
		const consents: string[] = [];
		await page
			.context()
			.exposeBinding("gianoE2eConsentShown", (_source, what: string) => {
				consents.push(what);
			});
		await page.context().addInitScript(() => {
			const report = (
				window as unknown as { gianoE2eConsentShown: (what: string) => void }
			).gianoE2eConsentShown;
			const seen = new Set<string>();
			const scan = () => {
				for (const id of ["consent-chain", "batch-call", "tx-intent"]) {
					if (!seen.has(id) && document.querySelector(`[data-testid=${id}]`)) {
						seen.add(id);
						report(id);
					}
				}
			};
			new MutationObserver(scan).observe(document, {
				childList: true,
				subtree: true,
			});
		});

		const { credentials } = await connectWallet(page, tenant);
		// The connect consent names its chain too: start counting after it.
		consents.length = 0;

		// The observer works: an ordinary batch's consent screen is recorded.
		const control = await openActionPopup(page, "#send-batch", credentials);
		await expect(control.getByTestId("batch-count")).toBeVisible();
		await control.getByRole("button", { name: tenant.ui.rejectTx }).click();
		await expectOutContains(page, "batch:error: rpc:4001");
		expect(consents).toContain("consent-chain");
		consents.length = 0;

		// No authenticator is attached to this popup: the refusal needs no passkey.
		const [popup] = await Promise.all([
			page.waitForEvent("popup"),
			page.click("#send-batch-self-call"),
		]);
		await expectOutContains(page, "batch-self-call:error: rpc:4100");
		await expect.poll(() => popup.isClosed(), { timeout: 15_000 }).toBe(true);
		expect(consents).toEqual([]);
		await expect(page.getByTestId("out")).not.toContainText(
			"batch-self-call:id",
		);
	});

	test("viem's sendCalls and waitForCallsStatus work against the provider unchanged", async ({
		page,
	}) => {
		const { credentials } = await connectWallet(page, tenant);

		const popup = await openActionPopup(page, "#send-batch-viem", credentials);
		await expect(popup.getByTestId("batch-count")).toHaveText("2 calls");
		await expect(popup.getByTestId("batch-call")).toHaveCount(2);
		await popup.getByRole("button", { name: tenant.ui.approveTx }).click();

		await expectOutContains(page, "viem:status: success");
		const result = await readResult<{
			id: string;
			status: string;
			statusCode: number;
			atomic: boolean;
			receipts: number;
			receiptStatus: string | null;
		}>(page, "viem:result");
		expect(result.id).toMatch(HASH);
		expect(result).toMatchObject({
			status: "success",
			statusCode: 200,
			atomic: true,
			receipts: 1,
			receiptStatus: "success",
		});
	});
});

test.describe("bring-your-own wallet", () => {
	const tenant = TENANTS.byo;

	test("lists both calls of a batch, each with its own intent, under one confirmation", async ({
		page,
	}) => {
		const { credentials, address } = await connectWallet(page, tenant);

		const popup = await openActionPopup(page, "#send-batch", credentials);
		await expect(popup.getByTestId("byo-tx")).toHaveText(tenant.ui.txHeading);
		await expect(popup.getByTestId("byo-tx-count")).toHaveAttribute(
			"data-count",
			"2",
		);

		const first = popup.getByTestId("byo-tx-intent-1");
		await expect(first).toHaveAttribute("data-source", "mapping");
		await expect(first).toContainText(APPROVAL_INTENT);
		const second = popup.getByTestId("byo-tx-intent-2");
		await expect(second).toHaveAttribute("data-source", "mapping");
		await expect(second).toContainText(/^Send 0 /);
		await expect(second).toContainText(short(address));
		// Each intent sits inside its own step.
		await expect(
			popup.getByTestId("byo-tx-call-1").getByTestId("byo-tx-intent-1"),
		).toBeVisible();
		await expect(
			popup.getByTestId("byo-tx-call-2").getByTestId("byo-tx-intent-2"),
		).toBeVisible();
		await expect(popup.getByTestId("byo-batch-unknown")).toHaveCount(0);

		await expect(popup.getByTestId("byo-sponsorship-covered")).toContainText(
			"all of these steps",
		);
		const confirm = popup.getByRole("button", { name: tenant.ui.approveTx });
		await expect(confirm).toHaveCount(1);
		await confirm.click();

		await expectOutContains(page, "batch:status: 200");
	});
});
