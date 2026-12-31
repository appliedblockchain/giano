/**
 * The BYO wallet's consent view (e2e/wallet-byo/src/views.ts), rendered on its own in a real
 * browser with hand-made requests. The flows in byo-wallet.spec.ts only reach the requests an
 * application can make through the kit's host; this file also gives the view what the host never
 * would, because the view's last line of defence is to fail closed: a kind, a method or a shape it
 * has no screen for gets no approve control, and nothing it cannot read is printed as "undefined".
 */

import path from "node:path";
import { fileURLToPath } from "node:url";
import { expect, type Page, test } from "@playwright/test";
import * as esbuild from "esbuild";

const VIEWS = path.join(
	path.dirname(fileURLToPath(import.meta.url)),
	"../wallet-byo/src/views.ts",
);

const ACCOUNT = "0x1111111111111111111111111111111111111111";
const TOKEN = "0x2222222222222222222222222222222222222222";
const OTHER_TOKEN = "0x3333333333333333333333333333333333333333";
const PAYMASTER = "0x5555555555555555555555555555555555555555";
const FACTORY = "0x6666666666666666666666666666666666666666";

let bundle: string;
test.beforeAll(async () => {
	const built = await esbuild.build({
		entryPoints: [VIEWS],
		bundle: true,
		format: "iife",
		globalName: "byoViews",
		platform: "browser",
		target: "es2022",
		write: false,
	});
	bundle = built.outputFiles[0]?.text ?? "";
});

/** What a test says about the request; the page fills in the rest (functions cannot be passed). */
type Request = {
	kind: string;
	method: string;
	params?: unknown;
	calls?: { to?: string; value: string; data: string }[];
	operation?: {
		maxCostWei: bigint;
		payer: "account" | "paymaster";
		paymaster?: string;
		factory?: string;
	};
	chainId?: number;
	dappOrigin?: string;
};

type Described = Record<string, unknown>;

declare global {
	interface Window {
		byoViews: {
			render: (
				root: HTMLElement,
				pending: unknown,
				busy: boolean,
				preflight?: unknown,
				descriptions?: unknown,
			) => void;
		};
		decisions: string[];
	}
}

/** Renders one request, as main.ts would once the pre-flight and the descriptions have settled. */
async function show(
	page: Page,
	request: Request,
	descriptions: Described[] | null = null,
): Promise<void> {
	await page.setContent('<main id="view"></main>');
	await page.addScriptTag({ content: bundle });
	await page.evaluate(
		({ request, descriptions, account }) => {
			window.decisions = [];
			const root = document.getElementById("view") as HTMLElement;
			window.byoViews.render(
				root,
				{
					dappOrigin: "http://app.test",
					chainId: 31337,
					chainName: "Devnet A",
					...request,
					runtime: {
						nativeCurrency: { symbol: "ETH", decimals: 18 },
						provider: { getSmartAccount: () => ({ address: account }) },
					},
					approve: () => window.decisions.push("approve"),
					reject: () => window.decisions.push("reject"),
					sessionEnded: () => window.decisions.push("session-ended"),
				},
				false,
				{ state: "not-applicable" },
				descriptions,
			);
		},
		{ request, descriptions, account: ACCOUNT },
	);
}

/** No approve control of any screen, and the one way out declines. */
async function expectFailsClosed(page: Page): Promise<void> {
	await expect(page.getByTestId("byo-unsupported")).toHaveText(
		"This wallet cannot show this request",
	);
	for (const id of [
		"byo-sign",
		"byo-confirm",
		"byo-connect",
		"byo-invite-approve",
	])
		await expect(page.getByTestId(id)).toHaveCount(0);
	await expect(page.locator("button")).toHaveCount(1);
	await page.getByRole("button", { name: "Decline" }).click();
	expect(await page.evaluate(() => window.decisions)).toEqual(["reject"]);
}

const expectNeverUndefined = async (page: Page) =>
	expect(page.locator("#view")).not.toContainText("undefined");

const execute = (to: string, data: string) => ({ to, value: "0x0", data });

const unknownCall = (to: string, data: string): Described => ({
	kind: "unknown",
	reason: "no-mapping",
	contract: to,
	selector: data.slice(0, 10),
	raw: { to, value: "0x0", data },
	warnings: [],
});

const transfer = (overrides: Described = {}): Described => ({
	kind: "described",
	intent: "Send 10.5 USDC to 0x4444…4444",
	source: "mapping",
	contract: TOKEN,
	functionSignature: "transfer(address,uint256)",
	selector: "0xa9059cbb",
	raw: { to: TOKEN, value: "0x0", data: "0xa9059cbb" },
	warnings: [],
	fields: [
		{
			label: "Amount",
			value: "10.5 USDC",
			kind: "token-amount",
			address: TOKEN,
		},
		{
			label: "Recipient",
			value: "0x4444…4444",
			kind: "address",
			address: "0x4444444444444444444444444444444444444444",
		},
	],
	...overrides,
});

test.describe("a user operation to sign", () => {
	const operation = {
		maxCostWei: 1_050_000_000_000_000n,
		payer: "account",
	} as const;

	test("shows the decoded calls and the fee the wallet can be charged", async ({
		page,
	}) => {
		const calls = [execute(TOKEN, "0x12345678")];
		await show(
			page,
			{
				kind: "sign",
				method: "eth_signUserOperation",
				params: [{}],
				calls,
				operation,
			},
			[unknownCall(TOKEN, "0x12345678")],
		);
		await expect(page.getByTestId("byo-sign-userop")).toBeVisible();
		await expect(page.getByTestId("byo-userop-warning")).toContainText(
			"the call below",
		);
		const fee = page.getByTestId("byo-userop-fee");
		await expect(fee).toHaveAttribute("data-payer", "account");
		await expect(fee).toContainText(
			"up to 0.00105 ETH, taken from your wallet",
		);
		const raw = page.getByTestId("byo-tx-raw");
		await expect(raw).toContainText(`to:    ${TOKEN}`);
		await expect(raw).toContainText("data:  0x12345678");
		await expectNeverUndefined(page);
		await page.getByTestId("byo-sign").click();
		expect(await page.evaluate(() => window.decisions)).toEqual(["approve"]);
	});

	test("names the paymaster that pays, and the factory that creates the wallet", async ({
		page,
	}) => {
		await show(
			page,
			{
				kind: "sign",
				method: "eth_signUserOperation",
				params: [{}],
				calls: [execute(TOKEN, "0xa9059cbb")],
				operation: {
					maxCostWei: 2_000_000_000_000_000n,
					payer: "paymaster",
					paymaster: PAYMASTER,
					factory: FACTORY,
				},
			},
			[transfer()],
		);
		const fee = page.getByTestId("byo-userop-fee");
		await expect(fee).toHaveAttribute("data-payer", "paymaster");
		await expect(fee).toContainText(`up to 0.002 ETH, paid by ${PAYMASTER}`);
		await expect(page.getByTestId("byo-userop-factory")).toContainText(FACTORY);
		await expect(page.getByTestId("byo-tx-intent")).toHaveText(
			"Send 10.5 USDC to 0x4444…4444",
		);
	});

	test("offers no Sign until every call has been described", async ({
		page,
	}) => {
		await show(page, {
			kind: "sign",
			method: "eth_signUserOperation",
			params: [{}],
			calls: [execute(TOKEN, "0x12345678")],
			operation,
		});
		await expect(page.getByTestId("byo-tx-describing")).toBeVisible();
		await expect(page.getByTestId("byo-sign")).toHaveCount(0);
		await expect(page.getByRole("button", { name: "Decline" })).toBeVisible();
	});

	test("says that an operation with no calls can still cost the fee", async ({
		page,
	}) => {
		await show(
			page,
			{
				kind: "sign",
				method: "eth_signUserOperation",
				params: [{}],
				calls: [],
				operation,
			},
			[],
		);
		await expect(page.getByTestId("byo-userop-no-calls")).toContainText(
			"makes no calls. It can still cost your wallet up to the network fee above",
		);
		await expect(page.getByTestId("byo-userop-fee")).toContainText(
			"0.00105 ETH",
		);
		await expect(page.getByTestId("byo-sign")).toBeVisible();
		await expectNeverUndefined(page);
	});

	test("fails closed without its calls or its fee", async ({ page }) => {
		await show(page, {
			kind: "sign",
			method: "eth_signUserOperation",
			params: [{ callData: "0x" }],
		});
		await expectFailsClosed(page);
		await show(page, {
			kind: "sign",
			method: "eth_signUserOperation",
			params: [{ callData: "0x" }],
			calls: [],
		});
		await expectFailsClosed(page);
	});
});

test.describe("a token amount", () => {
	const tx = {
		kind: "transaction",
		method: "eth_sendTransaction",
		params: [{}],
	};

	test("is the amount, then the token's address, never the address in its place", async ({
		page,
	}) => {
		await show(page, { ...tx, calls: [execute(TOKEN, "0xa9059cbb")] }, [
			transfer(),
		]);
		await expect(page.locator('.field[data-kind="token-amount"]')).toHaveText(
			"Amount: 10.5 USDC (token 0x2222…2222)",
		);
		// An address field is still shown in full.
		await expect(page.locator('.field[data-kind="address"]')).toHaveText(
			"Recipient: 0x4444444444444444444444444444444444444444",
		);
		// The token is the contract the app's mapping describes: no more to say.
		await expect(page.getByTestId("byo-tx-token-note")).toHaveCount(0);
	});

	test("comes with a note when nobody vouched for the token contract", async ({
		page,
	}) => {
		const viaRouter = transfer({
			fields: [
				{
					label: "Amount",
					value: "10.5 USDC",
					kind: "token-amount",
					address: OTHER_TOKEN,
				},
			],
		});
		await show(page, { ...tx, calls: [execute(TOKEN, "0xa9059cbb")] }, [
			viaRouter,
		]);
		await expect(page.getByTestId("byo-tx-token-note")).toContainText(
			"what the token contract calls itself",
		);
		await show(page, { ...tx, calls: [execute(TOKEN, "0xa9059cbb")] }, [
			transfer({ source: "generic" }),
		]);
		await expect(page.getByTestId("byo-tx-token-note")).toBeVisible();
		await expect(page.getByTestId("byo-tx-generic")).toBeVisible();
	});

	test("that could not be resolved is shown once, as the kit wrote it", async ({
		page,
	}) => {
		const unresolved = transfer({
			fields: [
				{
					label: "Amount",
					value: "10500000 (token 0x2222…2222)",
					kind: "token-amount",
					address: TOKEN,
				},
			],
		});
		await show(page, { ...tx, calls: [execute(TOKEN, "0xa9059cbb")] }, [
			unresolved,
		]);
		await expect(page.locator('.field[data-kind="token-amount"]')).toHaveText(
			"Amount: 10500000 (token 0x2222…2222)",
		);
	});
});

test.describe("typed data", () => {
	const typed = (overrides: Record<string, unknown> = {}) => ({
		domain: { name: "E2E", version: "1", chainId: 31337 },
		types: { Greeting: [{ name: "text", type: "string" }] },
		primaryType: "Greeting",
		message: { text: "hello giano" },
		...overrides,
	});
	const sign = (typedData: unknown): Request => ({
		kind: "sign",
		method: "eth_signTypedData_v4",
		params: [ACCOUNT, typedData],
	});

	test("shows only what the signature covers", async ({ page }) => {
		await show(page, sign(JSON.stringify({ ...typed(), notSigned: "decoy" })));
		const payload = page.getByTestId("byo-sign-payload");
		await expect(payload).toContainText("hello giano");
		await expect(payload).not.toContainText("decoy");
		await expect(page.getByTestId("byo-chain-mismatch-warning")).toHaveCount(0);
		await expect(page.getByTestId("byo-permit-warning")).toHaveCount(0);
		await expect(page.getByTestId("byo-sign")).toBeVisible();
	});

	test("sent as an object with BigInts is shown in full, with its chain mismatch", async ({
		page,
	}) => {
		await show(
			page,
			sign({
				domain: { name: "E2E", version: "1", chainId: 1n },
				types: { Permit: [{ name: "value", type: "uint256" }] },
				primaryType: "Permit",
				message: { value: 123456789012345678901234567890n },
			}),
		);
		await expect(page.getByTestId("byo-sign-payload")).toContainText(
			'"123456789012345678901234567890"',
		);
		await expect(page.getByTestId("byo-chain-mismatch-warning")).toContainText(
			"for chain 1, but you are on Devnet A (chain 31337)",
		);
		await expect(page.getByTestId("byo-permit-warning")).toBeVisible();
		await expect(page.getByTestId("byo-sign")).toBeVisible();
		await expectNeverUndefined(page);
	});

	test("with hidden characters says so and writes them out", async ({
		page,
	}) => {
		await show(page, sign(typed({ message: { text: "pay\u202eeno on" } })));
		await expect(
			page.getByTestId("byo-hidden-character-warning"),
		).toBeVisible();
		await expect(page.getByTestId("byo-sign-payload")).toContainText(
			"\\u{202e}",
		);
	});

	for (const [name, typedData] of [
		["a string that is not JSON", "{not json"],
		[
			"no declared primary type",
			JSON.stringify(typed({ primaryType: "Other" })),
		],
		[
			"an object where the type says string",
			typed({ message: { text: { a: 1 } } }),
		],
		["nothing", undefined],
	] as const)
		test(`with ${name} fails closed`, async ({ page }) => {
			await show(page, sign(typedData));
			await expectFailsClosed(page);
		});
});

test.describe("a message", () => {
	test("is shown decoded", async ({ page }) => {
		await show(page, {
			kind: "sign",
			method: "personal_sign",
			params: ["0x6769616e6f20653265", ACCOUNT],
		});
		await expect(page.getByTestId("byo-sign-payload")).toHaveText("giano e2e");
		await expect(page.getByTestId("byo-raw-hex-warning")).toHaveCount(0);
		await expect(page.getByTestId("byo-sign")).toBeVisible();
	});

	test("that signs in to another site says which", async ({ page }) => {
		const message = [
			"evil.test wants you to sign in with your Ethereum account:",
			ACCOUNT,
			"",
			"Sign in",
			"",
			"URI: https://evil.test",
			"Version: 1",
			"Chain ID: 31337",
			"Nonce: 12345678",
			"Issued At: 2026-01-01T00:00:00Z",
		].join("\n");
		await show(page, {
			kind: "sign",
			method: "personal_sign",
			params: [message, ACCOUNT],
			dappOrigin: "https://app.test",
		});
		await expect(page.getByTestId("byo-sign-in-domain-warning")).toContainText(
			"evil.test",
		);
	});

	for (const raw of [undefined, 42, { text: "hi" }])
		test(`that is ${JSON.stringify(raw) ?? "missing"} fails closed`, async ({
			page,
		}) => {
			await show(page, {
				kind: "sign",
				method: "personal_sign",
				params: [raw, ACCOUNT],
			});
			await expectFailsClosed(page);
		});
});

test.describe("an authenticated read", () => {
	test("shows the contract, the data and the block", async ({ page }) => {
		await show(page, {
			kind: "sign",
			method: "signed_eth_call",
			params: [{ to: TOKEN, data: "0x70a08231" }],
		});
		await expect(page.getByTestId("byo-sign-read")).toBeVisible();
		const payload = page.getByTestId("byo-sign-payload");
		await expect(payload).toContainText(`contract: ${TOKEN}`);
		await expect(payload).toContainText("data:     0x70a08231");
		await expect(payload).toContainText("block:    latest");
		await expectNeverUndefined(page);
		await show(page, {
			kind: "sign",
			method: "signed_eth_call",
			params: [{ to: TOKEN, data: "0x70a08231" }, "0x10"],
		});
		await expect(page.getByTestId("byo-sign-payload")).toContainText(
			"block:    0x10",
		);
	});

	test("that names no contract fails closed", async ({ page }) => {
		await show(page, {
			kind: "sign",
			method: "signed_eth_call",
			params: ["latest"],
		});
		await expectFailsClosed(page);
	});
});

test.describe("a member invite", () => {
	test("names the member and what the link does, under an Invite button", async ({
		page,
	}) => {
		await show(page, {
			kind: "invite",
			method: "giano_inviteMember",
			params: { label: "Ada (finance)" },
		});
		await expect(page.getByTestId("byo-invite")).toHaveText("Invite a member");
		await expect(page.getByTestId("byo-invite-label")).toHaveText(
			"Member: Ada (finance)",
		);
		await expect(page.getByTestId("byo-invite-explanation")).toContainText(
			"The app gets a link",
		);
		await expect(page.getByTestId("byo-sign")).toHaveCount(0);
		await expectNeverUndefined(page);
		await page.getByRole("button", { name: "Invite", exact: true }).click();
		expect(await page.evaluate(() => window.decisions)).toEqual(["approve"]);
	});

	test("without a label fails closed", async ({ page }) => {
		await show(page, {
			kind: "invite",
			method: "giano_inviteMember",
			params: undefined,
		});
		await expectFailsClosed(page);
	});
});

test.describe("a request this view has no screen for", () => {
	for (const request of [
		{ kind: "sign", method: "eth_signTransaction", params: [{ to: TOKEN }] },
		{ kind: "sign", method: "wallet_grantPermissions", params: undefined },
		{ kind: "sign", method: "giano_inviteMember", params: { label: "x" } },
		{ kind: "created", method: "eth_requestAccounts", params: {} },
		{ kind: "account-mismatch", method: "eth_requestAccounts", params: {} },
		{ kind: "pending-members", method: "giano_reviewPendingMembers" },
		{ kind: "manage", method: "giano_openWalletManagement" },
		{ kind: "a-kind-from-a-later-kit", method: "giano_somethingNew" },
	] satisfies Request[])
		test(`${request.kind} / ${request.method} fails closed`, async ({
			page,
		}) => {
			await show(page, request);
			await expectFailsClosed(page);
			await expectNeverUndefined(page);
		});
});
