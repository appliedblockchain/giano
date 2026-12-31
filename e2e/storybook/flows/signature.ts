import { expect, type Page } from "@playwright/test";
import { encodeFunctionData, erc20Abi, stringToHex } from "viem";
import devnet from "../../devnet/addresses.json" with { type: "json" };
import { CHAINS } from "../../origins.mjs";
import { connectWallet, type VirtualCredential } from "../../tests/helpers";
import { defineLane } from "../lane";
import { reject, requestFromApp, SOMEONE_ELSE, tenant } from "../steps";

/** A Sign-In with Ethereum message (EIP-4361) for the fixture dApp, or for another site. */
const signInMessage = (account: string, domain: string) =>
	[
		`${domain} wants you to sign in with your Ethereum account:`,
		account,
		"",
		"Sign in to Example to continue",
		"",
		`URI: ${new URL(tenant.dappUrl).origin}/login`,
		"Version: 1",
		`Chain ID: ${CHAINS.a.chainId}`,
		"Nonce: 32891756abcdef",
		`Issued At: ${new Date().toISOString()}`,
	].join("\n");

const typedData = (
	primaryType: string,
	fields: [name: string, type: string][],
	message: Record<string, unknown>,
	chainId = CHAINS.a.chainId,
) =>
	JSON.stringify({
		domain: { name: "Example", version: "1", chainId },
		types: { [primaryType]: fields.map(([name, type]) => ({ name, type })) },
		primaryType,
		message,
	});

const order = (item: string, chainId?: number) =>
	typedData(
		"Order",
		[
			["item", "string"],
			["quantity", "uint256"],
		],
		{ item, quantity: "2" },
		chainId,
	);

/** Asks for a signature and waits until the screen can be used. */
async function ask(
	app: Page,
	credentials: VirtualCredential[],
	method: string,
	params: unknown[],
) {
	const popup = await requestFromApp(app, credentials, method, params);
	await expect(
		popup.getByRole("button", { name: tenant.ui.sign, exact: true }),
	).toBeVisible();
	return popup;
}

const app = {
	title: "The app asks for a signature",
	description: "Nothing is sent to the chain: the app gets a signature.",
	app: true,
} as const;
const back = {
	title: "Back to the app",
	description:
		"The popup closes. The app has the signature, or knows that the user refused.",
	app: true,
} as const;

export const signature = defineLane({
	id: "signature",
	title: "Sign a message",
	summary:
		"The app asks the user to sign something, for example to sign in to it. The user reads it, then signs with a passkey.",
	screens: {
		app,
		message: {
			title: "Sign a message",
			description: "The message as the app wrote it.",
		},
		"typed-data": {
			title: "Sign typed data",
			description:
				"A message with named fields. The screen shows only what the signature covers.",
		},
		"sign-in": {
			title: "Sign in to the app",
			description:
				"A standard sign-in message that matches the app, the account and the network. The screen shows its one sentence, with the full message under Show details.",
		},
		operation: {
			title: "Sign user operation",
			description:
				"The app prepares a transaction and sends it itself. The screen describes every call that the signature allows.",
		},
		read: {
			title: "Authorise contract read",
			description:
				"The app reads private data from a contract. The signature proves whose data it is.",
		},
		blocked: {
			title: "Request blocked",
			description:
				"An app asked for a signature that would change the account's own settings, such as its passkeys.",
			unreachable:
				"The wallet refuses such a request before it shows any screen. This one is a second layer.",
		},
		prompt: {
			title: "Passkey prompt",
			description:
				"The browser asks for the passkey in its own window, and the popup says what to do.",
		},
		back,
	},
	arrows: [
		["app", "message", "a message"],
		["app", "typed-data", "typed data"],
		["app", "sign-in", "a sign-in"],
		["app", "operation", "an operation"],
		["app", "read", "a private read"],
		["app", "blocked", "changes the account"],
		["message", "prompt", "Sign"],
		["typed-data", "prompt", "Sign"],
		["sign-in", "prompt", "Sign"],
		["operation", "prompt", "Sign"],
		["read", "prompt", "Sign"],
		["prompt", "back", "signed"],
	],
	scenarios: [
		{
			name: "messages, typed data and a sign-in",
			run: async ({ page, shot }) => {
				const { credentials, address } = await connectWallet(page, tenant);

				const message = await ask(page, credentials, "personal_sign", [
					stringToHex("I accept the terms of Example, version 3."),
					address,
				]);
				await shot("message", message);
				await reject(message);

				const typed = await ask(page, credentials, "eth_signTypedData_v4", [
					address,
					order("Coffee"),
				]);
				await shot("typed-data", typed);
				await reject(typed);

				const signIn = await ask(page, credentials, "personal_sign", [
					stringToHex(signInMessage(address, new URL(tenant.dappUrl).host)),
					address,
				]);
				await expect(signIn.getByTestId("sign-in-statement")).toBeVisible();
				await shot("sign-in", signIn);
			},
		},
		{
			name: "an operation the app sends itself, and a private read",
			run: async ({ page, shot }) => {
				const { credentials, address } = await connectWallet(page, tenant);
				const transfer = encodeFunctionData({
					abi: erc20Abi,
					functionName: "transfer",
					args: [SOMEONE_ELSE, 0n],
				});
				// Preparing needs the wallet too, in a popup that closes by itself.
				const [preparing, operation] = await Promise.all([
					page.waitForEvent("popup"),
					page.evaluate(
						([to, data]) =>
							window.giano.provider.request({
								method: "eth_prepareUserOperation",
								params: [[{ to, value: "0x0", data }], {}],
							} as never),
						[devnet.testErc20, transfer],
					),
				]);
				await expect.poll(() => preparing.isClosed()).toBe(true);
				const review = await ask(page, credentials, "eth_signUserOperation", [
					operation,
				]);
				await expect(review.getByTestId("userop-call")).toBeVisible();
				await shot("operation", review);
				await reject(review);

				const read = await ask(page, credentials, "signed_eth_call", [
					{
						to: devnet.testErc20,
						data: encodeFunctionData({
							abi: erc20Abi,
							functionName: "balanceOf",
							args: [address as `0x${string}`],
						}),
					},
				]);
				await shot("read", read);
			},
		},
		{
			name: "the passkey prompt",
			run: async ({ page, shot }) => {
				const { credentials, address } = await connectWallet(page, tenant);
				const popup = await ask(page, credentials, "personal_sign", [
					stringToHex("I accept the terms of Example, version 3."),
					address,
				]);
				// The answer to the prompt is held back: the virtual authenticator gives it at once.
				await popup.evaluate(() => {
					navigator.credentials.get = () => new Promise(() => {});
				});
				await popup
					.getByRole("button", { name: tenant.ui.sign, exact: true })
					.click();
				await expect(popup.locator(".status")).toContainText("passkey prompt");
				await shot("prompt", popup);
			},
		},
	],
});

export const signatureWarnings = defineLane({
	id: "signature-warnings",
	title: "Signature warnings",
	summary:
		"Some requests are unusual, or can harm the user. The screen says why, and the user decides.",
	screens: {
		app,
		"other-site": {
			title: "A sign-in for another site",
			description:
				"The message signs the user in to a site that is not the one asking. The same warning exists for another account and another network.",
		},
		permit: {
			title: "Permission to move tokens",
			description:
				"The signature alone lets someone else move the user's tokens, with no transaction to approve later.",
		},
		"other-network": {
			title: "Data for another network",
			description:
				"The data names another network than the one the app is connected to.",
		},
		"hidden-characters": {
			title: "Hidden characters",
			description:
				"The data holds characters that cannot be seen or that change the order of the text. The screen shows them as codes.",
		},
		bytes: {
			title: "A message that is not text",
			description:
				"The message cannot be shown safely as text, so the screen shows its exact bytes.",
		},
		unreadable: {
			title: "Data that cannot be shown",
			description:
				"The typed data is malformed. The user cannot sign it, because the wallet cannot show what they would sign.",
		},
		back,
	},
	arrows: [
		["app", "other-site", "another site"],
		["app", "permit", "token permission"],
		["app", "other-network", "another network"],
		["app", "hidden-characters", "hidden characters"],
		["app", "bytes", "not text"],
		["app", "unreadable", "malformed"],
		["other-site", "back", "Sign or Reject"],
		["permit", "back", "Sign or Reject"],
		["other-network", "back", "Sign or Reject"],
		["hidden-characters", "back", "Sign or Reject"],
		["bytes", "back", "Sign or Reject"],
		["unreadable", "back", "Reject"],
	],
	scenarios: [
		{
			name: "messages with a warning",
			run: async ({ page, shot }) => {
				const { credentials, address } = await connectWallet(page, tenant);
				const signIn = await ask(page, credentials, "personal_sign", [
					stringToHex(signInMessage(address, "app.example.com")),
					address,
				]);
				await expect(
					signIn.getByTestId("sign-in-domain-warning"),
				).toBeVisible();
				await shot("other-site", signIn);
				await reject(signIn);

				const bytes = await ask(page, credentials, "personal_sign", [
					"0xff00a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e",
					address,
				]);
				await expect(bytes.getByTestId("raw-hex-warning")).toBeVisible();
				await shot("bytes", bytes);
			},
		},
		{
			name: "typed data with a warning",
			run: async ({ page, shot }) => {
				const { credentials, address } = await connectWallet(page, tenant);
				const permit = typedData(
					"Permit",
					[
						["owner", "address"],
						["spender", "address"],
						["value", "uint256"],
						["nonce", "uint256"],
						["deadline", "uint256"],
					],
					{
						owner: address,
						spender: SOMEONE_ELSE,
						value: "1000000000000000000",
						nonce: "0",
						deadline: "1900000000",
					},
				);
				for (const [id, data, warning] of [
					["permit", permit, "permit-warning"],
					["other-network", order("Coffee", 1), "chain-mismatch-warning"],
					[
						"hidden-characters",
						order("Coffee\u202eeerf"),
						"hidden-character-warning",
					],
					[
						"unreadable",
						JSON.stringify({
							domain: {},
							types: {},
							primaryType: "Order",
							message: {},
						}),
						"unrenderable-warning",
					],
				] as const) {
					const popup = await ask(page, credentials, "eth_signTypedData_v4", [
						address,
						data,
					]);
					await expect(popup.getByTestId(warning)).toBeVisible();
					await shot(id, popup);
					await reject(popup);
				}
			},
		},
	],
});
