import { expect, type Page, test } from "@playwright/test";
import {
	addVirtualAuthenticator,
	connectWallet,
	seedCredentials,
	TENANTS,
	type VirtualCredential,
} from "./helpers";

/**
 * How the Stock Wallet's sign screen shows a Sign-In with Ethereum (EIP-4361) message (openspec
 * sign-in-message). The parser and the comparison have unit tests in wallet-kit; these check the
 * screen for each result.
 */

const tenant = TENANTS.stock;
const STATEMENT = "Sign in to Example to continue";

/** The EIP-4361 message a dApp at `origin` would send, for the connected account and chain. */
async function signInMessage(
	page: Page,
	{ domain, uri }: { domain?: string; uri?: string } = {},
): Promise<string> {
	const { account, chainId } = await page.evaluate(async () => {
		const { provider } = window.giano;
		const accounts = await provider.request({ method: "eth_accounts" });
		const chain = await provider.request({ method: "eth_chainId" });
		return { account: (accounts as string[])[0], chainId: Number(chain) };
	});
	const origin = new URL(page.url());
	return [
		`${domain ?? origin.host} wants you to sign in with your Ethereum account:`,
		account,
		"",
		STATEMENT,
		"",
		`URI: ${uri ?? `${origin.origin}/login`}`,
		"Version: 1",
		`Chain ID: ${chainId}`,
		"Nonce: 32891756abcdef",
		`Issued At: ${new Date().toISOString()}`,
	].join("\n");
}

/** Sends `message` to personal_sign. `result` settles with the signature, or the error's code. */
async function requestSignature(
	page: Page,
	message: string,
	credentials: VirtualCredential[],
): Promise<{ popup: Page; result: Promise<string> }> {
	const popupOpened = page.waitForEvent("popup");
	const result = page.evaluate(async (text) => {
		const { provider } = window.giano;
		const hex = `0x${Array.from(new TextEncoder().encode(text), (byte) =>
			byte.toString(16).padStart(2, "0"),
		).join("")}`;
		const accounts = await provider.request({ method: "eth_accounts" });
		return provider
			.request({
				method: "personal_sign",
				params: [hex, (accounts as string[])[0]],
			})
			.then(String, (error: { code?: unknown }) => `error ${error.code}`);
	}, message);
	const popup = await popupOpened;
	await popup.waitForLoadState("domcontentloaded");
	const { cdp, authenticatorId } = await addVirtualAuthenticator(popup);
	await seedCredentials(cdp, authenticatorId, credentials);
	return { popup, result };
}

test("a matching sign-in message shows its statement, with the full message under Show details", async ({
	page,
}) => {
	const { credentials } = await connectWallet(page, tenant);
	const message = await signInMessage(page);
	const { popup, result } = await requestSignature(page, message, credentials);

	await expect(popup.getByTestId("sign-in-statement")).toHaveText(STATEMENT);
	const payload = popup.getByTestId("sign-payload");
	await expect(payload).toBeHidden();
	await popup.getByText("Show details").click();
	await expect(payload).toBeVisible();
	expect(await payload.textContent()).toBe(message);

	await popup.getByRole("button", { name: tenant.ui.sign }).click();
	expect(await result).toMatch(/^0x[0-9a-f]+$/i);
});

test("a sign-in message for another domain shows a warning and the full message, and can be signed", async ({
	page,
}) => {
	const { credentials } = await connectWallet(page, tenant);
	const message = await signInMessage(page, { domain: "app.example.com" });
	const { popup, result } = await requestSignature(page, message, credentials);

	const warning = popup.getByTestId("sign-in-domain-warning");
	await expect(warning).toBeVisible();
	await expect(warning).toContainText("app.example.com");
	await expect(warning).toContainText(new URL(page.url()).origin);
	const payload = popup.getByTestId("sign-payload");
	await expect(payload).toBeVisible();
	expect(await payload.textContent()).toBe(message);
	await expect(popup.getByTestId("sign-in-statement")).toHaveCount(0);

	await popup.getByRole("button", { name: tenant.ui.sign }).click();
	expect(await result).toMatch(/^0x[0-9a-f]+$/i);
});

test("a sign-in message whose URI names another host shows the full message with no warning", async ({
	page,
}) => {
	const { credentials } = await connectWallet(page, tenant);
	const message = await signInMessage(page, {
		uri: "https://app.example.com/login",
	});
	const { popup, result } = await requestSignature(page, message, credentials);

	const payload = popup.getByTestId("sign-payload");
	await expect(payload).toBeVisible();
	expect(await payload.textContent()).toBe(message);
	await expect(popup.getByTestId("sign-in-statement")).toHaveCount(0);
	await expect(popup.locator(".error")).toHaveCount(0);

	await popup.getByRole("button", { name: tenant.ui.rejectTx }).click();
	expect(await result).toBe("error 4001");
});

test("a plain message keeps the full view", async ({ page }) => {
	const { credentials } = await connectWallet(page, tenant);
	const { popup, result } = await requestSignature(page, "hello", credentials);

	const payload = popup.getByTestId("sign-payload");
	await expect(payload).toBeVisible();
	await expect(payload).toHaveText("hello");
	await expect(popup.getByText("Show details")).toHaveCount(0);
	await expect(popup.locator(".error")).toHaveCount(0);

	await popup.getByRole("button", { name: tenant.ui.rejectTx }).click();
	expect(await result).toBe("error 4001");
});
