import type { BrowserContext, Page } from "@playwright/test";

/** Conditions a scenario creates from outside the wallet: its answers from the network, never its code. */

/**
 * Leaves every matching request without an answer until `release`, to photograph a screen that a user
 * sees only for a moment.
 */
export async function hold(
	target: Page | BrowserContext,
	url: string,
): Promise<{ release: () => Promise<void> }> {
	let open = () => {};
	const gate = new Promise<void>((resolve) => {
		open = resolve;
	});
	await target.route(url, async (route) => {
		await gate;
		await route.continue().catch(() => {}); // the popup may have closed meanwhile
	});
	return {
		release: async () => {
			open();
			await target.unroute(url);
		},
	};
}

/** Answers every matching request with a server error. */
export async function fail(
	target: Page | BrowserContext,
	url: string,
): Promise<{ stop: () => Promise<void> }> {
	await target.route(url, (route) =>
		route.fulfill({
			status: 500,
			contentType: "application/json",
			body: JSON.stringify({ error: "simulated", message: "simulated" }),
		}),
	);
	return { stop: () => target.unroute(url) };
}

/** Answers every matching request with what wallet-api would say in another situation. */
export async function answer(
	target: Page | BrowserContext,
	url: string | RegExp,
	json: unknown,
	{ status = 200, method }: { status?: number; method?: string } = {},
): Promise<{ stop: () => Promise<void> }> {
	await target.route(url, (route) =>
		method && route.request().method() !== method
			? route.fallback()
			: route.fulfill({ status, json }),
	);
	return { stop: () => target.unroute(url) };
}

/** Refuses to cover any fee, for `reason`, one of wallet-api's sponsorship refusals. */
export const refuseFees = (target: Page | BrowserContext, reason: string) =>
	answer(target, "**/v1/paymaster", {
		jsonrpc: "2.0",
		id: 1,
		error: {
			code: -32000,
			message: "simulated",
			data: { reason, ruleResults: [] },
		},
	});
