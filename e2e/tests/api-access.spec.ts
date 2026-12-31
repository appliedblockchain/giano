import * as fs from "node:fs";
import { expect, type Page, test } from "@playwright/test";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";

import { CHAINS } from "../origins.mjs";
import { freshAddress } from "./chain-reads";
import { connectWallet, TENANTS, type Tenant } from "./helpers";
import { PLATFORM_ADMIN, platformCall, platformSignIn } from "./platform-api";

/**
 * Every wallet-api route, taken from its OpenAPI document, refuses a caller without the right
 * credential. The list is not written here: a route added to wallet-api is checked from its first
 * day, and one that is meant to be open has to be named in PUBLIC on purpose.
 */

type Operation = { method: string; route: string };
const openapi = JSON.parse(
	fs.readFileSync(
		new URL("../../services/wallet-api/openapi/openapi.json", import.meta.url),
		"utf8",
	),
) as { paths: Record<string, Record<string, unknown>> };
const OPERATIONS: Operation[] = Object.entries(openapi.paths).flatMap(
	([route, methods]) =>
		Object.keys(methods).map((method) => ({
			method: method.toUpperCase(),
			route,
		})),
);
const name = ({ method, route }: Operation) => `${method} ${route}`;

/** Open by design: probes, sign-in, what a wallet page reads by its Host, and one-time tokens. */
const PUBLIC = [
	"GET /healthz",
	"GET /readyz",
	"GET /v1/version",
	"GET /.well-known/webauthn",
	"GET /v1/tenant-config",
	"GET /v1/tx-mappings",
	"POST /v1/webauthn/options",
	"POST /v1/webauthn/registration/verify",
	"POST /v1/webauthn/authentication/verify",
	"POST /v1/sessions/revoke",
	"POST /v1/wallet/pending-additions/claim",
	"POST /v1/wallet/pending-additions/claim/fill",
	"POST /v1/wallet/pending-additions/invite/status",
	"GET /v1/userops/{hash}/receipt",
	"POST /v1/rpc/{chainId}",
	"POST /v1/rpc",
	"POST /v1/platform/auth/challenge",
	"POST /v1/platform/auth/verify",
];

const WORD = `0x${"11".repeat(32)}`;
const jsonRpc = { jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] };
/** Bodies for the routes that check the request's shape before who sent it. */
const BODIES: Record<string, unknown> = {
	"POST /v1/admin/ror-origins": { origin: "https://intruder.example.com" },
	"POST /v1/admin/sessions/revoke": { externalUserId: "nobody" },
	"POST /v1/paymaster": {
		...jsonRpc,
		method: "pm_getPaymasterStubData",
		params: [
			{ sender: `0x${"11".repeat(20)}`, nonce: "0x0", callData: "0x" },
			`0x${"11".repeat(20)}`,
			"0x7a69",
		],
	},
	"PATCH /v1/me/credentials/{credentialId}": { name: "renamed" },
	"POST /v1/wallet/pending-additions/unsaved": { publicKeys: [] },
	"POST /v1/wallet/pending-additions/{id}/complete": {
		chainIds: [CHAINS.a.chainId],
	},
	"POST /v1/wallet/owner-events": {
		action: "owner-added",
		ownerKind: "passkey",
		owner: "nobody",
	},
	"POST /v1/userops": {
		userOperation: {
			sender: `0x${"11".repeat(20)}`,
			nonce: "0x0",
			callData: "0x",
			callGasLimit: "0x1",
			verificationGasLimit: "0x1",
			preVerificationGas: "0x1",
			maxFeePerGas: "0x1",
			maxPriorityFeePerGas: "0x1",
			signature: "0x",
		},
	},
	"POST /v1/bundler/{chainId}": jsonRpc,
	"POST /v1/bundler": jsonRpc,
};

const urlOf = (operation: Operation) =>
	operation.route
		.replace("{chainId}", String(CHAINS.a.chainId))
		.replace("{contract}", freshAddress())
		.replace("{hash}", WORD)
		.replace(/\{\w+\}/g, "00000000-0000-4000-8000-000000000000") +
	(name(operation) === "GET /v1/wallet/pending-additions"
		? "?kind=invite"
		: "");

/** The status each operation answers with these headers, for the ones that are not `expected`. */
async function unexpected(
	operations: Operation[],
	headers: Record<string, string>,
	expected: number,
): Promise<string[]> {
	const wrong: string[] = [];
	for (const operation of operations) {
		const { status } = await platformCall(operation.method, urlOf(operation), {
			body: ["GET", "DELETE"].includes(operation.method)
				? undefined
				: (BODIES[name(operation)] ?? {}),
			headers,
		});
		if (status !== expected) wrong.push(`${name(operation)} → ${status}`);
	}
	return wrong;
}

const bearer = (token: string) => ({ authorization: `Bearer ${token}` });
const isPublic = (operation: Operation) => PUBLIC.includes(name(operation));
const PLATFORM = OPERATIONS.filter(
	(operation) =>
		operation.route.startsWith("/v1/platform/") && !isPublic(operation),
);
const ADMIN = OPERATIONS.filter((operation) =>
	operation.route.startsWith("/v1/admin/"),
);

test("every route refuses a caller with no credential, except the ones listed as open", async () => {
	expect(ADMIN.length).toBeGreaterThan(10);
	expect(PLATFORM.length).toBeGreaterThan(10);
	expect(
		PUBLIC.filter((open) => !OPERATIONS.some((o) => name(o) === open)),
	).toEqual([]);
	const guarded = OPERATIONS.filter((operation) => !isPublic(operation));
	expect(await unexpected(guarded, {}, 401)).toEqual([]);
	expect(await unexpected(guarded, bearer("not-a-token"), 401)).toEqual([]);
});

test("a user's session opens no tenant admin route and no platform route", async ({
	page,
}) => {
	const tenant = TENANTS.stock;
	await connectWallet(page, tenant);
	await page.goto(tenant.walletUrl);
	const token = await page.evaluate(() =>
		localStorage.getItem("giano:session-token"),
	);
	expect(token).toBeTruthy();
	expect(
		(await platformCall("GET", "/v1/me", { headers: bearer(token as string) }))
			.status,
	).toBe(200);
	expect(
		await unexpected([...ADMIN, ...PLATFORM], bearer(token as string), 401),
	).toEqual([]);
});

test("a tenant's admin key opens no platform route, and a platform session no tenant admin route", async () => {
	expect(
		await unexpected(PLATFORM, bearer(TENANTS.stock.adminKey), 401),
	).toEqual([]);

	const token = await platformSignIn();
	expect(await unexpected(ADMIN, bearer(token), 401)).toEqual([]);
});

test("a web page cannot call the platform routes, even with a platform admin's session", async () => {
	const token = await platformSignIn();
	const fromPage = {
		...bearer(token),
		origin: TENANTS.stock.walletUrl,
	};
	const platform = OPERATIONS.filter(
		({ route }) =>
			route.startsWith("/v1/platform/") &&
			// Checks the body first; what matters is that it answers nothing useful, asserted below.
			!route.startsWith("/v1/platform/auth/"),
	);
	expect(await unexpected(platform, fromPage, 403)).toEqual([]);
	const challenge = await platformCall("POST", "/v1/platform/auth/challenge", {
		body: { address: PLATFORM_ADMIN.address, chainId: CHAINS.a.chainId },
		headers: { origin: TENANTS.stock.walletUrl },
	});
	expect(challenge.status).toBe(403);
	// Still a working session: the refusals above were about the page, not the token.
	expect(
		(
			await platformCall("GET", "/v1/platform/tenants", {
				headers: bearer(token),
			})
		).status,
	).toBe(200);
});

/** Connects a new user and returns the session token their wallet holds. */
async function userToken(page: Page, tenant: Tenant): Promise<string> {
	await connectWallet(page, tenant);
	await page.goto(tenant.walletUrl);
	const token = await page.evaluate(() =>
		localStorage.getItem("giano:session-token"),
	);
	if (!token) throw new Error("the wallet holds no session token");
	return token;
}

test("a user can neither see, rename nor remove another user's passkey", async ({
	browser,
}) => {
	const contexts = [await browser.newContext(), await browser.newContext()];
	try {
		const [alice, bob] = await Promise.all(
			contexts.map(async (context) =>
				bearer(await userToken(await context.newPage(), TENANTS.stock)),
			),
		);
		type Credentials = {
			credentials: { credentialId: string; name: string | null }[];
		};
		const list = async (headers: Record<string, string>) =>
			(
				await platformCall("GET", "/v1/me/credentials", { headers })
			).json<Credentials>().credentials;
		const [bobs] = await list(bob);
		expect(
			(await list(alice)).map(({ credentialId }) => credentialId),
		).not.toContain(bobs.credentialId);

		const path = `/v1/me/credentials/${encodeURIComponent(bobs.credentialId)}`;
		const attempts = [
			["GET", `${path}/public-key`, undefined],
			["PATCH", path, { name: "taken over" }],
			["POST", `${path}/removed`, {}],
		] as const;
		for (const [method, url, body] of attempts)
			expect(
				(await platformCall(method, url, { headers: alice, body })).status,
				`${method} ${url}`,
			).toBe(404);
		expect(await list(bob)).toEqual([bobs]);
	} finally {
		for (const context of contexts) await context.close();
	}
});

test("platform sign-in accepts only a listed admin's own, unused, unaltered message", async () => {
	const challenge = async (address: string) =>
		(
			await platformCall("POST", "/v1/platform/auth/challenge", {
				body: { address, chainId: CHAINS.a.chainId },
			})
		).json<{ message: string }>().message;
	const verify = (message: string, signature: string) =>
		platformCall("POST", "/v1/platform/auth/verify", {
			body: { message, signature },
		});

	const stranger = privateKeyToAccount(generatePrivateKey());
	const strangers = await challenge(stranger.address);
	expect(
		(
			await verify(
				strangers,
				await stranger.signMessage({ message: strangers }),
			)
		).status,
	).toBe(401);

	const message = await challenge(PLATFORM_ADMIN.address);
	expect(
		(await verify(message, await stranger.signMessage({ message }))).status,
	).toBe(401);
	const altered = message.replace(/Nonce: \w/, "Nonce: Z");
	expect(altered).not.toBe(message);
	expect(
		(
			await verify(
				altered,
				await PLATFORM_ADMIN.signMessage({ message: altered }),
			)
		).status,
	).toBe(401);

	const fresh = await challenge(PLATFORM_ADMIN.address);
	const signature = await PLATFORM_ADMIN.signMessage({ message: fresh });
	const accepted = await verify(fresh, signature);
	expect(accepted.status).toBe(200);
	expect((await verify(fresh, signature)).status).toBe(401);

	const session = bearer(accepted.json<{ token: string }>().token);
	const tenants = async () =>
		(await platformCall("GET", "/v1/platform/tenants", { headers: session }))
			.status;
	expect(await tenants()).toBe(200);
	expect(
		(
			await platformCall("POST", "/v1/platform/auth/logout", {
				headers: session,
			})
		).status,
	).toBe(204);
	expect(await tenants()).toBe(401);
});

test("the wallet's chain relay forwards reads for a known tenant, and nothing that writes", async () => {
	const relay = async (
		method: string,
		headers: Record<string, string> = { origin: TENANTS.stock.walletUrl },
		chainId: number = CHAINS.a.chainId,
	) => {
		const { status, json } = await platformCall("POST", `/v1/rpc/${chainId}`, {
			headers,
			body: { jsonrpc: "2.0", id: 1, method, params: [] },
		});
		return {
			status,
			...json<{ result?: unknown; error?: { code: number } | string }>(),
		};
	};
	expect((await relay("eth_blockNumber")).result).toMatch(/^0x/);
	for (const method of [
		"eth_sendRawTransaction",
		"eth_sendTransaction",
		"eth_accounts",
		"anvil_setBalance",
		"debug_traceCall",
	])
		expect((await relay(method)).error, method).toMatchObject({ code: -32601 });
	expect(
		(await relay("eth_blockNumber", { origin: "https://unknown.example.com" }))
			.status,
	).toBe(403);
	const unserved = await relay("eth_blockNumber", undefined, 1);
	expect(unserved.result).toBeUndefined();
	expect(unserved.status).toBeGreaterThanOrEqual(400);
});
