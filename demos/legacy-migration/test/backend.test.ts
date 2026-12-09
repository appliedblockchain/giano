/**
 * The example's backend and its first-generation wallet against the real e2e stack with the
 * `legacy` profile (see README.md): Devnet A, Alto for EntryPoint v0.7, and wallet-api. The page's
 * flow, including the move to Giano through the stock wallet, is covered by
 * e2e/tests/legacy-migration.spec.ts; this suite covers what the backend does on its own.
 * It skips itself, loudly, when the stack is not running.
 */

import { mkdtempSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	type Address,
	createPublicClient,
	defineChain,
	encodeFunctionData,
	http,
	parseUnits,
} from "viem";
import { createBundlerClient } from "viem/account-abstraction";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { dollarAbi, escrowAbi } from "../src/shared/abis";
import { toLegacyGianoAccount } from "../src/shared/legacy-account";
import type { AccountView, AppConfig, User } from "../src/shared/types";
import { softwarePasskey } from "./software-passkey";

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), "escrow-market-"));
const { createApi } = await import("../src/server/api");
const { settings } = await import("../src/server/config");

async function reachable(url: string, body: unknown) {
	try {
		const response = await fetch(url, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(body),
		});
		return response.ok;
	} catch {
		return false;
	}
}
const stackUp =
	(await reachable(settings.rpcUrl, {
		jsonrpc: "2.0",
		id: 1,
		method: "eth_chainId",
	})) &&
	(await reachable(settings.bundlerV07Url, {
		jsonrpc: "2.0",
		id: 1,
		method: "eth_supportedEntryPoints",
	}));
if (!stackUp)
	console.warn(
		"SKIPPING the Escrow Market backend suite: start the e2e stack with `--profile legacy` (see README.md).",
	);

let server: Server;
let base: string;
const call = async <T>(method: string, path: string, body?: unknown) => {
	const response = await fetch(`${base}${path}`, {
		method,
		headers: body === undefined ? {} : { "content-type": "application/json" },
		body: body === undefined ? undefined : JSON.stringify(body),
	});
	const json = await response.json();
	return { status: response.status, body: json as T & { error?: string } };
};

describe.skipIf(!stackUp)("Escrow Market backend on the e2e stack", () => {
	let config: AppConfig;
	let user: User;
	const key = softwarePasskey({
		rpId: "escrow.localhost",
		origin: "http://escrow.localhost",
	});

	beforeAll(async () => {
		const api = createApi();
		await api.ready;
		server = createServer(async (request, response) => {
			if (!(await api.handle(request, response))) {
				response.writeHead(404);
				response.end();
			}
		});
		await new Promise<void>((resolve) =>
			server.listen(0, "127.0.0.1", resolve),
		);
		const address = server.address() as { port: number };
		base = `http://127.0.0.1:${address.port}`;
		config = (await call<AppConfig>("GET", "/api/config")).body;
	});

	afterAll(
		() => new Promise<void>((resolve) => server?.close(() => resolve())),
	);

	const chain = () =>
		defineChain({
			id: config.chainId,
			name: config.chainName,
			nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
			rpcUrls: { default: { http: [settings.rpcUrl] } },
		});

	/** A first-generation operation, as the page sends it (here straight to Alto). */
	async function firstGen(calls: { to: Address; data: `0x${string}` }[]) {
		const client = createPublicClient({
			chain: chain(),
			transport: http(settings.rpcUrl),
		});
		const account = await toLegacyGianoAccount({
			client,
			factory: config.firstGeneration.factory,
			owner: key,
			sign: key.sign,
		});
		const bundler = createBundlerClient({
			account,
			client,
			transport: http(settings.bundlerV07Url),
		});
		const fees = await client.estimateFeesPerGas();
		const hash = await bundler.sendUserOperation({
			calls,
			callGasLimit: 1_000_000n,
			verificationGasLimit: 2_000_000n,
			preVerificationGas: 200_000n,
			maxFeePerGas: fees.maxFeePerGas * 2n,
			maxPriorityFeePerGas: fees.maxPriorityFeePerGas * 2n,
		});
		return bundler.waitForUserOperationReceipt({ hash, timeout: 60_000 });
	}

	it("registers a first-generation account with test ETH and 1,000 demo dollars", async () => {
		const res = await call<User>("POST", "/api/users", {
			name: "Test",
			credentialId: key.credentialId,
			x: key.x,
			y: key.y,
			createdWithUserVerification: true,
		});
		expect(res.status).toBe(200);
		user = res.body;
		const view = (
			await call<AccountView>("GET", `/api/users/${user.id}/account`)
		).body;
		expect(view.generation).toBe("not deployed");
		expect(view.dollars).toBe(parseUnits("1000", 6).toString());
	});

	it("the first operation deploys the account through EntryPoint v0.7", async () => {
		const receipt = await firstGen([
			{
				to: config.dollar,
				data: encodeFunctionData({
					abi: dollarAbi,
					functionName: "transfer",
					args: [config.freelancer, parseUnits("10", 6)],
				}),
			},
		]);
		expect(receipt.success).toBe(true);
		const view = (
			await call<AccountView>("GET", `/api/users/${user.id}/account`)
		).body;
		expect(view.generation).toBe("first-generation");
		expect(view.entryPoint).toBe(config.firstGeneration.entryPoint);
		expect(view.owners.map((o) => o.label)).toEqual(["Escrow Market passkey"]);
	});

	it("opens an escrow, allowlists it for sponsorship, and the wallet funds it", async () => {
		const opened = await call<{ address: Address }>(
			"POST",
			`/api/users/${user.id}/escrows`,
			{ amount: "100" },
		);
		expect(opened.status).toBe(200);
		const escrow = opened.body.address;

		const sponsorship = await fetch(
			`${settings.walletApiUrl}/v1/admin/sponsorship?chainId=${settings.chainId}`,
			{ headers: { authorization: `Bearer ${settings.tenantAdminKey}` } },
		).then(
			(r) =>
				r.json() as Promise<{ config: { allowlist: { contract: string }[] } }>,
		);
		const allowed = sponsorship.config.allowlist.map((e) =>
			e.contract.toLowerCase(),
		);
		expect(allowed).toContain(escrow.toLowerCase());
		expect(allowed).toContain(config.dollar.toLowerCase());

		const receipt = await firstGen([
			{
				to: config.dollar,
				data: encodeFunctionData({
					abi: dollarAbi,
					functionName: "approve",
					args: [escrow, parseUnits("100", 6)],
				}),
			},
			{
				to: escrow,
				data: encodeFunctionData({ abi: escrowAbi, functionName: "fund" }),
			},
		]);
		expect(receipt.success).toBe(true);
		const view = (
			await call<AccountView>("GET", `/api/users/${user.id}/account`)
		).body;
		expect(view.escrows.map((e) => e.state)).toEqual(["Funded"]);
		expect(view.dollars).toBe(parseUnits("890", 6).toString());
	});

	it("opens a Giano import for the account and refuses to complete it before a passkey is deposited", async () => {
		const opened = await call<{ claimCode: string; walletUrl: string }>(
			"POST",
			`/api/users/${user.id}/migration`,
		);
		expect(opened.status).toBe(200);
		expect(opened.body.claimCode).toMatch(/^[0-9A-Z]{8}$/);
		expect(opened.body.walletUrl).toBe(settings.walletUrl);
		// Only the page that started the move gets the claim code: the user record never carries it.
		for (const stored of [
			await call("GET", `/api/users/${user.id}`),
			await call("POST", "/api/users/lookup", {
				credentialId: user.credentialId,
			}),
		])
			expect(JSON.stringify(stored.body)).not.toContain(opened.body.claimCode);
		const status = await call<{ status: string }>(
			"GET",
			`/api/users/${user.id}/migration`,
		);
		expect(status.body.status).toBe("open");
		const early = await call(
			"POST",
			`/api/users/${user.id}/migration/complete`,
		);
		expect(early.status).toBe(409);
		expect(early.body.error).toContain("import-not-filled");
	});

	it("the config the page receives carries no secret", async () => {
		const text = JSON.stringify(config);
		expect(text).not.toContain(settings.tenantAdminKey);
	});
});
