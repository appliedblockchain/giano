import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { tenants } from "../src/db/schema.js";
import {
	startTestStack,
	stopTestStack,
	TENANT_A,
	TENANT_B,
	type TestContext,
} from "./setup.js";

/** The wallet's per-tenant settings (specs/INFRASTRUCTURE.md §16.4): resolved by Host, never by Origin. */
let ctx: TestContext;

const getConfig = (host: string, origin?: string) =>
	ctx.app.inject({
		method: "GET",
		url: "/v1/tenant-config",
		headers: origin ? { host, origin } : { host },
	});

beforeAll(async () => {
	ctx = await startTestStack();
	await ctx.db
		.update(tenants)
		.set({
			allowedDappOrigins: ["https://dapp-alpha.example.com"],
			branding: {
				name: "Alpha Wallet",
				logoUrl: "https://alpha.example.com/logo.svg",
			},
		})
		.where(eq(tenants.slug, TENANT_A.slug));
	await ctx.db
		.update(tenants)
		.set({
			allowedDappOrigins: ["https://dapp-beta.example.com"],
			branding: {},
		})
		.where(eq(tenants.slug, TENANT_B.slug));
}, 120_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

describe("GET /v1/tenant-config", () => {
	it("returns the settings of the tenant that owns the host, uncached", async () => {
		const res = await getConfig("localhost:4000");
		expect(res.statusCode).toBe(200);
		expect(res.headers["cache-control"]).toBe("no-store");
		expect(res.json()).toEqual({
			rpId: TENANT_A.rpId,
			allowedDappOrigins: ["https://dapp-alpha.example.com"],
			branding: {
				name: "Alpha Wallet",
				logoUrl: "https://alpha.example.com/logo.svg",
			},
		});
	});

	it("names the wallet after the RP name when the tenant's branding has no name", async () => {
		const res = await getConfig("wallet-b.localhost:4100");
		expect(res.statusCode).toBe(200);
		expect(res.json()).toEqual({
			rpId: TENANT_B.rpId,
			allowedDappOrigins: ["https://dapp-beta.example.com"],
			branding: { name: TENANT_B.rpName },
		});
	});

	it("follows the Host, not another tenant's Origin", async () => {
		const res = await getConfig(
			"wallet-b.localhost:4100",
			TENANT_A.walletOrigin,
		);
		expect(res.json().allowedDappOrigins).toEqual([
			"https://dapp-beta.example.com",
		]);
	});

	it("shows a console change on the next request", async () => {
		await ctx.db
			.update(tenants)
			.set({
				allowedDappOrigins: [
					"https://dapp-beta.example.com",
					"https://new.example.com",
				],
			})
			.where(eq(tenants.slug, TENANT_B.slug));
		const res = await getConfig("wallet-b.localhost:4100");
		expect(res.json().allowedDappOrigins).toEqual([
			"https://dapp-beta.example.com",
			"https://new.example.com",
		]);
	});

	it("answers 404 for a host that is no tenant", async () => {
		const res = await getConfig("api.example.com");
		expect(res.statusCode).toBe(404);
		expect(res.json()).toEqual({ error: "not-found", message: "not found" });
	});

	it("answers 404 for a suspended tenant", async () => {
		await ctx.db
			.update(tenants)
			.set({ status: "suspended" })
			.where(eq(tenants.slug, TENANT_B.slug));
		try {
			const res = await getConfig("wallet-b.localhost:4100");
			expect(res.statusCode).toBe(404);
		} finally {
			await ctx.db
				.update(tenants)
				.set({ status: "active" })
				.where(eq(tenants.slug, TENANT_B.slug));
		}
	});
});
