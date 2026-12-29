import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
	ADMIN_KEY,
	startTestStack,
	stopTestStack,
	type TestContext,
} from "./setup.js";

let ctx: TestContext;

beforeAll(async () => {
	ctx = await startTestStack();
}, 120_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

describe("health", () => {
	it("healthz and readyz are green", async () => {
		expect(
			(await ctx.app.inject({ method: "GET", url: "/healthz" })).statusCode,
		).toBe(200);
		const ready = await ctx.app.inject({ method: "GET", url: "/readyz" });
		expect(ready.statusCode).toBe(200);
		// `sponsorship: 'disabled'` is deliberate rather than absent: a deployment that does not
		// sponsor should say so, because silence would be indistinguishable from a broken signer.
		expect(ready.json()).toEqual({ status: "ready", sponsorship: "disabled" });
	});
});

describe("admin + well-known", () => {
	it("rejects ROR admin calls without the admin key", async () => {
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/admin/ror-origins",
			payload: { origin: "https://dapp.example.com" },
		});
		expect(res.statusCode).toBe(401);
	});

	it("manages Related Origins and serves them on /.well-known/webauthn by Host", async () => {
		const created = await ctx.app.inject({
			method: "POST",
			url: "/v1/admin/ror-origins",
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
			payload: { origin: "https://dapp.example.com" },
		});
		expect(created.statusCode).toBe(201);

		// resolved by Host header → tenant A (rp_id 'localhost')
		const wellKnown = await ctx.app.inject({
			method: "GET",
			url: "/.well-known/webauthn",
			headers: { host: "localhost:4000" },
		});
		expect(wellKnown.statusCode).toBe(200);
		expect(wellKnown.json()).toEqual({ origins: ["https://dapp.example.com"] });

		const deleted = await ctx.app.inject({
			method: "DELETE",
			url: `/v1/admin/ror-origins/${(created.json() as { id: string }).id}`,
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
		});
		expect(deleted.statusCode).toBe(204);
	});

	it("serves 404 for a Host that is no tenant rp_id", async () => {
		const res = await ctx.app.inject({
			method: "GET",
			url: "/.well-known/webauthn",
			headers: { host: "unknown.example.com" },
		});
		expect(res.statusCode).toBe(404);
	});
});
