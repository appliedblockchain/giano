import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import { sql } from "drizzle-orm";
import { encodeFunctionData } from "viem";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
	loadTenantFixtures,
	parseTenantFixtures,
} from "../src/services/tenant-fixtures.js";
import { ceremonyHelpers } from "./helpers/ceremony.js";
import {
	ADMIN_KEY,
	startTestStack,
	stopTestStack,
	TENANT_A,
	TENANT_B,
	type TestContext,
} from "./setup.js";
import {
	createAuthenticator,
	makeAuthenticationResponse,
	makeRegistrationResponse,
} from "./webauthn-fixtures.js";

let ctx: TestContext;

beforeAll(async () => {
	ctx = await startTestStack();
}, 120_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

const { getOptions, register } = ceremonyHelpers(() => ctx);

/**
 * The tenant-isolation negative matrix. Each case pins one way isolation could leak
 * (specs/DEVELOPER-GUIDE.md §1); none of them may pass without the fix it exists for.
 */
describe("tenant isolation", () => {
	const scrapeMetrics = async () => {
		const res = await ctx.app.inject({ method: "GET", url: "/metrics" });
		expect(res.statusCode).toBe(200);
		return res.body;
	};

	it("V1: the same externalUserId on two tenants yields two users and two wallets", async () => {
		const onA = await register(
			"shared-user-1",
			createAuthenticator(),
			TENANT_A,
		);
		const onB = await register(
			"shared-user-1",
			createAuthenticator(),
			TENANT_B,
			TENANT_B.adminKey,
		);

		const rows = (
			await ctx.db.execute(
				sql`SELECT count(*)::int AS count FROM users WHERE external_id = 'shared-user-1'`,
			)
		).rows as [{ count: number }];
		expect(rows[0].count).toBe(2); // pre-fix: onConflictDoUpdate silently merged them into one
		expect(onB.walletAddress).not.toBe(onA.walletAddress);
		expect(onB.credentialId).not.toBe(onA.credentialId);
	});

	it("V2: tenant A's credential replayed on tenant B is rejected by OUR tenant check (not rpIdHash)", async () => {
		const auth = createAuthenticator();
		await register("v2-victim", auth, TENANT_A);

		// build an assertion that would pass B's WebAuthn checks (B's origin and RP ID),
		// so the only thing standing is the server-side tenant scoping
		const options = await getOptions(
			"v2-attacker",
			"authentication",
			TENANT_B,
			TENANT_B.adminKey,
		);
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/authentication/verify",
			headers: { origin: TENANT_B.walletOrigin },
			payload: {
				response: makeAuthenticationResponse(auth, {
					challenge: options.challenge,
					origin: TENANT_B.walletOrigin,
					rpId: TENANT_B.rpId,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		expect((res.json() as { error: string }).error).toBe("unknown-credential");

		// the alertable counter proves the rejection came from the tenant guard
		const metrics = await scrapeMetrics();
		expect(metrics).toMatch(
			/giano_cross_tenant_rejections_total\{(?=[^}]*kind="credential")(?=[^}]*tenant="beta")[^}]*\} [1-9]/,
		);
	});

	it("V2b: another tenant holding the same credential id cannot block a legitimate sign-in", async () => {
		// credential ids are unique per tenant only, and the client chooses them under "none"
		// attestation. The attacker registers first, so a global lookup by id would find the
		// attacker's row before the victim's and refuse the victim's sign-in.
		const victim = createAuthenticator();
		const attacker = {
			...createAuthenticator(),
			credentialId: Buffer.from(victim.credentialId),
		};
		await register("v2b-attacker", attacker, TENANT_B, TENANT_B.adminKey);
		const registered = await register("v2b-victim", victim, TENANT_A);

		const options = await getOptions("v2b-victim", "authentication", TENANT_A);
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/authentication/verify",
			headers: { origin: TENANT_A.walletOrigin },
			payload: {
				response: makeAuthenticationResponse(victim, {
					challenge: options.challenge,
					origin: TENANT_A.walletOrigin,
					rpId: TENANT_A.rpId,
				}),
			},
		});
		expect(res.statusCode).toBe(200);
		const body = res.json() as {
			externalUserId: string;
			walletAddress: string;
		};
		expect(body.externalUserId).toBe("v2b-victim");
		expect(body.walletAddress).toBe(registered.walletAddress);
	});

	it("V3: a challenge issued on tenant A cannot be consumed on tenant B", async () => {
		const options = await getOptions("v3-user", "registration", TENANT_A);
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TENANT_B.walletOrigin },
			payload: {
				externalUserId: "v3-user",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge: options.challenge,
					origin: TENANT_B.walletOrigin,
					rpId: TENANT_B.rpId,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		expect((res.json() as { error: string }).error).toBe("bad-challenge");

		const metrics = await scrapeMetrics();
		expect(metrics).toMatch(
			/giano_cross_tenant_rejections_total\{(?=[^}]*kind="challenge")(?=[^}]*tenant="beta")[^}]*\} [1-9]/,
		);
	});

	it("V4: tenant A's admin key does not authorize tenant B's options, and discloses nothing", async () => {
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: {
				origin: TENANT_B.walletOrigin,
				authorization: `Bearer ${TENANT_A.adminKey}`,
			},
			payload: { externalUserId: "shared-user-1" },
		});
		expect(res.statusCode).toBe(401);
		expect(res.body).not.toContain("credentialIds");
	});

	it("V5: tenant A's session token is rejected when presented from tenant B's origin", async () => {
		const registered = await register(
			"v5-user",
			createAuthenticator(),
			TENANT_A,
		);

		const meOnB = await ctx.app.inject({
			method: "GET",
			url: "/v1/me",
			headers: {
				authorization: `Bearer ${registered.session.token}`,
				origin: TENANT_B.walletOrigin,
			},
		});
		expect(meOnB.statusCode).toBe(401);

		// same token is fine on its own tenant (and with no Origin — server-to-server)
		const meOnA = await ctx.app.inject({
			method: "GET",
			url: "/v1/me",
			headers: {
				authorization: `Bearer ${registered.session.token}`,
				origin: TENANT_A.walletOrigin,
			},
		});
		expect(meOnA.statusCode).toBe(200);
	});

	it("V6: one tenant's admin key cannot delete another tenant's ROR origin", async () => {
		const created = await ctx.app.inject({
			method: "POST",
			url: "/v1/admin/ror-origins",
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
			payload: { origin: "https://v6.example.com" },
		});
		expect(created.statusCode).toBe(201);
		const id = (created.json() as { id: string }).id;

		const foreignDelete = await ctx.app.inject({
			method: "DELETE",
			url: `/v1/admin/ror-origins/${id}`,
			headers: { authorization: `Bearer ${TENANT_B.adminKey}` },
		});
		expect(foreignDelete.statusCode).toBe(404); // indistinguishable from missing

		const ownDelete = await ctx.app.inject({
			method: "DELETE",
			url: `/v1/admin/ror-origins/${id}`,
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
		});
		expect(ownDelete.statusCode).toBe(204);
	});

	it("V7: /.well-known/webauthn is Host-scoped — each tenant sees only its own origins", async () => {
		const seedRor = async (adminKey: string, origin: string) => {
			const res = await ctx.app.inject({
				method: "POST",
				url: "/v1/admin/ror-origins",
				headers: { authorization: `Bearer ${adminKey}` },
				payload: { origin },
			});
			expect(res.statusCode).toBe(201);
		};
		await seedRor(TENANT_A.adminKey, "https://ror-alpha.example.com");
		await seedRor(TENANT_B.adminKey, "https://ror-beta.example.com");

		const onA = await ctx.app.inject({
			method: "GET",
			url: "/.well-known/webauthn",
			headers: { host: "localhost:4000" },
		});
		const originsA = (onA.json() as { origins: string[] }).origins;
		expect(originsA).toContain("https://ror-alpha.example.com");
		expect(originsA).not.toContain("https://ror-beta.example.com");

		const onB = await ctx.app.inject({
			method: "GET",
			url: "/.well-known/webauthn",
			headers: { host: "wallet-b.localhost:4100" },
		});
		const originsB = (onB.json() as { origins: string[] }).origins;
		expect(originsB).toContain("https://ror-beta.example.com");
		expect(originsB).not.toContain("https://ror-alpha.example.com");
	});

	it("V9: a duplicate userop hash from another tenant never leaks `duplicate: true`", async () => {
		// the SAME authenticator (same P-256 key) on both tenants — the one legitimate way
		// to construct one wallet address, hence one userop hash, across two tenants
		const auth = createAuthenticator();
		const onA = await register("v9-user", auth, TENANT_A);
		const onB = await register("v9-user", auth, TENANT_B, TENANT_B.adminKey);
		expect(onB.walletAddress).toBe(onA.walletAddress); // address derivation is tenant-agnostic by construction

		const op = {
			sender: onA.walletAddress,
			nonce: "0x99",
			callData: encodeFunctionData({
				abi: gianoSmartWalletAbi,
				functionName: "execute",
				args: ["0x3333333333333333333333333333333333333333", 0n, "0x"],
			}),
			callGasLimit: "0x30000",
			verificationGasLimit: "0x30000",
			preVerificationGas: "0x10000",
			maxFeePerGas: "0x3b9aca00",
			maxPriorityFeePerGas: "0x3b9aca00",
			signature: "0x1234",
		};

		const first = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${onA.session.token}` },
			payload: { userOperation: op },
		});
		expect(first.statusCode).toBe(200);

		// byte-identical op via tenant B's session: same hash, different tenant → generic 409
		const fromB = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${onB.session.token}` },
			payload: { userOperation: op },
		});
		expect(fromB.statusCode).toBe(409);
		expect(fromB.body).not.toContain('duplicate": true');

		// while the original submitter still gets the idempotent answer
		const fromAAgain = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${onA.session.token}` },
			payload: { userOperation: op },
		});
		expect(fromAAgain.statusCode).toBe(200);
		expect((fromAAgain.json() as { duplicate?: boolean }).duplicate).toBe(true);
	});

	it("V11 (write path): a fixture naming an existing tenant never rewrites its rp_id", async () => {
		const mutated = parseTenantFixtures(
			JSON.stringify([
				{
					slug: TENANT_A.slug,
					walletOrigin: "http://other.localhost:5000",
					rpName: "Mutated",
					openRegistration: true,
				},
			]),
		);
		expect(await loadTenantFixtures(ctx.db, mutated)).toEqual({
			created: [],
			existing: [TENANT_A.slug],
		});
		const [row] = (
			await ctx.db.execute(
				sql`SELECT rp_id, rp_name FROM tenants WHERE slug = ${TENANT_A.slug}`,
			)
		).rows;
		expect(row).toEqual({ rp_id: TENANT_A.rpId, rp_name: TENANT_A.rpName });
	});
});
