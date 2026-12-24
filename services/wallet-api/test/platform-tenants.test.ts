import assert from "node:assert";
import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import {
	paymasterState,
	paymasterTenants,
	sessions,
	sponsorshipReservations,
	tenantAdminKeys,
	tenantHistory,
	tenants,
	users,
} from "../src/db/schema.js";
import {
	ADMIN,
	PLATFORM_ENV,
	platformSignIn,
	SECOND_ADMIN,
	type SponsorshipTestContext,
	startSponsorshipStack,
	stopTestStack,
	TENANT_A,
	TENANT_B,
	TEST_PAYMASTER_ADDRESS,
} from "./setup.js";
import {
	createAuthenticator,
	makeRegistrationResponse,
} from "./webauthn-fixtures.js";

/**
 * The platform admin tenant registry (specs/PLATFORM-ADMIN-SPECS.md §5, §7; specs tenant-administration
 * and tenant-lifecycle). Runs against a sponsoring stack, so delete meets a real ledger. The mock
 * chain reports head block 0, so a paymaster_state row synced at block 0 is a fresh ledger.
 */
let ctx: SponsorshipTestContext;
let token: string;
const CHAIN_ID = 31337;
const ACTOR = `platform-admin:admin-test:${ADMIN.address.toLowerCase()}`;

type InjectOptions = {
	payload?: unknown;
	headers?: Record<string, string>;
	as?: string;
	app?: SponsorshipTestContext["app"];
};
const op = (
	method: "GET" | "POST" | "PATCH" | "DELETE",
	url: string,
	{ payload, headers = {}, as = token, app = ctx.app }: InjectOptions = {},
) =>
	app.inject({
		method,
		url,
		payload: payload as never,
		headers: { authorization: `Bearer ${as}`, ...headers },
	});

let counter = 0;
/** A fresh platform admin tenant on its own origin; open registration unless keys are asked for. */
const createTenant = async (overrides: Record<string, unknown> = {}) => {
	const slug =
		(overrides.slug as string) ?? `t${++counter}-${Date.now() % 100000}`;
	const res = await op("POST", "/v1/platform/tenants", {
		payload: {
			slug,
			walletOrigin: `http://wallet-${slug}.localhost`,
			rpName: slug,
			openRegistration: true,
			...overrides,
		},
	});
	expect(res.statusCode, res.body).toBe(201);
	return res.json() as {
		tenant: {
			id: string;
			slug: string;
			version: number;
			walletOrigin: string;
			rpId: string;
		};
		adminKeys: { id: string; label: string; key: string }[];
	};
};
const suspend = (slug: string) =>
	op("POST", `/v1/platform/tenants/${slug}/suspend`, {
		payload: { reason: "test" },
	});
const remove = (slug: string, app = ctx.app) =>
	op("DELETE", `/v1/platform/tenants/${slug}`, { app });
const historyOf = async (tenantId: string) =>
	ctx.db
		.select()
		.from(tenantHistory)
		.where(eq(tenantHistory.tenantId, tenantId))
		.orderBy(tenantHistory.createdAt);

beforeAll(async () => {
	ctx = await startSponsorshipStack(PLATFORM_ENV);
	token = await platformSignIn(ctx.app);
}, 120_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

describe("access", () => {
	it("requires an admin session and refuses an Origin on tenant routes", async () => {
		expect(
			(await ctx.app.inject({ method: "GET", url: "/v1/platform/tenants" }))
				.statusCode,
		).toBe(401);
		const withOrigin = await op("GET", "/v1/platform/tenants", {
			headers: { origin: "https://evil.example" },
		});
		expect(withOrigin.statusCode).toBe(403);
		expect(withOrigin.json().error).toBe("platform-origin-refused");
	});
});

describe("create", () => {
	it("creates an active admin-managed tenant that resolves on the next request, with no restart", async () => {
		const created = await createTenant({
			slug: "runtime",
			adminKeys: [{ label: "ops" }],
		});
		expect(created.tenant).toMatchObject({
			slug: "runtime",
			status: "active",
			version: 1,
			rpId: "wallet-runtime.localhost",
		});
		expect(created.adminKeys).toEqual([
			{
				id: expect.any(String),
				label: "ops",
				key: expect.stringMatching(/^gak_[A-Za-z0-9_-]{43}$/),
			},
		]);

		const wellKnown = await ctx.app.inject({
			method: "GET",
			url: "/.well-known/webauthn",
			headers: { host: "wallet-runtime.localhost" },
		});
		expect(wellKnown.statusCode).toBe(200);
		const options = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: { origin: "http://wallet-runtime.localhost" },
			payload: { externalUserId: "runtime-user" },
		});
		expect(options.statusCode).toBe(200);
		// the issued key authorises the tenant's own admin routes
		const admin = await ctx.app.inject({
			method: "GET",
			url: "/v1/admin/ror-origins",
			headers: { authorization: `Bearer ${created.adminKeys[0].key}` },
		});
		expect(admin.statusCode).toBe(200);
	});

	it("shows keys once: reads list them by id, label and hash prefix, never as plaintext", async () => {
		const created = await createTenant({ adminKeys: [{ label: "backend" }] });
		const detail = await op(
			"GET",
			`/v1/platform/tenants/${created.tenant.slug}`,
		);
		expect(detail.statusCode).toBe(200);
		expect(detail.headers.etag).toBe('"1"');
		expect(detail.json().adminKeys).toEqual([
			{
				id: created.adminKeys[0].id,
				label: "backend",
				hashPrefix: expect.stringMatching(/^[0-9a-f]{8}$/),
				createdBy: ACTOR,
				createdAt: expect.any(String),
			},
		]);
		expect(detail.body).not.toContain(created.adminKeys[0].key);
	});

	it("records the create, attributed to the admin and the session", async () => {
		const created = await createTenant({ adminKeys: [{ label: "x" }] });
		const [entry] = await historyOf(created.tenant.id);
		expect(entry).toMatchObject({
			action: "create",
			actor: ACTOR,
			platformAdminSessionId: expect.any(String),
			before: null,
		});
		expect(JSON.stringify(entry)).not.toContain(created.adminKeys[0].key);
	});

	it("applies the invariants: a bad rpId, an origin outside it, a closed tenant without keys, an unknown field", async () => {
		const base = {
			slug: "bad",
			walletOrigin: "http://wallet-bad.localhost",
			rpName: "Bad",
		};
		const cases = [
			[{ ...base, rpId: "localhost" }, "/rpId"],
			[
				{ ...base, expectedOrigins: ["http://evil.localhost"] },
				"/expectedOrigins",
			],
			[{ ...base, openRegistration: false }, "/adminKeys"],
		] as const;
		for (const [payload, path] of cases) {
			const res = await op("POST", "/v1/platform/tenants", { payload });
			expect(res.statusCode).toBe(400);
			expect(
				res.json().issues.map((issue: { path: string }) => issue.path),
			).toContain(path);
		}
		expect(
			(
				await op("POST", "/v1/platform/tenants", {
					payload: { ...base, rpname: "typo" },
				})
			).statusCode,
		).toBe(400);
		expect(
			(await ctx.db.select().from(tenants).where(eq(tenants.slug, "bad")))
				.length,
		).toBe(0);
	});

	it("refuses a duplicate slug, and an origin another tenant claims", async () => {
		const dupSlug = await op("POST", "/v1/platform/tenants", {
			payload: {
				slug: TENANT_A.slug,
				walletOrigin: "http://wallet-other.localhost",
				rpName: "x",
				openRegistration: true,
			},
		});
		expect(dupSlug.statusCode).toBe(409);
		expect(dupSlug.json()).toMatchObject({ error: "conflict", field: "slug" });
		const claimed = await op("POST", "/v1/platform/tenants", {
			payload: {
				slug: "copycat",
				walletOrigin: TENANT_A.walletOrigin,
				rpName: "x",
				openRegistration: true,
			},
		});
		expect(claimed.statusCode).toBe(409);
		expect(claimed.json()).toMatchObject({
			error: "origin-claimed",
			origin: TENANT_A.walletOrigin,
			slug: TENANT_A.slug,
		});
	});

	it("lets exactly one of two concurrent creates claiming one origin win", async () => {
		const payload = (slug: string) => ({
			slug,
			walletOrigin: "http://wallet-contested.localhost",
			rpName: slug,
			openRegistration: true,
		});
		const results = await Promise.all([
			op("POST", "/v1/platform/tenants", { payload: payload("one") }),
			op("POST", "/v1/platform/tenants", { payload: payload("two") }),
		]);
		expect(results.map((res) => res.statusCode).sort()).toEqual([201, 409]);
		const conflict = results.find((res) => res.statusCode === 409);
		assert(conflict, "expected a 409 response");
		expect(conflict.json().error).toBe("origin-claimed");
	});

	it("lets two tenants share a CORS origin", async () => {
		await createTenant({ corsOrigins: ["https://shared-dapp.example"] });
		await createTenant({ corsOrigins: ["https://shared-dapp.example"] });
	});
});

describe("read", () => {
	it("lists newest first, hides deleted tenants unless asked for, and 404s an unknown slug", async () => {
		const list = (await op("GET", "/v1/platform/tenants")).json().tenants as {
			slug: string;
			createdAt: string;
			status: string;
			users: number;
		}[];
		expect(list.map((t) => t.slug)).toEqual(
			expect.arrayContaining([TENANT_A.slug, TENANT_B.slug, "runtime"]),
		);
		const times = list.map((t) => Date.parse(t.createdAt));
		expect([...times].sort((a, b) => b - a)).toEqual(times);
		expect(list.every((t) => t.status !== "deleted")).toBe(true);
		expect((await op("GET", "/v1/platform/tenants/nope")).statusCode).toBe(404);
	});
});

describe("update", () => {
	it("requires If-Match, refuses a stale version with the current one, and bumps the version", async () => {
		const { tenant } = await createTenant();
		const url = `/v1/platform/tenants/${tenant.slug}`;
		expect(
			(await op("PATCH", url, { payload: { rpName: "New" } })).statusCode,
		).toBe(428);
		const stale = await op("PATCH", url, {
			payload: { rpName: "New" },
			headers: { "if-match": '"7"' },
		});
		expect(stale.statusCode).toBe(412);
		expect(stale.json()).toMatchObject({
			error: "version-mismatch",
			version: 1,
		});
		const ok = await op("PATCH", url, {
			payload: { rpName: "New", corsOrigins: ["https://dapp.example"] },
			headers: { "if-match": '"1"' },
		});
		expect(ok.statusCode).toBe(200);
		expect(ok.headers.etag).toBe('"2"');
		expect(ok.json()).toMatchObject({
			rpName: "New",
			corsOrigins: ["https://dapp.example"],
			version: 2,
		});
		const entries = await historyOf(tenant.id);
		expect(entries.at(-1)).toMatchObject({
			action: "update",
			before: expect.objectContaining({ rpName: tenant.slug }),
			after: expect.objectContaining({ rpName: "New" }),
		});
	});

	it("gives one of two concurrent edits at the same version a 412", async () => {
		const { tenant } = await createTenant();
		const edit = (rpName: string) =>
			op("PATCH", `/v1/platform/tenants/${tenant.slug}`, {
				payload: { rpName },
				headers: { "if-match": '"1"' },
			});
		const results = await Promise.all([edit("A"), edit("B")]);
		expect(results.map((res) => res.statusCode).sort()).toEqual([200, 412]);
	});

	it("refuses identity fields with 422 and invariant violations of the merged result with 400", async () => {
		const { tenant } = await createTenant();
		const url = `/v1/platform/tenants/${tenant.slug}`;
		const immutable = await op("PATCH", url, {
			payload: { walletOrigin: "http://elsewhere.localhost" },
			headers: { "if-match": '"1"' },
		});
		expect(immutable.statusCode).toBe(422);
		expect(immutable.json()).toMatchObject({
			error: "immutable-field",
			fields: ["walletOrigin"],
		});
		const keyless = await op("PATCH", url, {
			payload: { openRegistration: false },
			headers: { "if-match": '"1"' },
		});
		expect(keyless.statusCode).toBe(400);
		expect(keyless.json().issues).toEqual([
			expect.objectContaining({ path: "/adminKeys" }),
		]);
		const [row] = await ctx.db
			.select()
			.from(tenants)
			.where(eq(tenants.id, tenant.id));
		expect(row).toMatchObject({ openRegistration: true, version: 1 });
	});

	it("refuses an edit claiming an origin another tenant holds", async () => {
		const { tenant } = await createTenant({ slug: "claimer" });
		// a second tenant whose wallet origin sits under the first tenant's rpId
		await createTenant({
			slug: "holder",
			walletOrigin: "http://pay.wallet-claimer.localhost",
		});
		const res = await op("PATCH", "/v1/platform/tenants/claimer", {
			payload: { expectedOrigins: ["http://pay.wallet-claimer.localhost"] },
			headers: { "if-match": `"${tenant.version}"` },
		});
		expect(res.statusCode).toBe(409);
		expect(res.json()).toMatchObject({
			error: "origin-claimed",
			origin: "http://pay.wallet-claimer.localhost",
			slug: "holder",
		});
	});
});

describe("member invites (openspec member-invites)", () => {
	it("are off for a new tenant", async () => {
		const { tenant } = await createTenant();
		const read = await op("GET", `/v1/platform/tenants/${tenant.slug}`);
		expect(
			(read.json() as { tenant: { memberInvites: unknown } }).tenant
				.memberInvites,
		).toEqual({ enabled: false, ttlSeconds: 604800, fingerprintCheck: true });
	});

	it("a platform admin turns them on with If-Match, and the history records it", async () => {
		const { tenant } = await createTenant();
		const res = await op("PATCH", `/v1/platform/tenants/${tenant.slug}`, {
			payload: { memberInvites: { enabled: true } },
			headers: { "if-match": `"${tenant.version}"` },
		});
		expect(res.statusCode, res.body).toBe(200);
		expect((res.json() as { memberInvites: unknown }).memberInvites).toEqual({
			enabled: true,
			ttlSeconds: 604800,
			fingerprintCheck: true,
		});
		const history = await historyOf(tenant.id);
		expect(history.at(-1)?.action).toBe("update");
	});

	it("keeps the stored lifetime when a PATCH changes only enabled", async () => {
		const { tenant } = await createTenant();
		const set = await op("PATCH", `/v1/platform/tenants/${tenant.slug}`, {
			payload: { memberInvites: { enabled: true, ttlSeconds: 86400 } },
			headers: { "if-match": `"${tenant.version}"` },
		});
		expect(set.statusCode, set.body).toBe(200);
		const version = (set.json() as { version: number }).version;
		const off = await op("PATCH", `/v1/platform/tenants/${tenant.slug}`, {
			payload: { memberInvites: { enabled: false } },
			headers: { "if-match": `"${version}"` },
		});
		expect(off.statusCode, off.body).toBe(200);
		expect((off.json() as { memberInvites: unknown }).memberInvites).toEqual({
			enabled: false,
			ttlSeconds: 86400,
			fingerprintCheck: true,
		});
	});

	it("turns the fingerprint check off only when asked, keeps it off over other changes, and records it", async () => {
		const { tenant } = await createTenant();
		let version = tenant.version;
		const patch = async (memberInvites: Record<string, unknown>) => {
			const res = await op("PATCH", `/v1/platform/tenants/${tenant.slug}`, {
				payload: { memberInvites },
				headers: { "if-match": `"${version}"` },
			});
			expect(res.statusCode, res.body).toBe(200);
			const body = res.json() as {
				version: number;
				memberInvites: Record<string, unknown>;
			};
			version = body.version;
			return body.memberInvites;
		};
		expect(await patch({ enabled: true })).toMatchObject({
			fingerprintCheck: true,
		});
		expect(await patch({ fingerprintCheck: false })).toEqual({
			enabled: true,
			ttlSeconds: 604800,
			fingerprintCheck: false,
		});
		expect((await historyOf(tenant.id)).at(-1)?.action).toBe("update");
		await patch({ enabled: false });
		expect(await patch({ enabled: true })).toMatchObject({
			fingerprintCheck: false,
		});
		expect(await patch({ fingerprintCheck: true })).toMatchObject({
			fingerprintCheck: true,
		});
	});

	it("stores the fingerprint check only when it is off, so a rollback leaves other tenants' invites on", async () => {
		const { tenant } = await createTenant();
		let version = tenant.version;
		const storedAfter = async (payload: Record<string, unknown>) => {
			const res = await op("PATCH", `/v1/platform/tenants/${tenant.slug}`, {
				payload,
				headers: { "if-match": `"${version}"` },
			});
			expect(res.statusCode, res.body).toBe(200);
			version = (res.json() as { version: number }).version;
			const [row] = await ctx.db
				.select({ memberInvites: tenants.memberInvites })
				.from(tenants)
				.where(eq(tenants.id, tenant.id));
			return row.memberInvites;
		};
		const on = { enabled: true, ttlSeconds: 604800 };
		expect(await storedAfter({ memberInvites: { enabled: true } })).toEqual(on);
		expect(await storedAfter({ rpName: "Renamed" })).toEqual(on);
		expect(
			await storedAfter({ memberInvites: { fingerprintCheck: false } }),
		).toEqual({ ...on, fingerprintCheck: false });
		expect(
			await storedAfter({ memberInvites: { fingerprintCheck: true } }),
		).toEqual(on);
	});

	it("refuses a fingerprint check that is not true or false", async () => {
		const { tenant } = await createTenant();
		const res = await op("PATCH", `/v1/platform/tenants/${tenant.slug}`, {
			payload: { memberInvites: { fingerprintCheck: "off" } },
			headers: { "if-match": `"${tenant.version}"` },
		});
		expect(res.statusCode).toBe(400);
	});

	it("refuses a lifetime outside one hour to thirty days", async () => {
		const { tenant } = await createTenant();
		for (const ttlSeconds of [60, 40 * 86400]) {
			const res = await op("PATCH", `/v1/platform/tenants/${tenant.slug}`, {
				payload: { memberInvites: { enabled: true, ttlSeconds } },
				headers: { "if-match": `"${tenant.version}"` },
			});
			expect(res.statusCode).toBe(400);
		}
	});
});

describe("no seed-managed tenants", () => {
	it("Tenant fixtures are ordinary tenants: every write is allowed", async () => {
		const [beta] = await ctx.db
			.select()
			.from(tenants)
			.where(eq(tenants.slug, TENANT_B.slug));
		const res = await op("PATCH", `/v1/platform/tenants/${TENANT_B.slug}`, {
			payload: { rpName: "Beta, edited" },
			headers: { "if-match": `"${beta.version}"` },
		});
		expect(res.statusCode).toBe(200);
	});

	it("has no adopt route any more", async () => {
		expect(
			(await op("POST", `/v1/platform/tenants/${TENANT_A.slug}/adopt`))
				.statusCode,
		).toBe(404);
	});
});

describe("lifecycle", () => {
	it("suspends with a required reason, refuses impossible transitions, and serialises concurrent ones", async () => {
		const { tenant } = await createTenant();
		expect(
			(
				await op("POST", `/v1/platform/tenants/${tenant.slug}/suspend`, {
					payload: {},
				})
			).statusCode,
		).toBe(400);
		expect(
			(await op("POST", `/v1/platform/tenants/${tenant.slug}/resume`)).json()
				.error,
		).toBe("invalid-transition");
		const results = await Promise.all([
			suspend(tenant.slug),
			suspend(tenant.slug),
		]);
		expect(results.map((res) => res.statusCode).sort()).toEqual([200, 409]);
		const entries = await historyOf(tenant.id);
		expect(entries.at(-1)).toMatchObject({
			action: "suspend",
			actor: ACTOR,
			detail: { reason: "test" },
		});
	});

	it("refuses to delete an active tenant", async () => {
		const { tenant } = await createTenant();
		expect((await remove(tenant.slug)).json().error).toBe(
			"tenant-not-suspended",
		);
	});

	it("refuses to trust a ledger that was never synced", async () => {
		const { tenant } = await createTenant();
		await suspend(tenant.slug);
		const res = await remove(tenant.slug);
		expect(res.statusCode).toBe(409);
		expect(res.json()).toMatchObject({
			error: "ledger-stale",
			chains: [{ chainId: CHAIN_ID, headBlock: "0", lastSyncedBlock: null }],
		});
	});

	describe("with a synced ledger", () => {
		beforeAll(async () => {
			await ctx.db
				.insert(paymasterState)
				.values({
					chainId: CHAIN_ID,
					paymasterAddress: TEST_PAYMASTER_ADDRESS.toLowerCase(),
					lastSyncedBlock: 0n,
				})
				.onConflictDoNothing();
		});

		it("refuses while the tenant has funds, with the figures", async () => {
			const { tenant } = await createTenant();
			await suspend(tenant.slug);
			await ctx.db.insert(paymasterTenants).values({
				tenantId: tenant.id,
				chainId: CHAIN_ID,
				paymasterAddress: TEST_PAYMASTER_ADDRESS.toLowerCase(),
				balanceWei: "100",
				lastSyncedBlock: 0n,
			});
			const res = await remove(tenant.slug);
			expect(res.statusCode).toBe(409);
			expect(res.json()).toMatchObject({
				error: "tenant-has-funds",
				chains: [
					{
						chainId: CHAIN_ID,
						balanceWei: "100",
						deficitWei: "0",
						lastSyncedBlock: "0",
					},
				],
			});
		});

		it("refuses while a reservation is open, and ignores one that expired unswept", async () => {
			const { tenant } = await createTenant();
			await suspend(tenant.slug);
			const reservation = {
				tenantId: tenant.id,
				chainId: CHAIN_ID,
				sender: "0x1111111111111111111111111111111111111111",
				nonce: "0",
				maxCostWei: "1",
				feeWei: "0",
				overheadWei: "0",
				totalWei: "1",
				state: "reserved" as const,
			};
			const [open] = await ctx.db
				.insert(sponsorshipReservations)
				.values({ ...reservation, expiresAt: new Date(Date.now() + 60_000) })
				.returning();
			expect((await remove(tenant.slug)).json().error).toBe(
				"tenant-has-reservations",
			);
			// still 'reserved' — no watcher swept it — but past its expiry
			await ctx.db
				.update(sponsorshipReservations)
				.set({ expiresAt: new Date(Date.now() - 1000) })
				.where(eq(sponsorshipReservations.id, open.id));
			expect((await remove(tenant.slug)).statusCode).toBe(204);
		});

		it("tombstones: sessions and keys go, users stay, and the identity is never reusable", async () => {
			const { tenant, adminKeys } = await createTenant({
				adminKeys: [{ label: "k" }],
			});
			// a user with a live session on the tenant
			const auth = createAuthenticator();
			const options = await ctx.app.inject({
				method: "POST",
				url: "/v1/webauthn/options",
				headers: { origin: tenant.walletOrigin },
				payload: { externalUserId: "doomed-user", kind: "registration" },
			});
			const registered = await ctx.app.inject({
				method: "POST",
				url: "/v1/webauthn/registration/verify",
				headers: { origin: tenant.walletOrigin },
				payload: {
					externalUserId: "doomed-user",
					response: makeRegistrationResponse(auth, {
						challenge: options.json().challenge,
						origin: tenant.walletOrigin,
						rpId: tenant.rpId,
					}),
				},
			});
			expect(registered.statusCode).toBe(200);

			await suspend(tenant.slug);
			expect((await remove(tenant.slug)).statusCode).toBe(204);

			const [user] = await ctx.db
				.select()
				.from(users)
				.where(eq(users.tenantId, tenant.id));
			expect(user).toBeDefined();
			expect(
				await ctx.db
					.select()
					.from(sessions)
					.where(eq(sessions.userId, user.id)),
			).toEqual([]);
			expect(
				await ctx.db
					.select()
					.from(tenantAdminKeys)
					.where(eq(tenantAdminKeys.tenantId, tenant.id)),
			).toEqual([]);
			expect(
				(
					await ctx.app.inject({
						method: "GET",
						url: "/v1/admin/ror-origins",
						headers: { authorization: `Bearer ${adminKeys[0].key}` },
					})
				).statusCode,
			).toBe(401);

			const listed = (await op("GET", "/v1/platform/tenants"))
				.json()
				.tenants.map((t: { slug: string }) => t.slug);
			expect(listed).not.toContain(tenant.slug);
			const deleted = (await op("GET", "/v1/platform/tenants?status=deleted"))
				.json()
				.tenants.map((t: { slug: string }) => t.slug);
			expect(deleted).toContain(tenant.slug);

			const again = (payload: Record<string, unknown>) =>
				op("POST", "/v1/platform/tenants", {
					payload: { rpName: "again", openRegistration: true, ...payload },
				});
			expect(
				(
					await again({
						slug: tenant.slug,
						walletOrigin: "http://wallet-fresh.localhost",
					})
				).json(),
			).toMatchObject({ error: "conflict", field: "slug" });
			expect(
				(
					await again({
						slug: "fresh-origin-reuse",
						walletOrigin: tenant.walletOrigin,
					})
				).json(),
			).toMatchObject({ error: "origin-claimed", slug: tenant.slug });
			expect(
				(
					await again({
						slug: "fresh-id-reuse",
						walletOrigin: "http://wallet-fresh-id.localhost",
						id: tenant.id,
					})
				).json(),
			).toMatchObject({ error: "conflict", field: "id" });
			expect(
				(await op("POST", `/v1/platform/tenants/${tenant.slug}/resume`)).json()
					.error,
			).toBe("invalid-transition");

			const entries = await historyOf(tenant.id);
			expect(entries.at(-1)).toMatchObject({
				action: "delete",
				actor: ACTOR,
				detail: { removed: expect.objectContaining({ sessions: 1 }) },
			});
		});
	});

	it("deletes a never-sponsored tenant on a deployment that does not sponsor", async () => {
		const { tenant } = await createTenant();
		await suspend(tenant.slug);
		const unsponsored = await buildApp({
			config: { ...ctx.config, SPONSORSHIP_ENABLED: false },
			db: ctx.db,
		});
		try {
			expect((await remove(tenant.slug, unsponsored)).statusCode).toBe(204);
		} finally {
			await unsponsored.close();
		}
	});
});

describe("admin keys", () => {
	it("issues and revokes keys, never the last key of a closed tenant", async () => {
		const { tenant, adminKeys } = await createTenant({
			openRegistration: false,
			adminKeys: [{ label: "only" }],
		});
		const url = `/v1/platform/tenants/${tenant.slug}/admin-keys`;
		const last = await op("DELETE", `${url}/${adminKeys[0].id}`);
		expect(last.statusCode).toBe(409);
		expect(last.json().error).toBe("last-admin-key");
		expect(
			(
				await ctx.app.inject({
					method: "GET",
					url: "/v1/admin/ror-origins",
					headers: { authorization: `Bearer ${adminKeys[0].key}` },
				})
			).statusCode,
		).toBe(200);

		const issued = await op("POST", url, { payload: { label: "second" } });
		expect(issued.statusCode).toBe(201);
		expect(issued.json().key).toMatch(/^gak_/);
		expect((await op("DELETE", `${url}/${adminKeys[0].id}`)).statusCode).toBe(
			204,
		);
		expect(
			(
				await ctx.app.inject({
					method: "GET",
					url: "/v1/admin/ror-origins",
					headers: { authorization: `Bearer ${adminKeys[0].key}` },
				})
			).statusCode,
		).toBe(401);
		expect(
			(await op("DELETE", `${url}/00000000-0000-4000-8000-000000000000`))
				.statusCode,
		).toBe(404);

		const actions = (await historyOf(tenant.id)).map((entry) => entry.action);
		expect(actions).toEqual(["create", "admin-key-issue", "admin-key-revoke"]);
	});

	it("issues no key for a suspended tenant", async () => {
		const { tenant } = await createTenant();
		await suspend(tenant.slug);
		expect(
			(
				await op("POST", `/v1/platform/tenants/${tenant.slug}/admin-keys`, {
					payload: { label: "x" },
				})
			).json().error,
		).toBe("invalid-transition");
	});
});

describe("history", () => {
	it("pages newest first, 50 at a time", async () => {
		const { tenant } = await createTenant();
		for (let i = 0; i < 30; i++) {
			await suspend(tenant.slug);
			await op("POST", `/v1/platform/tenants/${tenant.slug}/resume`);
		}
		const first = (
			await op("GET", `/v1/platform/tenants/${tenant.slug}/history`)
		).json();
		expect(first.entries).toHaveLength(50);
		expect(first.entries[0].action).toBe("resume");
		expect(first.nextCursor).toEqual(expect.any(String));
		const second = (
			await op(
				"GET",
				`/v1/platform/tenants/${tenant.slug}/history?cursor=${first.nextCursor}`,
			)
		).json();
		expect(second.entries).toHaveLength(11);
		expect(second.entries.at(-1).action).toBe("create");
		expect(second.nextCursor).toBeNull();
		// No entry is on both pages.
		const ids = [...first.entries, ...second.entries].map(
			(entry: { id: string }) => entry.id,
		);
		expect(new Set(ids).size).toBe(61);

		const small = (
			await op("GET", `/v1/platform/tenants/${tenant.slug}/history?limit=3`)
		).json();
		expect(small.entries.map((entry: { id: string }) => entry.id)).toEqual(
			ids.slice(0, 3),
		);
	});

	it("refuses a malformed cursor and the former before parameter with 400 validation", async () => {
		const { tenant } = await createTenant();
		for (const query of [
			"cursor=not-a-cursor",
			"before=00000000-0000-4000-8000-000000000000",
		]) {
			const res = await op(
				"GET",
				`/v1/platform/tenants/${tenant.slug}/history?${query}`,
			);
			expect(res.statusCode, query).toBe(400);
			expect(res.json(), query).toMatchObject({ error: "validation" });
			if (query.startsWith("before"))
				expect(JSON.stringify(res.json())).toContain("before");
		}
	});
});

describe("rate limit", () => {
	it("limits each admin session, leaving another admin unaffected", async () => {
		const limited = await buildApp({
			config: { ...ctx.config, PLATFORM_RATE_LIMIT_PER_MINUTE: 3 },
			db: ctx.db,
		});
		try {
			const first = await platformSignIn(limited);
			const codes = [];
			for (let i = 0; i < 4; i++)
				codes.push(
					(await op("GET", "/v1/platform/tenants", { as: first, app: limited }))
						.statusCode,
				);
			expect(codes).toEqual([200, 200, 200, 429]);
			const second = await platformSignIn(limited, SECOND_ADMIN);
			expect(
				(await op("GET", "/v1/platform/tenants", { as: second, app: limited }))
					.statusCode,
			).toBe(200);
		} finally {
			await limited.close();
		}
	});
});
