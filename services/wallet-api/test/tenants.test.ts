import { describe, expect, it } from "vitest";
import {
	parseTenantFixtures,
	tenantFixturesSchema,
} from "../src/services/tenant-fixtures.js";
import {
	mergePolicy,
	tenantPolicySchema,
} from "../src/services/tenant-policy.js";
import {
	checkTenantInvariants,
	type Tenant,
	tenantCreateSchema,
	tenantPatchSchema,
	validateTenantUpdate,
} from "../src/services/tenant-schema.js";

/** One fixture through the full parser, the way the fixture loader takes it. */
const validateTenantFixture = (input: object) =>
	parseTenantFixtures(JSON.stringify([input]))[0];

/**
 * The RP/origin invariant (specs/DEVELOPER-GUIDE.md §1) is enforced on the
 * tenant WRITE path — a row that violates it must be impossible to create. These are
 * pure validator tests; the write-path half lives in tenant-fixtures.test.ts and platform-tenants.test.ts.
 */
describe("tenant validation (V11)", () => {
	const base = {
		slug: "acme",
		walletOrigin: "https://wallet.acme.app",
		rpName: "Acme Wallet",
		openRegistration: true,
	};

	it("accepts a minimal tenant and derives rpId from the wallet origin host", () => {
		const tenant = validateTenantFixture(base);
		expect(tenant.rpId).toBe("wallet.acme.app");
		// walletOrigin is auto-included in expectedOrigins
		expect(tenant.expectedOrigins).toContain("https://wallet.acme.app");
	});

	it("rejects an expectedOrigins entry whose host is not at-or-under the rpId", () => {
		expect(() =>
			validateTenantFixture({
				...base,
				expectedOrigins: ["https://evil.example.com"],
			}),
		).toThrow(/not valid for rpId/);
	});

	it("accepts subdomain expectedOrigins", () => {
		const tenant = validateTenantFixture({
			...base,
			expectedOrigins: ["https://pay.wallet.acme.app"],
		});
		expect(tenant.expectedOrigins).toEqual(
			expect.arrayContaining([
				"https://wallet.acme.app",
				"https://pay.wallet.acme.app",
			]),
		);
	});

	it("rejects an rpId that is not the wallet origin host (D1: wallet-host rule)", () => {
		expect(() => validateTenantFixture({ ...base, rpId: "acme.app" })).toThrow(
			/must equal the walletOrigin host/,
		);
	});

	it("rejects a walletOrigin that is not a bare origin", () => {
		expect(() =>
			validateTenantFixture({
				...base,
				walletOrigin: "https://wallet.acme.app/path",
			}),
		).toThrow(/bare origin/);
	});

	it("requires admin keys when registration is closed", () => {
		expect(() =>
			validateTenantFixture({ ...base, openRegistration: false }),
		).toThrow(/adminKeys is required/);
		expect(() =>
			validateTenantFixture({
				...base,
				openRegistration: false,
				adminKeys: ["long-enough-admin-key"],
			}),
		).not.toThrow();
	});

	it("rejects unknown policy fields and malformed bigint strings", () => {
		expect(() =>
			validateTenantFixture({ ...base, policy: { maxCallGas: "0x123" } }),
		).toThrow(/decimal string/);
		expect(() =>
			validateTenantFixture({ ...base, policy: { totallyUnknown: true } }),
		).toThrow();
	});

	it("rejects duplicate slugs, origins and admin keys across the fixture array", () => {
		const other = {
			...base,
			slug: "other",
			walletOrigin: "https://wallet.other.app",
		};
		expect(
			tenantFixturesSchema.safeParse([base, { ...other, slug: "acme" }])
				.success,
		).toBe(false);
		expect(
			tenantFixturesSchema.safeParse([
				base,
				{ ...other, walletOrigin: base.walletOrigin },
			]).success,
		).toBe(false);
		const sharedKey = "shared-key-16-chars-min";
		expect(
			tenantFixturesSchema.safeParse([
				{ ...base, adminKeys: [sharedKey] },
				{ ...other, adminKeys: [sharedKey] },
			]).success,
		).toBe(false);
	});
});

describe("one validator for every tenant write (admin-tenant-lifecycle)", () => {
	const base = {
		slug: "acme",
		walletOrigin: "https://wallet.acme.app",
		rpName: "Acme Wallet",
		openRegistration: true,
	};

	it("refuses an unknown field on the fixture, create and patch paths alike", () => {
		expect(() => validateTenantFixture({ ...base, rpname: "typo" })).toThrow(
			/Unrecognized key/,
		);
		expect(
			tenantCreateSchema.safeParse({ ...base, rpname: "typo" }).success,
		).toBe(false);
		expect(tenantPatchSchema.safeParse({ rpname: "typo" }).success).toBe(false);
	});

	it("applies the same invariants to an admin create as to a fixture", () => {
		const create = (input: object) =>
			tenantCreateSchema.safeParse({ ...base, ...input });
		expect(create({ rpId: "acme.app" }).error?.issues[0]).toMatchObject({
			path: ["rpId"],
		});
		expect(
			create({ expectedOrigins: ["https://evil.example.com"] }).error
				?.issues[0],
		).toMatchObject({ path: ["expectedOrigins"] });
		expect(create({ openRegistration: false }).error?.issues[0]).toMatchObject({
			path: ["adminKeys"],
		});
		expect(
			create({ openRegistration: false, adminKeys: [{ label: "ops" }] })
				.success,
		).toBe(true);
	});

	it("normalises a create the way a fixture is normalised", () => {
		const created = tenantCreateSchema.parse(base);
		expect(created.rpId).toBe("wallet.acme.app");
		expect(created.expectedOrigins).toEqual(["https://wallet.acme.app"]);
	});

	it("reports a malformed origin once, from the field schema, without the invariant check throwing", () => {
		const parsed = tenantCreateSchema.safeParse({
			...base,
			walletOrigin: "not a url",
		});
		expect(parsed.success).toBe(false);
		expect(parsed.error?.issues).toHaveLength(1);
		expect(
			checkTenantInvariants(
				{
					walletOrigin: "not a url",
					expectedOrigins: [],
					openRegistration: true,
				},
				{ adminKeyCount: 0 },
			),
		).toEqual([]);
	});

	it("a patch is validated as the merged result, with the stored admin-key count", () => {
		const stored = {
			...base,
			id: "00000000-0000-4000-8000-000000000001",
			rpId: "wallet.acme.app",
			expectedOrigins: ["https://wallet.acme.app"],
			allowedDappOrigins: [],
			corsOrigins: [],
			policy: {},
			branding: {},
		} as unknown as Tenant;
		const closed = validateTenantUpdate(
			stored,
			{ openRegistration: false },
			{ adminKeyCount: 0 },
		);
		expect(closed.ok).toBe(false);
		expect(closed.ok === false && closed.issues[0].path).toEqual(["adminKeys"]);
		expect(
			validateTenantUpdate(
				stored,
				{ openRegistration: false },
				{ adminKeyCount: 1 },
			).ok,
		).toBe(true);
		const outside = validateTenantUpdate(
			stored,
			{ expectedOrigins: ["https://evil.example.com"] },
			{ adminKeyCount: 1 },
		);
		expect(outside.ok === false && outside.issues[0].path).toEqual([
			"expectedOrigins",
		]);
		// replacing expectedOrigins never drops the wallet origin itself
		const replaced = validateTenantUpdate(
			stored,
			{ expectedOrigins: ["https://pay.wallet.acme.app"] },
			{ adminKeyCount: 1 },
		);
		expect(replaced.ok && replaced.fields.expectedOrigins).toEqual([
			"https://wallet.acme.app",
			"https://pay.wallet.acme.app",
		]);
	});

	it("a patch keeps every field it omits, and an explicit empty value still replaces", () => {
		// zod 4 applies a default inside .partial(); a default in the patch schema would reset
		// every omitted field to it.
		expect(tenantPatchSchema.parse({})).toEqual({});
		const stored = {
			...base,
			id: "00000000-0000-4000-8000-000000000001",
			rpId: "wallet.acme.app",
			expectedOrigins: [
				"https://wallet.acme.app",
				"https://pay.wallet.acme.app",
			],
			allowedDappOrigins: ["https://dapp.example.com"],
			corsOrigins: ["https://dapp.example.com"],
			policy: { maxCallGas: "1000000" },
			branding: { color: "#000000" },
		} as unknown as Tenant;
		const renamed = validateTenantUpdate(
			stored,
			tenantPatchSchema.parse({ rpName: "Acme" }),
			{ adminKeyCount: 0 },
		);
		expect(renamed.ok && renamed.fields).toMatchObject({
			rpName: "Acme",
			expectedOrigins: [
				"https://wallet.acme.app",
				"https://pay.wallet.acme.app",
			],
			allowedDappOrigins: ["https://dapp.example.com"],
			corsOrigins: ["https://dapp.example.com"],
			openRegistration: true,
			policy: { maxCallGas: "1000000" },
			branding: { color: "#000000" },
		});
		const emptied = validateTenantUpdate(
			stored,
			tenantPatchSchema.parse({
				allowedDappOrigins: [],
				corsOrigins: [],
				policy: {},
				branding: {},
			}),
			{ adminKeyCount: 0 },
		);
		expect(emptied.ok).toBe(true);
		if (!emptied.ok) return;
		// toEqual, not toMatchObject: toMatchObject accepts any object for {}.
		expect(emptied.fields.allowedDappOrigins).toEqual([]);
		expect(emptied.fields.corsOrigins).toEqual([]);
		expect(emptied.fields.policy).toEqual({});
		expect(emptied.fields.branding).toEqual({});
	});

	it("names a perChain key that is not a chain id", () => {
		const parsed = tenantPatchSchema.safeParse({
			policy: { perChain: { base: {} } },
		});
		expect(parsed.success).toBe(false);
		expect(parsed.error?.issues).toEqual([
			expect.objectContaining({
				path: ["policy", "perChain", "base"],
				message: "perChain keys are chain ids",
			}),
		]);
	});

	it('refuses an empty allowlist on every write path: "any" is the recorded choice (G6 R5)', () => {
		const policy = { perChain: { "8453": { allowedTargets: [] } } };
		for (const parsed of [
			tenantCreateSchema.safeParse({ ...base, policy }),
			tenantPatchSchema.safeParse({ policy }),
		]) {
			expect(parsed.success).toBe(false);
			expect(parsed.error?.issues.map((i) => i.message).join(" ")).toMatch(
				/send "any"/,
			);
		}
		expect(() => validateTenantFixture({ ...base, policy })).toThrow(
			/send "any"/,
		);
		const any = tenantPatchSchema.parse({
			policy: {
				perChain: {
					"8453": {
						allowedTargets: "any",
						allowedPaymasters: ["0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
					},
				},
			},
		});
		expect(any.policy?.perChain?.["8453"]).toEqual({
			allowedTargets: "any",
			allowedPaymasters: ["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
		});
	});

	it("a patch that leaves the policy alone is not refused for a stored pre-G6 empty allowlist", () => {
		const stored = {
			...base,
			id: "00000000-0000-4000-8000-000000000001",
			rpId: "wallet.acme.app",
			expectedOrigins: ["https://wallet.acme.app"],
			allowedDappOrigins: [],
			corsOrigins: [],
			policy: { perChain: { "8453": { allowedPaymasters: [] } } },
			branding: {},
		} as unknown as Tenant;
		const renamed = validateTenantUpdate(
			stored,
			{ rpName: "Acme" },
			{ adminKeyCount: 0 },
		);
		expect(renamed.ok).toBe(true);
		// and the next write stores the explicit choice it meant
		expect(renamed.ok && renamed.fields.policy.perChain?.["8453"]).toEqual({
			allowedPaymasters: "any",
		});
	});

	it("refuses fixtures in which one entry claims an origin another entry claims", () => {
		const other = {
			...base,
			slug: "other",
			walletOrigin: "https://pay.wallet.acme.app",
		};
		const parsed = tenantFixturesSchema.safeParse([
			{ ...base, expectedOrigins: ["https://pay.wallet.acme.app"] },
			{ ...other, rpId: undefined },
		]);
		expect(parsed.success).toBe(false);
		expect(parsed.error?.issues.map((issue) => issue.message)).toContainEqual(
			expect.stringMatching(/claimed by both "acme" and "other"/),
		);
	});

	it("lets two tenants share a CORS or dApp origin, which are not claims", () => {
		const other = {
			...base,
			slug: "other",
			walletOrigin: "https://wallet.other.app",
		};
		const dapp = "https://dapp.example.com";
		expect(
			tenantFixturesSchema.safeParse([
				{ ...base, corsOrigins: [dapp], allowedDappOrigins: [dapp] },
				{ ...other, corsOrigins: [dapp], allowedDappOrigins: [dapp] },
			]).success,
		).toBe(true);
	});
});

describe("mergePolicy", () => {
	const defaults = {
		maxCallGas: 5_000_000n,
		maxVerificationGas: 5_000_000n,
		maxPreVerificationGas: 10_000_000n,
		maxPaymasterVerificationGas: 1_000_000n,
		maxPaymasterPostOpGas: 1_000_000n,
		maxFeePerGas: 500_000_000_000n,
		maxPriorityFeePerGas: 500_000_000_000n,
		allowedTargets: [] as string[],
		allowedPaymasters: [] as string[],
	};

	it("overrides only the fields present in the tenant policy", () => {
		const merged = mergePolicy(defaults, { maxCallGas: "1000000" }, 31337);
		expect(merged.maxCallGas).toBe(1_000_000n);
		expect(merged.maxVerificationGas).toBe(5_000_000n);
		expect(merged.allowedTargets).toEqual([]);
	});

	it("address-valued policy resolves from perChain[chainId] only — never across chains (MC-61)", () => {
		const policy = {
			perChain: {
				"31337": {
					allowedPaymasters: ["0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
					maxCallGas: "777",
				},
				"31338": {
					allowedTargets: ["0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"],
				},
			},
		};
		const onA = mergePolicy(defaults, policy, 31337);
		expect(onA.allowedPaymasters).toEqual([
			"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		]); // lowercased
		expect(onA.allowedTargets).toEqual([]); // 31338's targets do NOT leak to 31337
		expect(onA.maxCallGas).toBe(777n);
		const onB = mergePolicy(defaults, policy, 31338);
		expect(onB.allowedTargets).toEqual([
			"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		]);
		expect(onB.allowedPaymasters).toEqual([]); // 31337's paymasters do NOT leak to 31338
		expect(onB.maxCallGas).toBe(5_000_000n); // numeric caps fall back per chain
	});

	it("the schema cannot express a chain-agnostic address allowlist (S6)", () => {
		// allowedTargets at the tenant BASE level is rejected outright — the violation is
		// unrepresentable rather than prevented by a resolution rule.
		const merged = mergePolicy(
			defaults,
			{ allowedTargets: ["0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] },
			31337,
		);
		// unparseable → fails closed (G6): the tenant-policy rule refuses every operation
		expect(merged.tenantPolicyError).toMatch(/allowedTargets/);
	});

	it("uses the defaults for an empty stored policy", () => {
		const empty = mergePolicy(defaults, {}, 31337);
		expect(empty).toMatchObject({ maxCallGas: 5_000_000n });
		expect(empty.tenantPolicyError).toBeUndefined();
		expect(
			mergePolicy(defaults, null, 31337).tenantPolicyError,
		).toBeUndefined();
	});

	it("fails closed for an unparseable stored policy instead of applying the defaults (G6 R4)", () => {
		for (const broken of [
			{ maxCallGas: 12345 }, // wrong type
			{ totallyUnknown: true },
			{ perChain: { "31337": { allowedTargets: ["not-an-address"] } } },
			"not an object",
		]) {
			const merged = mergePolicy(defaults, broken, 31337);
			expect(merged.tenantPolicyError, JSON.stringify(broken)).toBeTruthy();
		}
		expect(
			mergePolicy(defaults, { maxCallGas: 12345 }, 31337).tenantPolicyError,
		).toMatch(/^maxCallGas: /);
	});

	it('resolves "any" as no restriction, and still inherits an absent allowlist', () => {
		const chainDefaults = {
			...defaults,
			allowedTargets: ["0xcccccccccccccccccccccccccccccccccccccccc"],
			allowedPaymasters: ["0xdddddddddddddddddddddddddddddddddddddddd"],
		};
		const merged = mergePolicy(
			chainDefaults,
			{ perChain: { "8453": { allowedTargets: "any" } } },
			8453,
		);
		expect(merged.allowedTargets).toEqual([]);
		expect(merged.allowedPaymasters).toEqual(chainDefaults.allowedPaymasters);
	});

	it('reads a stored empty allowlist, written before G6, as "any"', () => {
		const merged = mergePolicy(
			{
				...defaults,
				allowedTargets: ["0xcccccccccccccccccccccccccccccccccccccccc"],
			},
			{ perChain: { "8453": { allowedTargets: [] } } },
			8453,
		);
		expect(merged.tenantPolicyError).toBeUndefined();
		expect(merged.allowedTargets).toEqual([]);
	});

	it("fails closed on a stored perChain array or array entry instead of reading it as {}", () => {
		for (const broken of [{ perChain: [] }, { perChain: { "8453": [] } }]) {
			expect(
				mergePolicy(defaults, broken, 8453).tenantPolicyError,
			).toBeDefined();
		}
	});

	it("resolves the new gas caps like the others: perChain over base over defaults", () => {
		const merged = mergePolicy(
			defaults,
			{
				maxPreVerificationGas: "200000",
				maxPaymasterPostOpGas: "300000",
				perChain: { "8453": { maxPreVerificationGas: "400000" } },
			},
			8453,
		);
		expect(merged).toMatchObject({
			maxPreVerificationGas: 400_000n,
			maxPaymasterVerificationGas: 1_000_000n,
			maxPaymasterPostOpGas: 300_000n,
		});
	});

	it("refuses 0 for the new gas caps, as the chain policy does", () => {
		for (const policy of [
			{ maxPreVerificationGas: "0" },
			{ perChain: { "8453": { maxPaymasterVerificationGas: "0" } } },
			{ perChain: { "8453": { maxPaymasterPostOpGas: "0" } } },
		])
			expect(tenantPolicySchema.safeParse(policy).success).toBe(false);
		// the older caps keep accepting it, so a row stored before G6 still parses
		expect(tenantPolicySchema.safeParse({ maxCallGas: "0" }).success).toBe(
			true,
		);
	});

	it("refuses a post-op gas cap below the paymaster's own minimum", () => {
		expect(
			tenantPolicySchema.safeParse({
				perChain: { "8453": { maxPaymasterPostOpGas: "99999" } },
			}).success,
		).toBe(false);
		expect(
			tenantPolicySchema.safeParse({
				perChain: { "8453": { maxPaymasterPostOpGas: "100000" } },
			}).success,
		).toBe(true);
		// a malformed value is a validation issue, never a throw from BigInt
		for (const value of ["abc", "1.5"])
			expect(
				tenantPolicySchema.safeParse({
					perChain: { "8453": { maxPaymasterPostOpGas: value } },
				}).success,
			).toBe(false);
	});

	it("surfaces the per-tenant relay rate limit override — shared across chains (MC-63)", () => {
		expect(
			mergePolicy(defaults, { relayRateLimitPerMinute: 7 }, 31337)
				.relayRateLimitPerMinute,
		).toBe(7);
		expect(
			mergePolicy(defaults, {}, 31337).relayRateLimitPerMinute,
		).toBeUndefined();
	});
});

describe("pinned tenant ids", () => {
	/**
	 * The tenant id is not purely internal: the paymaster keys per-tenant gas balances on its 16
	 * bytes. A deployment that pre-registers a tenant on chain has to be able to make the database
	 * agree, or every sponsorship for that tenant is refused as "unknown tenant".
	 */
	it("accepts a pinned uuid", () => {
		const fixture = validateTenantFixture({
			id: "11111111-1111-4111-8111-111111111111",
			slug: "pinned",
			walletOrigin: "https://wallet.pinned.example",
			rpName: "Pinned",
			openRegistration: true,
		});
		expect(fixture.id).toBe("11111111-1111-4111-8111-111111111111");
	});

	it("rejects anything that is not a uuid", () => {
		expect(() =>
			validateTenantFixture({
				id: "not-a-uuid",
				slug: "bad",
				walletOrigin: "https://w.example",
				rpName: "B",
				openRegistration: true,
			}),
		).toThrow(/id/);
	});

	it("leaves the id to the database when unset, as it always did", () => {
		const fixture = validateTenantFixture({
			slug: "unpinned",
			walletOrigin: "https://w2.example",
			rpName: "U",
			openRegistration: true,
		});
		expect(fixture.id).toBeUndefined();
	});

	it("rejects two tenants pinning the same id", () => {
		const result = tenantFixturesSchema.safeParse([
			{
				id: "11111111-1111-4111-8111-111111111111",
				slug: "a",
				walletOrigin: "https://a.example",
				rpName: "A",
				openRegistration: true,
			},
			{
				id: "11111111-1111-4111-8111-111111111111",
				slug: "b",
				walletOrigin: "https://b.example",
				rpName: "B",
				openRegistration: true,
			},
		]);
		expect(result.success).toBe(false);
	});
});
