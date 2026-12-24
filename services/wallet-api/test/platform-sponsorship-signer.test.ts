import { inArray } from "drizzle-orm";
import type { Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
	afterAll,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it,
	vi,
} from "vitest";
import {
	sponsorshipSigner,
	sponsorshipSignerHistory,
} from "../src/db/schema.js";
import { createKmsSignerAdapter } from "../src/services/kms-signer-adapter.js";
import {
	type FakeKmsOptions,
	fakeKms,
	KEY,
	KEY_ARN,
	OTHER_KEY,
} from "./fake-kms.js";
import {
	ADMIN,
	buildReplica,
	PLATFORM_ENV,
	platformSignIn,
	SECOND_ADMIN,
	type SponsorshipTestContext,
	startSponsorshipStack,
	stopTestStack,
	TEST_PAYMASTER_ADDRESS,
	TEST_SPONSORSHIP_SIGNER_KEY,
} from "./setup.js";
import { refusedRules, stackHelpers } from "./sponsorship-helpers.js";

/**
 * The sponsorship signer's platform routes and its switch across replicas (openspec hsm-signing-keys,
 * design D5, specs platform-console-sponsorship-signer and sponsorship-signer), through the HTTP
 * surface, with a fake KMS for each key ARN and a fake paymaster on each chain.
 */

const OTHER_ARN =
	"arn:aws:kms:eu-west-2:111122223333:key/0000aaaa-12ab-34cd-56ef-1234567890ab";
/** A key wallet-api's role may not sign with: KMS refuses `Sign`. */
const DENIED_ARN =
	"arn:aws:kms:eu-west-2:111122223333:key/0000bbbb-12ab-34cd-56ef-1234567890ab";
const DENIED_KEY = `0x${"0".repeat(60)}dead` as Hex;
const A = privateKeyToAccount(KEY).address.toLowerCase();
const B = privateKeyToAccount(OTHER_KEY).address.toLowerCase();

const kms: Record<string, FakeKmsOptions> = {
	[KEY_ARN]: { key: KEY },
	[OTHER_ARN]: { key: OTHER_KEY },
	[DENIED_ARN]: { key: DENIED_KEY, failSign: true },
};
const hsmSignerAdapterFor = (keyRef: string) =>
	createKmsSignerAdapter({
		keyRef,
		client: fakeKms(kms[keyRef] ?? { failGetPublicKey: true }).client,
		deadlineMs: 300,
		pingCacheMs: 0,
	});

type App = SponsorshipTestContext["app"];

const call = (
	app: App,
	method: "GET" | "POST" | "PUT",
	url: string,
	token?: string,
	options: { payload?: object; version?: number } = {},
) =>
	app.inject({
		method,
		url,
		headers: {
			...(token ? { authorization: `Bearer ${token}` } : {}),
			...(options.version !== undefined
				? { "if-match": `"${options.version}"` }
				: {}),
		},
		...(options.payload ? { payload: options.payload } : {}),
	});

const view = (app: App, token: string) =>
	call(app, "GET", "/v1/platform/sponsorship-signer", token);
const check = (app: App, token: string, payload: object) =>
	call(app, "POST", "/v1/platform/sponsorship-signer/check", token, {
		payload,
	});
const put = (app: App, token: string, payload: object, version?: number) =>
	call(app, "PUT", "/v1/platform/sponsorship-signer", token, {
		payload,
		version,
	});

/** paymasterData: version(1) ‖ tenantId(16) ‖ validUntil(6) ‖ validAfter(6) ‖ feeWei(16) ‖ signer(20) ‖ … */
const signerIn = (paymasterData: string | undefined) =>
	`0x${(paymasterData ?? "").slice(2 + 45 * 2, 2 + 65 * 2)}`.toLowerCase();

describe("the sponsorship signer platform routes, with two chains", () => {
	let ctx: SponsorshipTestContext;
	let token: string;
	const chain = (chainId: number) => {
		const state = ctx.paymasterStates.get(chainId);
		if (!state) throw new Error(`no chain ${chainId}`);
		return state;
	};

	beforeAll(async () => {
		ctx = await startSponsorshipStack(
			{
				...PLATFORM_ENV,
				SPONSORSHIP_SIGNER_KEY_REF: KEY_ARN,
			},
			{ hsmSignerAdapterFor, chainIds: [31337, 31338] },
		);
		token = await platformSignIn(ctx.app, ADMIN);
	}, 180_000);

	afterAll(async () => {
		if (ctx) await stopTestStack(ctx);
	});

	beforeEach(() => {
		for (const state of ctx.paymasterStates.values()) {
			state.signers = new Set([A]);
			state.unreachable = false;
		}
	});

	it("refuses every route without a platform admin session", async () => {
		for (const [method, url] of [
			["GET", "/v1/platform/sponsorship-signer"],
			["POST", "/v1/platform/sponsorship-signer/check"],
			["PUT", "/v1/platform/sponsorship-signer"],
			["GET", "/v1/platform/sponsorship-signer/history"],
		] as const)
			expect((await call(ctx.app, method, url)).statusCode).toBe(401);
	});

	it("gives the environment's signer before the first switch, its health and its registration on each chain", async () => {
		chain(31338).signers = new Set();
		const response = await view(ctx.app, token);
		expect(response.statusCode).toBe(200);
		expect(response.headers.etag).toBe('"0"');
		expect(response.json()).toMatchObject({
			environmentChoosesSigner: false,
			version: 0,
			signer: {
				kind: "hsm",
				keyRef: KEY_ARN,
				address: A,
				source: "environment",
				updatedAt: null,
				updatedBy: null,
			},
			signerMissing: null,
			health: "ok",
			chains: [
				{
					chainId: 31337,
					paymaster: TEST_PAYMASTER_ADDRESS,
					registered: true,
				},
				{
					chainId: 31338,
					paymaster: TEST_PAYMASTER_ADDRESS,
					registered: false,
				},
			],
			local: { available: false, address: null },
			previous: null,
		});
	});

	it("checks a new key: its address, a passed probe, and each chain not registered, and stores nothing", async () => {
		const response = await check(ctx.app, token, {
			kind: "hsm",
			keyRef: OTHER_ARN,
		});
		expect(response.statusCode).toBe(200);
		expect(response.json()).toMatchObject({
			kind: "hsm",
			keyRef: OTHER_ARN,
			address: B,
			probe: { passed: true, message: null },
			chains: [
				{ chainId: 31337, registered: false },
				{ chainId: 31338, registered: false },
			],
		});
		expect((await view(ctx.app, token)).json()).toMatchObject({
			version: 0,
			signer: { address: A },
		});
		expect(await ctx.db.select().from(sponsorshipSigner)).toEqual([]);
	});

	describe("a switch", () => {
		it("needs If-Match with the current version: 428 without it, 412 for another", async () => {
			const body = { kind: "hsm", keyRef: KEY_ARN };
			expect((await put(ctx.app, token, body)).statusCode).toBe(428);
			const stale = await put(ctx.app, token, body, 7);
			expect(stale.statusCode).toBe(412);
			expect(stale.json()).toMatchObject({ error: "version-mismatch" });
		});

		it("refuses a stale version with 412 before the key and chain checks", async () => {
			// The key is not a signer on any chain, so the chain check alone would refuse it with 422.
			const stale = await put(
				ctx.app,
				token,
				{ kind: "hsm", keyRef: OTHER_ARN },
				7,
			);
			expect(stale.statusCode).toBe(412);
			expect(stale.json()).toMatchObject({
				error: "version-mismatch",
				version: 0,
			});
		});

		it("refuses the first switch with 503 while KMS does not give the environment key's address, and stores nothing", async () => {
			// A replica that has not read the environment key's address yet, and whose KMS does not give it.
			const replica = await buildReplica(ctx, {
				hsmSignerAdapterFor: (keyRef) =>
					createKmsSignerAdapter({
						keyRef,
						client: fakeKms(
							keyRef === KEY_ARN
								? { key: KEY, failGetPublicKey: true }
								: (kms[keyRef] ?? { failGetPublicKey: true }),
						).client,
						deadlineMs: 300,
						pingCacheMs: 0,
					}),
			});
			// The new key passes every check, so only the environment key's address refuses the switch.
			for (const chainId of [31337, 31338])
				chain(chainId).signers = new Set([A, B]);
			try {
				const response = await put(
					replica,
					token,
					{ kind: "hsm", keyRef: OTHER_ARN },
					0,
				);
				expect(response.statusCode).toBe(503);
				expect(response.json()).toMatchObject({
					error: "environment-signer-unavailable",
					message: expect.stringMatching(
						/SPONSORSHIP_SIGNER_KEY_REF.*Try again/,
					),
				});
				expect(await ctx.db.select().from(sponsorshipSigner)).toEqual([]);
				expect(await ctx.db.select().from(sponsorshipSignerHistory)).toEqual(
					[],
				);
				// The view says why no signer is active, so the console does not call it "not configured".
				expect((await view(replica, token)).json()).toMatchObject({
					version: 0,
					signer: null,
					signerMissing: "environment-key-unavailable",
					health: "unavailable",
				});
			} finally {
				await replica.close();
			}
		});

		it("refuses an alias ARN, an unknown field and the local key with 400", async () => {
			const alias = await put(
				ctx.app,
				token,
				{
					kind: "hsm",
					keyRef:
						"arn:aws:kms:eu-west-2:111122223333:alias/giano-sponsorship-signer-1",
				},
				1,
			);
			expect(alias.statusCode).toBe(400);
			expect(JSON.stringify(alias.json().issues)).toMatch(
				/must be a KMS key ARN/,
			);
			expect(alias.body).not.toMatch(/giano-sponsorship-signer-1/);
			const unknown = await put(
				ctx.app,
				token,
				{ kind: "hsm", keyRef: KEY_ARN, alias: "x" },
				1,
			);
			expect(unknown.statusCode).toBe(400);
			// An hsm deployment in a production class has no local key. The current version, so the version
			// check passes and the body is what refuses it.
			const local = await put(ctx.app, token, { kind: "local" }, 0);
			expect(local.statusCode).toBe(400);
			expect(local.json()).toMatchObject({ error: "no-local-key" });
		});

		it("refuses a key wallet-api's role may not sign with, with 422 naming the probe", async () => {
			chain(31337).signers = new Set([
				A,
				privateKeyToAccount(DENIED_KEY).address.toLowerCase(),
			]);
			const response = await put(
				ctx.app,
				token,
				{ kind: "hsm", keyRef: DENIED_ARN },
				0,
			);
			expect(response.statusCode).toBe(422);
			expect(response.json()).toMatchObject({ error: "probe-failed" });
			expect(response.json().message).toMatch(/did not sign the probe/);
			expect((await view(ctx.app, token)).json().version).toBe(0);
		});

		it("refuses a key that is not a signer on a chain, with 422 naming the chain and its paymaster", async () => {
			chain(31337).signers = new Set([A, B]);
			const response = await put(
				ctx.app,
				token,
				{ kind: "hsm", keyRef: OTHER_ARN },
				0,
			);
			expect(response.statusCode).toBe(422);
			expect(response.json()).toMatchObject({
				error: "not-a-signer",
				chains: [{ chainId: 31338, paymaster: TEST_PAYMASTER_ADDRESS }],
			});
			expect(response.json().message).toMatch(/chain 31338/);
			expect((await view(ctx.app, token)).json().version).toBe(0);
		});

		it("is stored when a chain does not answer, lists it as unconfirmed, and leaves it unconfirmed", async () => {
			chain(31337).signers = new Set([A, B]);
			chain(31338).unreachable = true;
			// The first switch: it inserts the row, with version 0 in If-Match.
			const response = await put(
				ctx.app,
				token,
				{ kind: "hsm", keyRef: OTHER_ARN },
				0,
			);
			expect(response.statusCode).toBe(200);
			expect(response.json()).toMatchObject({
				version: 1,
				signer: {
					kind: "hsm",
					keyRef: OTHER_ARN,
					address: B,
					source: "stored",
					updatedBy: `platform-admin:admin-test:${ADMIN.address.toLowerCase()}`,
				},
				unconfirmedChains: [31338],
			});
			// This replica keeps its own check for the new version on the chain that answered.
			expect(ctx.app.chains.get(31337).signerSet).toEqual({
				key: "version:1",
				rank: 1,
				registered: true,
			});
			expect(ctx.app.chains.get(31338).signerSet?.key).not.toBe("version:1");

			// Back to A, so the next tests start from it.
			chain(31338).unreachable = false;
			expect(
				(await put(ctx.app, token, { kind: "hsm", keyRef: KEY_ARN }, 1))
					.statusCode,
			).toBe(200);
		});

		it("is recorded with the admin and the session, and the view gives the previous signer", async () => {
			for (const state of ctx.paymasterStates.values())
				state.signers = new Set([A, B]);
			const { version } = (await view(ctx.app, token)).json();
			const response = await put(
				ctx.app,
				token,
				{ kind: "hsm", keyRef: OTHER_ARN },
				version,
			);
			expect(response.statusCode).toBe(200);
			expect(response.headers.etag).toBe(`"${version + 1}"`);
			const body = response.json();
			expect(body.unconfirmedChains).toEqual([]);
			expect(body.previous).toMatchObject({ kind: "hsm", address: A });
			expect(
				Date.parse(body.previous.removableAfter) -
					Date.parse(body.previous.switchedAt),
			).toBe(31 * 60_000);

			const history = await call(
				ctx.app,
				"GET",
				"/v1/platform/sponsorship-signer/history",
				token,
			);
			expect(history.statusCode).toBe(200);
			const [newest] = history.json().entries;
			expect(newest).toMatchObject({
				action: "update",
				actor: `platform-admin:admin-test:${ADMIN.address.toLowerCase()}`,
				before: { kind: "hsm", keyRef: KEY_ARN, address: A },
				after: { kind: "hsm", keyRef: OTHER_ARN, address: B },
			});
			expect(newest.platformAdminSessionId).toEqual(expect.any(String));
			// The first switch records the environment's signer, which signed until then.
			expect(history.json().entries.at(-1)).toMatchObject({
				action: "update",
				before: { kind: "hsm", keyRef: KEY_ARN, address: A },
				after: { kind: "hsm", keyRef: OTHER_ARN, address: B },
			});
		});

		it("stores one of two concurrent switches and refuses the other with 412", async () => {
			for (const state of ctx.paymasterStates.values())
				state.signers = new Set([A, B]);
			const second = await platformSignIn(ctx.app, SECOND_ADMIN);
			const { version } = (await view(ctx.app, token)).json();
			const responses = await Promise.all([
				put(ctx.app, token, { kind: "hsm", keyRef: KEY_ARN }, version),
				put(ctx.app, second, { kind: "hsm", keyRef: KEY_ARN }, version),
			]);
			expect(responses.map((r) => r.statusCode).sort()).toEqual([200, 412]);
			expect((await view(ctx.app, token)).json().version).toBe(version + 1);
		});
	});

	it("refuses an unknown history cursor", async () => {
		const response = await call(
			ctx.app,
			"GET",
			`/v1/platform/sponsorship-signer/history?before=${crypto.randomUUID()}`,
			token,
		);
		expect(response.statusCode).toBe(400);
	});

	it("pages the history through next, with entries that share a created_at, and skips or repeats none", async () => {
		const snapshot = { kind: "hsm", keyRef: KEY_ARN, address: A };
		const start = Date.parse("2026-01-01T00:00:00Z");
		// 60 entries, three for each created_at, so the first page ends inside a group that shares one.
		const inserted = await ctx.db
			.insert(sponsorshipSignerHistory)
			.values(
				Array.from({ length: 60 }, (_, index) => ({
					action: "update" as const,
					actor: "platform-admin:pagination-test",
					before: snapshot,
					after: snapshot,
					createdAt: new Date(start - Math.floor(index / 3) * 1000),
				})),
			)
			.returning({ id: sponsorshipSignerHistory.id });
		try {
			// Newest first, by (created_at, id), as the cursor compares them.
			const expected = (
				await ctx.db
					.select({
						id: sponsorshipSignerHistory.id,
						createdAt: sponsorshipSignerHistory.createdAt,
					})
					.from(sponsorshipSignerHistory)
			)
				.sort(
					(a, b) =>
						b.createdAt.getTime() - a.createdAt.getTime() ||
						(a.id < b.id ? 1 : a.id > b.id ? -1 : 0),
				)
				.map((entry) => entry.id);
			expect(expected.length).toBeGreaterThan(50);

			const seen: string[] = [];
			const sizes: number[] = [];
			let before: string | null = null;
			do {
				const response = await call(
					ctx.app,
					"GET",
					`/v1/platform/sponsorship-signer/history${before ? `?before=${before}` : ""}`,
					token,
				);
				expect(response.statusCode).toBe(200);
				const page = response.json();
				sizes.push(page.entries.length);
				seen.push(...page.entries.map((entry: { id: string }) => entry.id));
				before = page.next;
			} while (before && sizes.length < 10);

			expect(sizes).toEqual([50, expected.length - 50]);
			expect(seen).toEqual(expected);
		} finally {
			await ctx.db.delete(sponsorshipSignerHistory).where(
				inArray(
					sponsorshipSignerHistory.id,
					inserted.map((entry) => entry.id),
				),
			);
		}
	});

	it("still gives the view, and takes the switch that fixes it, when the stored key_ref is not a key ARN", async () => {
		// A row edited by hand: the table only requires key_ref to be set.
		await ctx.db
			.update(sponsorshipSigner)
			.set({ kind: "hsm", keyRef: "not-a-key-arn", address: A });
		const broken = await view(ctx.app, token);
		expect(broken.statusCode).toBe(200);
		expect(broken.json()).toMatchObject({
			signer: { source: "stored", keyRef: "not-a-key-arn", address: A },
			health: "unavailable",
		});

		const fixed = await put(
			ctx.app,
			token,
			{ kind: "hsm", keyRef: KEY_ARN },
			broken.json().version,
		);
		expect(fixed.statusCode).toBe(200);
		expect((await view(ctx.app, token)).json()).toMatchObject({
			signer: { source: "stored", keyRef: KEY_ARN, address: A },
			health: "ok",
		});
	});
});

describe("a switch across two replicas over one database", () => {
	let ctx: SponsorshipTestContext;
	let replica: App;
	let token: string;
	const primary = stackHelpers(() => ctx);
	const other = stackHelpers(() => ({ ...ctx, app: replica }), "replica-user");

	beforeAll(async () => {
		ctx = await startSponsorshipStack(
			{
				...PLATFORM_ENV,
				SPONSORSHIP_SIGNER_KEY_REF: KEY_ARN,
				SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI: (10n ** 18n).toString(),
			},
			{ hsmSignerAdapterFor },
		);
		replica = await buildReplica(ctx, { hsmSignerAdapterFor });
		await primary.setUp();
		token = await platformSignIn(ctx.app, ADMIN);
	}, 180_000);

	afterAll(async () => {
		await replica?.close();
		if (ctx) await stopTestStack(ctx);
	});

	beforeEach(async () => {
		await primary.reset();
		for (const chain of replica.chains.all) chain.signerSet = undefined;
		// Both keys are signers on the paymaster.
		ctx.paymasterState.signers = new Set([A, B]);
	});

	it("signs each replica's next request with the new key, with no restart, and names that key", async () => {
		const before = await other.sponsor();
		expect(before.error).toBeUndefined();
		expect(signerIn(before.result?.paymasterData)).toBe(A);

		const { version } = (await view(ctx.app, token)).json();
		expect(
			(await put(ctx.app, token, { kind: "hsm", keyRef: OTHER_ARN }, version))
				.statusCode,
		).toBe(200);

		// The replica that did not write the switch checks the new address itself and signs at once.
		const after = await other.sponsor();
		expect(after.error).toBeUndefined();
		expect(signerIn(after.result?.paymasterData)).toBe(B);
		expect(replica.chains.sole.signerSet).toMatchObject({
			key: `version:${version + 1}`,
			registered: true,
		});
		const own = await primary.sponsor();
		expect(signerIn(own.result?.paymasterData)).toBe(B);
	});

	it("counts validUntil from before the signer is read, however long the later reads take", async () => {
		const realNow = Date.now.bind(Date);
		let offsetMs = 0;
		let armed = false;
		const clock = vi
			.spyOn(Date, "now")
			.mockImplementation(() => realNow() + offsetMs);
		// The paymaster's parameters are read after the signer: that read takes 90 seconds here, more
		// than the one-minute margin of `removableAfter`.
		const allowance = ctx.paymasterState.postOpGasAllowance;
		Object.defineProperty(ctx.paymasterState, "postOpGasAllowance", {
			configurable: true,
			get: () => {
				if (armed) {
					armed = false;
					offsetMs += 90_000;
				}
				return allowance;
			},
		});
		try {
			const startedAt = Math.floor(realNow() / 1000);
			armed = true;
			const result = await primary.sponsor();
			expect(result.error).toBeUndefined();
			expect(armed).toBe(false);
			const validUntil = Number(
				BigInt(
					`0x${(result.result?.paymasterData ?? "").slice(2 + 17 * 2, 2 + 23 * 2)}`,
				),
			);
			const validity = ctx.config.SPONSORSHIP_VALIDITY_SECONDS;
			expect(validUntil).toBeGreaterThanOrEqual(startedAt + validity);
			expect(validUntil).toBeLessThan(startedAt + validity + 60);
		} finally {
			clock.mockRestore();
			Object.defineProperty(ctx.paymasterState, "postOpGasAllowance", {
				configurable: true,
				writable: true,
				enumerable: true,
				value: allowance,
			});
		}
	});

	it("refuses on the other replica when the new key is not a signer there", async () => {
		const { version } = (await view(ctx.app, token)).json();
		const target = version % 2 === 0 ? KEY_ARN : OTHER_ARN;
		// Stored while the chain does not answer, then the key turns out to be missing.
		ctx.paymasterState.unreachable = true;
		expect(
			(await put(ctx.app, token, { kind: "hsm", keyRef: target }, version))
				.statusCode,
		).toBe(200);
		ctx.paymasterState.unreachable = false;
		ctx.paymasterState.signers = new Set();
		const result = await other.sponsor();
		expect(result.error?.data?.reason).toBe("temporarily-unavailable");
		expect(refusedRules(result)).toEqual(["signer-registered"]);
	});
});

describe.each([
	[
		"a production deployment",
		{
			GIANO_DEPLOYMENT_CLASS: "production",
			METRICS_BEARER_TOKEN: "test-metrics-token-0123456789",
			// production sponsors only with a stated relay policy (G6)
			USEROP_ALLOWED_TARGETS: "any",
			USEROP_ALLOWED_PAYMASTERS: "any",
			USEROP_MAX_FEE_PER_GAS: "100000000000",
			USEROP_MAX_PRIORITY_FEE_PER_GAS: "10000000000",
		},
	],
	[
		"a self-hosted install with a console",
		{
			GIANO_ENVIRONMENT: "reference",
			GIANO_CONSOLE_DOMAIN: "console.example.com",
		},
	],
])("%s with no key yet", (_name, extraEnv) => {
	let ctx: SponsorshipTestContext;
	let token: string;
	const helpers = stackHelpers(() => ctx);

	beforeAll(async () => {
		ctx = await startSponsorshipStack(
			{
				...PLATFORM_ENV,
				...extraEnv,
				SPONSORSHIP_SIGNER_KEY_REF: "",
				SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI: (10n ** 18n).toString(),
			},
			{ hsmSignerAdapterFor },
		);
		await helpers.setUp();
		token = await platformSignIn(ctx.app, ADMIN);
	}, 180_000);

	afterAll(async () => {
		if (ctx) await stopTestStack(ctx);
	});

	beforeEach(async () => {
		await helpers.reset();
	});

	it("starts, reports the signer unavailable and refuses sponsorship until a platform admin sets a key", async () => {
		expect(await ctx.db.select().from(sponsorshipSigner)).toEqual([]);
		const readyz = await ctx.app.inject({ method: "GET", url: "/readyz" });
		expect(readyz.statusCode).toBe(503);
		expect(readyz.json()).toMatchObject({
			message: "the sponsorship signer is unavailable",
		});
		const refused = await helpers.sponsor();
		expect(refused.error?.data?.reason).toBe("temporarily-unavailable");
		expect(refusedRules(refused)).toEqual(["signer"]);
		expect((await view(ctx.app, token)).json()).toMatchObject({
			version: 0,
			signer: null,
			signerMissing: "not-configured",
			health: "unavailable",
		});

		const response = await put(
			ctx.app,
			token,
			{ kind: "hsm", keyRef: KEY_ARN },
			0,
		);
		expect(response.statusCode).toBe(200);
		expect(response.json()).toMatchObject({ version: 1, health: "ok" });
		expect(
			(await ctx.app.inject({ method: "GET", url: "/readyz" })).statusCode,
		).toBe(200);
		expect((await helpers.sponsor()).error).toBeUndefined();
	});
});

describe("a self-hosted install with a console, outside a TEE (reference)", () => {
	let ctx: SponsorshipTestContext;
	let token: string;
	const primary = stackHelpers(() => ctx);
	const local = privateKeyToAccount(
		TEST_SPONSORSHIP_SIGNER_KEY,
	).address.toLowerCase();

	beforeAll(async () => {
		ctx = await startSponsorshipStack(
			{
				...PLATFORM_ENV,
				GIANO_ENVIRONMENT: "reference",
				GIANO_CONSOLE_DOMAIN: "console.example.com",
				SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI: (10n ** 18n).toString(),
			},
			{ hsmSignerAdapterFor },
		);
		await primary.setUp();
		await primary.reset();
		token = await platformSignIn(ctx.app, ADMIN);
	}, 180_000);

	afterAll(async () => {
		if (ctx) await stopTestStack(ctx);
	});

	it("stores a switch to a KMS key, signs the next sponsorship with it, and so does a second instance", async () => {
		// Before the switch the environment's local key signs, and the switch is available.
		const before = await primary.sponsor();
		expect(before.error).toBeUndefined();
		expect(signerIn(before.result?.paymasterData)).toBe(local);
		expect((await view(ctx.app, token)).json()).toMatchObject({
			environmentChoosesSigner: false,
			version: 0,
			signer: { kind: "local", address: local, source: "environment" },
		});

		ctx.paymasterState.signers = new Set([local, B]);
		const response = await put(
			ctx.app,
			token,
			{ kind: "hsm", keyRef: OTHER_ARN },
			0,
		);
		expect(response.statusCode).toBe(200);
		expect(response.json()).toMatchObject({
			version: 1,
			signer: { kind: "hsm", keyRef: OTHER_ARN, address: B, source: "stored" },
		});
		expect(await ctx.db.select().from(sponsorshipSigner)).toMatchObject([
			{ kind: "hsm", keyRef: OTHER_ARN, address: B, version: 1 },
		]);
		expect(await ctx.db.select().from(sponsorshipSignerHistory)).toMatchObject([
			{ before: { kind: "local", keyRef: null, address: local } },
		]);

		const after = await primary.sponsor();
		expect(after.error).toBeUndefined();
		expect(signerIn(after.result?.paymasterData)).toBe(B);

		// A second instance, started after the switch with the same environment, as after a restart.
		const replica = await buildReplica(ctx, { hsmSignerAdapterFor });
		try {
			const other = stackHelpers(
				() => ({ ...ctx, app: replica }),
				"replica-user",
			);
			const result = await other.sponsor();
			expect(result.error).toBeUndefined();
			expect(signerIn(result.result?.paymasterData)).toBe(B);
		} finally {
			await replica.close();
		}
	});
});

describe("a self-hosted install in a TEE (reference)", () => {
	let ctx: SponsorshipTestContext;
	let token: string;
	const helpers = stackHelpers(() => ctx);
	const kmsAdapterFor = vi.fn(hsmSignerAdapterFor);

	beforeAll(async () => {
		// A production-class self-hosted install in a TEE with a local key, and a console.
		ctx = await startSponsorshipStack(
			{
				...PLATFORM_ENV,
				GIANO_ENVIRONMENT: "reference",
				GIANO_CONSOLE_DOMAIN: "console.example.com",
				GIANO_DEPLOYMENT_CLASS: "production",
				GIANO_KEY_CUSTODY: "tee",
				METRICS_BEARER_TOKEN: "test-metrics-token-0123456789",
				// production needs a stated relay policy with fee caps (G6), or sponsorship is refused
				USEROP_ALLOWED_TARGETS: "any",
				USEROP_ALLOWED_PAYMASTERS: "any",
				USEROP_MAX_FEE_PER_GAS: "100000000000",
				USEROP_MAX_PRIORITY_FEE_PER_GAS: "10000000000",
				SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI: (10n ** 18n).toString(),
			},
			{ hsmSignerAdapterFor: kmsAdapterFor },
		);
		token = await platformSignIn(ctx.app, ADMIN);
	}, 180_000);

	afterAll(async () => {
		if (ctx) await stopTestStack(ctx);
	});

	it("refuses every switch with 409, because of the TEE, and stores nothing", async () => {
		for (const body of [{ kind: "local" }, { kind: "hsm", keyRef: KEY_ARN }]) {
			const response = await put(ctx.app, token, body, 0);
			expect(response.statusCode).toBe(409);
			// Not refused because of the deployment class: the TEE install has a local key.
			expect(response.json()).toMatchObject({
				error: "environment-chooses-signer",
			});
			expect(response.json().message).toMatch(
				/runs in a TEE \(GIANO_KEY_CUSTODY=tee\), where the environment chooses the sponsorship signer/,
			);
		}
		expect(await ctx.db.select().from(sponsorshipSigner)).toEqual([]);
		expect(await ctx.db.select().from(sponsorshipSignerHistory)).toEqual([]);
	});

	it("refuses every check with the switch's 409, and probes no key", async () => {
		const store = ctx.app.sponsorshipSigner;
		if (!store) throw new Error("no sponsorship signer store");
		const probe = vi.spyOn(store, "probe");
		try {
			for (const body of [
				{ kind: "local" },
				{ kind: "hsm", keyRef: KEY_ARN },
			]) {
				const response = await check(ctx.app, token, body);
				expect(response.statusCode).toBe(409);
				expect(response.json()).toEqual(
					(await put(ctx.app, token, body, 0)).json(),
				);
				expect(response.json()).toMatchObject({
					error: "environment-chooses-signer",
				});
				expect(response.json().message).toMatch(
					/the environment chooses the sponsorship signer, so a key cannot be checked or switched here/,
				);
			}
			expect(probe).not.toHaveBeenCalled();
			expect(kmsAdapterFor).not.toHaveBeenCalled();
		} finally {
			probe.mockRestore();
		}
	});

	it("still needs a session and a valid body for a check", async () => {
		const noSession = await call(
			ctx.app,
			"POST",
			"/v1/platform/sponsorship-signer/check",
			undefined,
			{ payload: { kind: "local" } },
		);
		expect(noSession.statusCode).toBe(401);
		const badBody = await check(ctx.app, token, {
			kind: "hsm",
			keyRef: "not-an-arn",
		});
		expect(badBody.statusCode).toBe(400);
	});

	it("still reads the signer, its health and its registration", async () => {
		const local = privateKeyToAccount(
			TEST_SPONSORSHIP_SIGNER_KEY,
		).address.toLowerCase();
		expect((await view(ctx.app, token)).json()).toMatchObject({
			environmentChoosesSigner: true,
			version: 0,
			signer: { kind: "local", address: local, source: "environment" },
			health: "ok",
			chains: [{ chainId: 31337, registered: true }],
			local: { available: true, address: local },
		});
	});

	it("signs with its environment's key and leaves a stored signer unchanged", async () => {
		const local = privateKeyToAccount(
			TEST_SPONSORSHIP_SIGNER_KEY,
		).address.toLowerCase();
		// Only SQL can write a row here. It names a key that is a signer, so only the TEE rule ignores it.
		await ctx.db.insert(sponsorshipSigner).values({
			kind: "hsm",
			keyRef: OTHER_ARN,
			address: B,
			updatedBy: "sql",
		});
		ctx.paymasterState.signers = new Set([local, B]);
		await helpers.setUp();
		await helpers.reset();
		const result = await helpers.sponsor();
		expect(result.error).toBeUndefined();
		expect(signerIn(result.result?.paymasterData)).toBe(local);
		expect((await view(ctx.app, token)).json()).toMatchObject({
			version: 0,
			signer: { kind: "local", address: local, source: "environment" },
		});
		expect(await ctx.db.select().from(sponsorshipSigner)).toMatchObject([
			{ keyRef: OTHER_ARN, address: B, version: 1 },
		]);
	});
});
