import assert from "node:assert";
import {
	gianoSmartWalletAbi,
	PAYMASTER_MIN_POST_OP_GAS_LIMIT,
} from "@appliedblockchain/giano-contracts";
import { desc, eq } from "drizzle-orm";
import type { Address, Hex } from "viem";
import { encodeFunctionData } from "viem";
import {
	afterAll,
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it,
	onTestFinished,
} from "vitest";
import {
	chainRelayPolicy,
	paymasterTenants,
	sponsorshipDecisions,
	sponsorshipReservations,
	tenantSponsorship,
	tenantSponsorshipHistory,
	tenantSponsorshipRuleEvents,
	tenantSponsorshipRules,
	tenants,
} from "../src/db/schema.js";
import { MAX_LIVE_RESERVATIONS_PER_SENDER } from "../src/services/sponsorship-ledger.js";
import { ceremonyHelpers } from "./helpers/ceremony.js";
import {
	ADMIN_KEY,
	type SponsorshipTestContext,
	startSponsorshipStack,
	stopTestStack,
	TENANT_A,
	TENANT_B,
} from "./setup.js";
import { type RuleInput, setSponsorship } from "./sponsorship-helpers.js";

/**
 * The ERC-7677 sponsorship service, end to end through the HTTP surface.
 *
 * Every refusal reason gets its own case, because the whole point of the typed reasons is that the
 * wallet can tell them apart — "this app doesn't support that contract" and "this app has run out
 * of gas credit" have to reach the user as different sentences.
 */

const TOKEN = "0x3333333333333333333333333333333333333333" as Address;
const OTHER = "0x4444444444444444444444444444444444444444" as Address;
const TRANSFER = "0xa9059cbb" as Hex;
const APPROVE = "0x095ea7b3" as Hex;
const ADD_OWNER = encodeFunctionData({
	abi: gianoSmartWalletAbi,
	functionName: "addOwnerAddress",
	args: [OTHER],
});
const ENTRY_POINT = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";

let ctx: SponsorshipTestContext;
let tenantAId: string;
let tenantBId: string;

beforeAll(async () => {
	// Generous, so scenarios whose subject is not the wallet-management cap never trip it. The cap
	// itself is exercised by narrowing it in the one test that is about it.
	ctx = await startSponsorshipStack({
		SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI: (10n ** 18n).toString(),
	});
	const rows = await ctx.db
		.select({ id: tenants.id, slug: tenants.slug })
		.from(tenants);
	const rowA = rows.find((r) => r.slug === TENANT_A.slug);
	const rowB = rows.find((r) => r.slug === TENANT_B.slug);
	assert(rowA, "expected tenant A to exist");
	assert(rowB, "expected tenant B to exist");
	tenantAId = rowA.id;
	tenantBId = rowB.id;
}, 180_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

// ── helpers ───────────────────────────────────────────────────────────────────

const ceremony = ceremonyHelpers(() => ctx);

async function newSession(
	externalUserId: string,
): Promise<{ token: string; walletAddress: Address }> {
	const body = await ceremony.register(externalUserId);
	return {
		token: body.session.token,
		walletAddress: body.walletAddress as Address,
	};
}

const execute = (target: Address, data: Hex = "0x"): Hex =>
	encodeFunctionData({
		abi: gianoSmartWalletAbi,
		functionName: "execute",
		args: [target, 0n, data],
	});

type RpcResult = {
	result?: {
		paymaster: string;
		paymasterData: string;
		paymasterVerificationGasLimit: string;
		paymasterPostOpGasLimit: string;
	};
	error?: {
		code: number;
		message: string;
		data?: {
			reason: string;
			retryable: boolean;
			ruleResults: Array<{ rule: string; passed: boolean; detail?: string }>;
		};
	};
};

async function rpc(
	token: string,
	method: "pm_getPaymasterStubData" | "pm_getPaymasterData",
	op: Record<string, unknown>,
	overrides: { entryPoint?: string; chainId?: string; context?: unknown } = {},
): Promise<RpcResult> {
	const res = await ctx.app.inject({
		method: "POST",
		url: "/v1/paymaster",
		headers: {
			authorization: `Bearer ${token}`,
			origin: TENANT_A.walletOrigin,
		},
		payload: {
			jsonrpc: "2.0",
			id: 1,
			method,
			params: [
				op,
				overrides.entryPoint ?? ENTRY_POINT,
				overrides.chainId ?? "0x7a69",
				overrides.context ?? {},
			],
		},
	});
	return res.json() as RpcResult;
}

function candidateOp(
	sender: Address,
	callData: Hex,
	extra: Record<string, unknown> = {},
) {
	return {
		sender,
		nonce: "0x0",
		callData,
		callGasLimit: "0x30d40", // 200_000
		verificationGasLimit: "0x7a120", // 500_000
		preVerificationGas: "0xc350", // 50_000
		maxFeePerGas: "0x77359400", // 2 gwei
		maxPriorityFeePerGas: "0x3b9aca00", // 1 gwei
		paymasterVerificationGasLimit: "0x249f0", // 150_000
		paymasterPostOpGasLimit: "0x186a0", // 100_000
		...extra,
	};
}

/** Settings, and with `rules` the tenant's whole rule set, each through its own routes. */
const setConfig = (
	adminKey: string,
	config: Record<string, unknown> & { rules?: RuleInput[] },
) => setSponsorship(ctx.app, adminKey, config);

/** Registers and funds a tenant on the fake chain, and mirrors it into the ledger cache. */
async function fund(tenantId: string, balanceWei: bigint, deficitWei = 0n) {
	const bytes16 = `0x${tenantId.replace(/-/g, "")}`;
	ctx.paymasterState.registered.add(bytes16);
	ctx.paymasterState.tenantBalances.set(bytes16, balanceWei);
	ctx.paymasterState.tenantDeficits.set(bytes16, deficitWei);

	await ctx.db
		.insert(paymasterTenants)
		.values({
			tenantId,
			chainId: 31337,
			paymasterAddress: "0x15a2075f2407427c5dd0bde9d1966c48bd70e2f2",
			balanceWei: balanceWei.toString(),
			deficitWei: deficitWei.toString(),
		})
		.onConflictDoUpdate({
			target: [paymasterTenants.tenantId, paymasterTenants.chainId],
			set: {
				balanceWei: balanceWei.toString(),
				deficitWei: deficitWei.toString(),
			},
		});
}

const generousSettings = {
	enabled: true,
	maxCostPerTxWei: (10n ** 17n).toString(),
};
const generousConfig = {
	...generousSettings,
	rules: [{ contract: TOKEN, functions: [TRANSFER] }],
};

beforeEach(async () => {
	// Reservations outlive a request by design, so they must be cleared here too — otherwise one
	// test's authorisation counts against the next test's balance.
	await ctx.db.delete(sponsorshipDecisions);
	await ctx.db.delete(sponsorshipReservations);
	await ctx.db.delete(tenantSponsorship);
	await ctx.db.delete(tenantSponsorshipRules);
	await ctx.db.delete(tenantSponsorshipRuleEvents);
	await ctx.db.delete(paymasterTenants);
	ctx.paymasterState.unreachable = false;
	ctx.paymasterState.feeOverrides.clear();
	ctx.chainState.baseFeePerGas = 1_000_000_000n;
	ctx.chainState.gasPrice = 1_000_000_000n;
	ctx.chainState.l1Fee = undefined;
});

// ── authentication and binding ────────────────────────────────────────────────

describe("authentication", () => {
	it("refuses an unauthenticated request", async () => {
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/paymaster",
			headers: { origin: TENANT_A.walletOrigin },
			payload: {
				jsonrpc: "2.0",
				id: 1,
				method: "pm_getPaymasterStubData",
				params: [candidateOp(TOKEN, "0x"), ENTRY_POINT, "0x7a69", {}],
			},
		});
		expect(res.statusCode).toBe(401);
	});

	// R-12: the response must not reveal whether the other tenant exists, so it is the same generic
	// 401 an invalid token gets.
	it("refuses a session used against another tenant, without saying so", async () => {
		const session = await newSession("cross-tenant-user");
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/paymaster",
			headers: {
				authorization: `Bearer ${session.token}`,
				origin: TENANT_B.walletOrigin,
			},
			payload: {
				jsonrpc: "2.0",
				id: 1,
				method: "pm_getPaymasterStubData",
				params: [candidateOp(TOKEN, "0x"), ENTRY_POINT, "0x7a69", {}],
			},
		});
		expect(res.statusCode).toBe(401);
		expect(res.json()).toEqual({
			error: "unauthorized",
			message: "invalid or expired session",
		});
	});

	it("refuses sponsorship for a wallet the session does not own", async () => {
		const session = await newSession("binding-user");
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);

		const body = await rpc(
			session.token,
			"pm_getPaymasterData",
			candidateOp(OTHER, execute(TOKEN, TRANSFER)),
		);
		expect(body.error?.data?.reason).toBe("not-your-wallet");
	});
});

// ── R-14: chain and EntryPoint are validated, not trusted ─────────────────────

describe("request validation", () => {
	it("refuses an EntryPoint that is not the configured one", async () => {
		const session = await newSession("ep-user");
		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
			{
				entryPoint: "0x1234567890123456789012345678901234567890",
			},
		);
		expect(body.error?.data?.reason).toBe("chain-or-entrypoint-mismatch");
	});

	it("refuses a chain id that is not the configured one", async () => {
		const session = await newSession("chain-user");
		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
			{
				chainId: "0x1",
			},
		);
		expect(body.error?.data?.reason).toBe("chain-or-entrypoint-mismatch");
	});

	// A tenant that came to depend on a field we silently ignored would break the day we honoured it.
	it("rejects unknown context keys rather than dropping them", async () => {
		const session = await newSession("ctx-user");
		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
			{
				context: { sponsorEverything: true },
			},
		);
		expect(body.error?.code).toBe(-32602);
	});

	// The tenant pays only in the paymaster's postOp. A postOp that runs out of gas leaves the
	// deposit paying while the tenant pays nothing, so the service must not sign such a limit.
	it.each(["pm_getPaymasterStubData", "pm_getPaymasterData"] as const)(
		"refuses a postOp gas limit below the floor (%s)",
		async (method) => {
			await setConfig(ADMIN_KEY, generousConfig);
			await fund(tenantAId, 10n ** 18n);
			const session = await newSession(`postop-${method}`);

			for (const limit of [1n, PAYMASTER_MIN_POST_OP_GAS_LIMIT - 1n]) {
				const body = await rpc(
					session.token,
					method,
					candidateOp(session.walletAddress, execute(TOKEN, TRANSFER), {
						paymasterPostOpGasLimit: `0x${limit.toString(16)}`,
					}),
				);
				expect(body.error?.code).toBe(-32602);
				expect(body.error?.message).toMatch(/paymasterPostOpGasLimit/);
				expect(body.result).toBeUndefined();
			}
		},
	);

	it("authorises a postOp gas limit exactly at the floor", async () => {
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);
		const session = await newSession("postop-floor");
		const body = await rpc(
			session.token,
			"pm_getPaymasterData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER), {
				paymasterPostOpGasLimit: `0x${PAYMASTER_MIN_POST_OP_GAS_LIMIT.toString(16)}`,
			}),
		);
		expect(body.error).toBeUndefined();
		assert(body.result, "expected paymaster data");
		expect(BigInt(body.result.paymasterPostOpGasLimit)).toBe(
			PAYMASTER_MIN_POST_OP_GAS_LIMIT,
		);
	});

	// H6: giano-bundler accepts a fee of 0 when the latest base fee is 0, and so must this service.
	describe("a maxFeePerGas of 0", () => {
		const feeZero = (sender: Address) =>
			candidateOp(sender, execute(TOKEN, TRANSFER), {
				maxFeePerGas: "0x0",
				maxPriorityFeePerGas: "0x0",
			});

		beforeEach(async () => {
			await setConfig(ADMIN_KEY, generousConfig);
			await fund(tenantAId, 10n ** 18n);
		});

		it("is refused on a chain whose base fee is above 0", async () => {
			ctx.chainState.baseFeePerGas = 1_000_000_000n;
			const session = await newSession(`fee0-charging-${Math.random()}`);
			const body = await rpc(
				session.token,
				"pm_getPaymasterData",
				feeZero(session.walletAddress),
			);
			expect(body.error?.code).toBe(-32602);
			expect(body.error?.message).toBe(
				"maxFeePerGas is required to authorise sponsorship",
			);
			expect(body.result).toBeUndefined();
			expect(await ctx.db.select().from(sponsorshipReservations)).toEqual([]);
		});

		it("is refused on a chain whose base fee is 0 but whose gas price is above 0", async () => {
			// The node still asks for a tip (geth's --txpool.pricelimit).
			ctx.chainState.baseFeePerGas = 0n;
			const session = await newSession(`fee0-tip-${Math.random()}`);
			const body = await rpc(
				session.token,
				"pm_getPaymasterData",
				feeZero(session.walletAddress),
			);
			expect(body.error?.code).toBe(-32602);
			expect(body.error?.message).toBe(
				"maxFeePerGas is required to authorise sponsorship",
			);
		});

		it("is sponsored on a gasless chain, reserving the tenant fee alone", async () => {
			ctx.chainState.baseFeePerGas = 0n;
			ctx.chainState.gasPrice = 0n;
			const session = await newSession(`fee0-gasless-${Math.random()}`);
			const body = await rpc(
				session.token,
				"pm_getPaymasterData",
				feeZero(session.walletAddress),
			);
			expect(body.error).toBeUndefined();
			expect(body.result?.paymaster.toLowerCase()).toBe(
				"0x15a2075f2407427c5dd0bde9d1966c48bd70e2f2",
			);
			const [reservation] = await ctx.db.select().from(sponsorshipReservations);
			expect(BigInt(reservation.maxCostWei)).toBe(0n);
			expect(BigInt(reservation.overheadWei)).toBe(0n);
			expect(BigInt(reservation.totalWei)).toBe(
				ctx.paymasterState.defaultFeeWei,
			);
		});

		it("is refused on a chain with no base fee whose gas price is above 0", async () => {
			ctx.chainState.baseFeePerGas = null;
			ctx.chainState.gasPrice = 1_000_000_000n;
			const session = await newSession(`fee0-legacy-${Math.random()}`);
			const body = await rpc(
				session.token,
				"pm_getPaymasterData",
				feeZero(session.walletAddress),
			);
			expect(body.error?.message).toBe(
				"maxFeePerGas is required to authorise sponsorship",
			);
			expect(await ctx.db.select().from(sponsorshipReservations)).toEqual([]);
		});

		it("is refused on a chain that charges gas without asking the chain type", async () => {
			ctx.chainState.baseFeePerGas = null;
			ctx.chainState.gasPrice = 1_000_000_000n;
			// A failed chain-type read would answer temporarily-unavailable. The wallet must get the
			// refusal that tells it to estimate fees instead.
			const chain = ctx.app.chains.get(31337);
			const decided = chain.chainType;
			chain.chainType = async () => {
				throw new Error("the chain type must not be asked");
			};
			onTestFinished(() => {
				chain.chainType = decided;
			});
			const session = await newSession(`fee0-no-type-${Math.random()}`);
			const body = await rpc(
				session.token,
				"pm_getPaymasterData",
				feeZero(session.walletAddress),
			);
			expect(body.error?.message).toBe(
				"maxFeePerGas is required to authorise sponsorship",
			);
		});

		it("is sponsored on a chain with no base fee whose gas price is 0", async () => {
			ctx.chainState.baseFeePerGas = null;
			ctx.chainState.gasPrice = 0n;
			const session = await newSession(`fee0-legacy-free-${Math.random()}`);
			const body = await rpc(
				session.token,
				"pm_getPaymasterData",
				feeZero(session.walletAddress),
			);
			expect(body.error).toBeUndefined();
		});

		it("is refused on an OP Stack chain with base fee 0 while its L1 fee is above 0", async () => {
			ctx.chainState.baseFeePerGas = 0n;
			ctx.chainState.gasPrice = 0n;
			ctx.chainState.l1Fee = 1_000n;
			// The chain type is decided once per chain and kept, and an earlier test may already have
			// decided this stack's chain is not OP Stack. A real chain does not change type, so this
			// test declares the chain OP Stack instead of switching it.
			const chain = ctx.app.chains.get(31337);
			const decided = chain.chainType;
			chain.chainType = async () => "op-stack";
			onTestFinished(() => {
				chain.chainType = decided;
			});
			const session = await newSession(`fee0-l1-${Math.random()}`);
			const body = await rpc(
				session.token,
				"pm_getPaymasterData",
				feeZero(session.walletAddress),
			);
			expect(body.error?.message).toBe(
				"maxFeePerGas is required to authorise sponsorship",
			);
			expect(await ctx.db.select().from(sponsorshipReservations)).toEqual([]);

			ctx.chainState.l1Fee = 0n;
			const free = await rpc(
				session.token,
				"pm_getPaymasterData",
				feeZero(session.walletAddress),
			);
			expect(free.error).toBeUndefined();
		});

		it("still applies the cost cap, to the fee, on a gasless chain", async () => {
			ctx.chainState.baseFeePerGas = 0n;
			ctx.chainState.gasPrice = 0n;
			await setConfig(ADMIN_KEY, {
				...generousConfig,
				maxCostPerTxWei: (ctx.paymasterState.defaultFeeWei - 1n).toString(),
			});
			const session = await newSession(`fee0-cap-${Math.random()}`);
			const body = await rpc(
				session.token,
				"pm_getPaymasterData",
				feeZero(session.walletAddress),
			);
			expect(body.error?.data?.reason).toBe("cost-exceeds-cap");
		});
	});

	it("accepts the documented pre-flight hint", async () => {
		const session = await newSession("preflight-user");
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
			{
				context: { preflight: true },
			},
		);
		expect(body.result?.paymaster).toBeTruthy();
	});
});

// ── deny by default ───────────────────────────────────────────────────────────

describe("deny by default", () => {
	it("refuses a tenant that has never configured sponsorship", async () => {
		const session = await newSession("unconfigured-user");
		await fund(tenantAId, 10n ** 18n);

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);
		expect(body.error?.data?.reason).toBe("sponsorship-disabled");
		expect(body.result).toBeUndefined();
	});

	// R-10 in the storage layer: a value that no longer validates must degrade to no sponsorship,
	// never to permissive.
	it("refuses when the stored configuration no longer validates", async () => {
		const session = await newSession("broken-config-user");
		await fund(tenantAId, 10n ** 18n);
		await ctx.db.insert(tenantSponsorship).values({
			tenantId: tenantAId,
			chainId: 31337,
			config: { enabled: "yes" },
		});

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);
		expect(body.error?.data?.reason).toBe("no-sponsorship-config");
	});

	it("refuses a tenant that switched sponsorship off", async () => {
		const session = await newSession("switched-off-user");
		await fund(tenantAId, 10n ** 18n);
		await setConfig(ADMIN_KEY, { enabled: false });

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);
		expect(body.error?.data?.reason).toBe("sponsorship-disabled");
	});
});

// ── the tenant's paymaster record (openspec tenant-chain-readiness) ───────────

describe("the tenant's paymaster record", () => {
	const bytes16 = () => `0x${tenantAId.replace(/-/g, "")}`;

	// Later tests must find tenant A on the fake chain as the earlier ones left it.
	let wasRegistered = false;
	beforeEach(() => {
		wasRegistered = ctx.paymasterState.registered.has(bytes16());
	});
	afterEach(() => {
		ctx.paymasterState.disabled.delete(bytes16());
		if (wasRegistered) ctx.paymasterState.registered.add(bytes16());
	});

	const decisionRules = async () => {
		const [decision] = await ctx.db
			.select()
			.from(sponsorshipDecisions)
			.where(eq(sponsorshipDecisions.tenantId, tenantAId));
		return decision?.ruleResults as Array<{
			rule: string;
			passed: boolean;
			detail?: string;
		}>;
	};

	it("refuses a tenant disabled on chain before it reserves or signs, though it has a balance", async () => {
		const session = await newSession(`disabled-${Math.random()}`);
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);
		ctx.paymasterState.disabled.add(bytes16());

		const body = await rpc(
			session.token,
			"pm_getPaymasterData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);
		expect(body.result).toBeUndefined();
		expect(body.error?.data?.reason).toBe("sponsorship-disabled");
		expect(body.error?.data?.ruleResults).toContainEqual({
			rule: "paymaster-tenant",
			passed: false,
			detail: "disabled on the paymaster",
		});
		expect(await ctx.db.select().from(sponsorshipReservations)).toEqual([]);
		expect(await decisionRules()).toContainEqual({
			rule: "paymaster-tenant",
			passed: false,
			detail: "disabled on the paymaster",
		});
	});

	it("says an unregistered tenant is not registered, not that it is out of credit", async () => {
		const session = await newSession(`unregistered-${Math.random()}`);
		await setConfig(ADMIN_KEY, generousConfig);
		ctx.paymasterState.registered.delete(bytes16());

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);
		expect(body.error?.data?.reason).toBe("sponsorship-disabled");
		expect(body.error?.data?.ruleResults).toContainEqual({
			rule: "paymaster-tenant",
			passed: false,
			detail: "not registered on the paymaster",
		});
	});

	it("gives a tenant-wide refusal over the chain-scoped one: a target outside the allowlist", async () => {
		const session = await newSession(`off-list-unregistered-${Math.random()}`);
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);
		ctx.paymasterState.registered.delete(bytes16());

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(OTHER, TRANSFER)),
		);
		expect(body.error?.data?.reason).toBe("contract-not-allowed");
		const rules = body.error?.data?.ruleResults ?? [];
		expect(rules.some((r) => r.rule === "paymaster-tenant")).toBe(false);
	});

	it("keeps the tenant-wide no-sponsorship-config reason for a tenant with no rule", async () => {
		const session = await newSession(`empty-unregistered-${Math.random()}`);
		// written directly: whether the admin API accepts this shape is not the point here
		await ctx.db.insert(tenantSponsorship).values({
			tenantId: tenantAId,
			chainId: 31337,
			config: { enabled: true },
		});
		ctx.paymasterState.registered.delete(bytes16());

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);
		expect(body.error?.data?.reason).toBe("no-sponsorship-config");
		const rules = body.error?.data?.ruleResults ?? [];
		expect(rules.some((r) => r.rule === "paymaster-tenant")).toBe(false);
	});

	it("keeps the tenant's own switch as the reason when sponsorship is off", async () => {
		const session = await newSession(`off-unregistered-${Math.random()}`);
		await setConfig(ADMIN_KEY, { enabled: false });
		ctx.paymasterState.registered.delete(bytes16());

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);
		expect(body.error?.data?.reason).toBe("sponsorship-disabled");
		const rules = body.error?.data?.ruleResults ?? [];
		expect(rules.find((r) => r.rule === "sponsorship-enabled")?.passed).toBe(
			false,
		);
		expect(rules.some((r) => r.rule === "paymaster-tenant")).toBe(false);
	});

	it("sponsors again once the tenant is enabled again", async () => {
		const session = await newSession(`reenabled-${Math.random()}`);
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);
		ctx.paymasterState.disabled.add(bytes16());
		const op = candidateOp(session.walletAddress, execute(TOKEN, TRANSFER));
		expect(
			(await rpc(session.token, "pm_getPaymasterStubData", op)).error?.data
				?.reason,
		).toBe("sponsorship-disabled");

		ctx.paymasterState.disabled.delete(bytes16());
		expect(
			(await rpc(session.token, "pm_getPaymasterStubData", op)).result
				?.paymaster,
		).toBeTruthy();
	});
});

// ── the rules, each with its own reason ───────────────────────────────────────

describe("rule refusals", () => {
	beforeEach(async () => {
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);
	});

	it("sponsors an allowed contract and function", async () => {
		const session = await newSession(`allowed-${Math.random()}`);
		const body = await rpc(
			session.token,
			"pm_getPaymasterData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);

		expect(body.error).toBeUndefined();
		expect(body.result?.paymaster.toLowerCase()).toBe(
			"0x15a2075f2407427c5dd0bde9d1966c48bd70e2f2",
		);
		// 130 bytes: the fixed header plus a 65-byte ECDSA signature.
		assert(body.result, "expected paymaster data");
		const { paymasterData } = body.result;
		expect((paymasterData.length - 2) / 2).toBe(130);
	});

	it("refuses a contract that is not allow-listed", async () => {
		const session = await newSession(`contract-${Math.random()}`);
		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(OTHER, TRANSFER)),
		);
		expect(body.error?.data?.reason).toBe("contract-not-allowed");
		expect(body.error?.code).toBe(-32003);
	});

	it("refuses a function that is not allowed, distinguishably from the contract case", async () => {
		const session = await newSession(`function-${Math.random()}`);
		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, APPROVE)),
		);
		expect(body.error?.data?.reason).toBe("function-not-allowed");
		expect(body.error?.code).toBe(-32004);
	});

	it("refuses a transaction above the tenant's cost cap", async () => {
		const session = await newSession(`cap-${Math.random()}`);
		await setConfig(ADMIN_KEY, { ...generousConfig, maxCostPerTxWei: "1" });

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);
		expect(body.error?.data?.reason).toBe("cost-exceeds-cap");
	});

	// The cost cap alone does not bound what a self-bundling session holder collects as
	// beneficiary: preVerificationGas is paid to whoever submits the operation.
	it("refuses a preVerificationGas above the chain's relay cap, though the cost cap allows it", async () => {
		const session = await newSession(`pvg-cap-${Math.random()}`);
		const body = await rpc(
			session.token,
			"pm_getPaymasterData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER), {
				preVerificationGas: "0x989681", // 10_000_001, one over the default cap
			}),
		);
		expect(body.result).toBeUndefined();
		expect(body.error?.data?.reason).toBe("cost-exceeds-cap");
		expect(body.error?.data?.ruleResults).toEqual([
			expect.objectContaining({ rule: "relay-gas-caps", passed: false }),
		]);
		expect(await ctx.db.select().from(sponsorshipReservations)).toEqual([]);
	});

	// The relay merges the tenant's caps over the chain's, upward too, so the authorisation does.
	it("holds the operation to the tenant's own relay caps when they raise the chain's", async () => {
		const session = await newSession(`tenant-cap-${Math.random()}`);
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);
		const [row] = await ctx.db
			.select({ policy: tenants.policy })
			.from(tenants)
			.where(eq(tenants.id, tenantAId));
		assert(row, "expected tenant A to exist");
		await ctx.db
			.update(tenants)
			.set({ policy: { maxPreVerificationGas: "20000000" } })
			.where(eq(tenants.id, tenantAId));
		try {
			const allowed = await rpc(
				session.token,
				"pm_getPaymasterData",
				candidateOp(session.walletAddress, execute(TOKEN, TRANSFER), {
					preVerificationGas: "0x989681", // 10_000_001, over the chain's cap, under the tenant's
				}),
			);
			expect(allowed.error).toBeUndefined();
			expect(allowed.result?.paymasterData).toMatch(/^0x/);

			const refused = await rpc(
				session.token,
				"pm_getPaymasterData",
				candidateOp(session.walletAddress, execute(TOKEN, TRANSFER), {
					nonce: "0x1",
					preVerificationGas: "0x1312d01", // 20_000_001, over the tenant's cap
				}),
			);
			expect(refused.error?.data?.reason).toBe("cost-exceeds-cap");
			expect(refused.error?.data?.ruleResults).toEqual([
				expect.objectContaining({ rule: "relay-gas-caps", passed: false }),
			]);
		} finally {
			await ctx.db
				.update(tenants)
				.set({ policy: row.policy })
				.where(eq(tenants.id, tenantAId));
		}
	});

	// Estimation runs the stub before the wallet knows its gas limits, so the route fills in generous
	// placeholders; those are not what the wallet submits, and `data` checks the real ones.
	it("does not hold a stub's estimation placeholders to the relay caps, but holds what data signs", async () => {
		const session = await newSession(`stub-caps-${Math.random()}`);
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);
		const [stored] = await ctx.db
			.select()
			.from(chainRelayPolicy)
			.where(eq(chainRelayPolicy.chainId, 31337));
		assert(stored, "the test chain's policy was seeded at boot");
		// below the 1,000,000 the route assumes for an absent verificationGasLimit
		await ctx.db
			.update(chainRelayPolicy)
			.set({
				policy: {
					...(stored.policy as Record<string, unknown>),
					maxVerificationGas: "800000",
				},
			})
			.where(eq(chainRelayPolicy.chainId, 31337));
		try {
			const stub = await rpc(session.token, "pm_getPaymasterStubData", {
				sender: session.walletAddress,
				nonce: "0x0",
				callData: execute(TOKEN, TRANSFER),
				maxFeePerGas: "0x77359400",
				maxPriorityFeePerGas: "0x3b9aca00",
			});
			expect(stub.error).toBeUndefined();
			expect(stub.result?.paymaster).toMatch(/^0x/);

			// a value the client sent is still held to the cap, in the stub as in data
			for (const method of [
				"pm_getPaymasterStubData",
				"pm_getPaymasterData",
			] as const) {
				const body = await rpc(
					session.token,
					method,
					candidateOp(session.walletAddress, execute(TOKEN, TRANSFER), {
						verificationGasLimit: "0xdbba0", // 900_000
					}),
				);
				expect(body.error?.data?.reason).toBe("cost-exceeds-cap");
				expect(body.error?.data?.ruleResults).toEqual([
					expect.objectContaining({ rule: "relay-gas-caps", passed: false }),
				]);
			}
		} finally {
			await ctx.db
				.update(chainRelayPolicy)
				.set({ policy: stored.policy })
				.where(eq(chainRelayPolicy.chainId, 31337));
		}
	});

	it("names a wallet's own in-flight limit as its own reason, not the tenant's balance", async () => {
		const session = await newSession(`sender-limit-${Math.random()}`);
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);
		for (let nonce = 0; nonce < MAX_LIVE_RESERVATIONS_PER_SENDER; nonce++) {
			const body = await rpc(
				session.token,
				"pm_getPaymasterData",
				candidateOp(session.walletAddress, execute(TOKEN, TRANSFER), {
					nonce: `0x${nonce.toString(16)}`,
				}),
			);
			expect(body.error).toBeUndefined();
		}

		const body = await rpc(
			session.token,
			"pm_getPaymasterData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER), {
				nonce: `0x${MAX_LIVE_RESERVATIONS_PER_SENDER.toString(16)}`,
			}),
		);
		expect(body.error?.code).toBe(-32012);
		expect(body.error?.data?.reason).toBe("sender-limit");
		expect(body.error?.data?.retryable).toBe(true);
		const [decision] = await ctx.db
			.select({ reason: sponsorshipDecisions.reason })
			.from(sponsorshipDecisions)
			.where(eq(sponsorshipDecisions.outcome, "refused"));
		expect(decision?.reason).toBe("sender-limit");
	});

	it("names exhaustion rather than failing generically when the balance is empty", async () => {
		const session = await newSession(`balance-${Math.random()}`);
		await fund(tenantAId, 1n);

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);
		expect(body.error?.data?.reason).toBe("insufficient-balance");
		expect(body.error?.data?.retryable).toBe(false);
	});

	it("reports an outstanding deficit as its own reason", async () => {
		const session = await newSession(`deficit-${Math.random()}`);
		await fund(tenantAId, 10n ** 18n, 1n);

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);
		expect(body.error?.data?.reason).toBe("tenant-in-deficit");
	});

	// A user adding a passkey on a new device holds no native token, so this has to work with
	// nothing about the wallet in the tenant's allowlist — a tenant that forgot to list something
	// must not be able to break its own users' account recovery.
	it("sponsors wallet management with nothing about the wallet allow-listed", async () => {
		const session = await newSession(`wallet-mgmt-${Math.random()}`);
		const selfCall = execute(session.walletAddress, ADD_OWNER);
		await setConfig(ADMIN_KEY, generousConfig);

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, selfCall),
		);
		expect(body.error).toBeUndefined();
	});

	it("refuses wallet management only after the tenant explicitly opts out", async () => {
		const session = await newSession(`wallet-mgmt-off-${Math.random()}`);
		const selfCall = execute(session.walletAddress, ADD_OWNER);

		await setConfig(ADMIN_KEY, {
			...generousConfig,
			walletManagement: { enabled: false },
		});

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, selfCall),
		);
		expect(body.error?.data?.reason).toBe("wallet-management-not-sponsored");
	});

	it("refuses a wallet-management operation above the tenant's lowered cap, even under a generous tenant cap", async () => {
		const session = await newSession(`wallet-mgmt-cap-${Math.random()}`);
		const selfCall = execute(session.walletAddress, ADD_OWNER);

		await setConfig(ADMIN_KEY, {
			...generousConfig,
			walletManagement: { enabled: true, maxCostPerTxWei: "1" },
		});

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, selfCall),
		);
		expect(body.error?.data?.reason).toBe("cost-exceeds-cap");
	});

	// Platform policy, not the tenant's: a tenant may lower the cap and never raise it.
	it("rejects a tenant wallet-management cap above the platform cap at write time", async () => {
		const response = await ctx.app.inject({
			method: "PUT",
			url: "/v1/admin/sponsorship?chainId=31337",
			headers: {
				authorization: `Bearer ${ADMIN_KEY}`,
				origin: TENANT_A.walletOrigin,
				"if-match": '"0"',
			},
			payload: {
				...generousSettings,
				walletManagement: {
					enabled: true,
					maxCostPerTxWei: (10n ** 19n).toString(),
				},
			},
		});
		expect(response.statusCode).toBe(400);
		expect(response.json().issues[0].path).toBe(
			"walletManagement.maxCostPerTxWei",
		);
	});

	it("carries the rule-by-rule results so the wallet can log which rule failed", async () => {
		const session = await newSession(`rules-${Math.random()}`);
		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(OTHER, TRANSFER)),
		);

		assert(body.error?.data, "expected the error to carry data");
		const rules = body.error.data.ruleResults;
		expect(rules.find((r) => r.rule === "contract-allowlist")?.passed).toBe(
			false,
		);
		expect(rules.find((r) => r.rule === "sponsorship-enabled")?.passed).toBe(
			true,
		);
	});
});

// ── R-21: an outage must not look like a refusal ──────────────────────────────

describe("availability", () => {
	it("reports an unreachable chain as an outage, not as a rule refusal", async () => {
		const session = await newSession("outage-user");
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);
		ctx.paymasterState.unreachable = true;

		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);
		expect(body.error?.data?.reason).toBe("temporarily-unavailable");
		expect(body.error?.data?.retryable).toBe(true);
		// The raw error stays in the server log: the client sees only a fixed detail.
		expect(
			body.error?.data?.ruleResults.find(
				(r) => r.rule === "paymaster-reachable",
			)?.detail,
		).toBe("paymaster read failed");
		expect(JSON.stringify(body)).not.toContain("chain unreachable");
	});

	it("reserves and signs nothing while the chain's relay policy would refuse the operation", async () => {
		const session = await newSession(`chain-policy-${Math.random()}`);
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);
		const [stored] = await ctx.db
			.select()
			.from(chainRelayPolicy)
			.where(eq(chainRelayPolicy.chainId, 31337));
		assert(stored, "the test chain's policy was seeded at boot");
		// a hand edit the relay refuses in every deployment class
		await ctx.db
			.update(chainRelayPolicy)
			.set({ policy: { maxCallGas: 5 } })
			.where(eq(chainRelayPolicy.chainId, 31337));
		try {
			for (const method of [
				"pm_getPaymasterStubData",
				"pm_getPaymasterData",
			] as const) {
				const body = await rpc(
					session.token,
					method,
					candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
				);
				expect(body.result).toBeUndefined();
				expect(body.error?.data?.reason).toBe("temporarily-unavailable");
				expect(body.error?.data?.ruleResults).toEqual([
					expect.objectContaining({ rule: "chain-policy", passed: false }),
				]);
				// the caller is not told how the deployment is configured
				expect(JSON.stringify(body)).not.toMatch(
					/maxCallGas|GIANO_CHAINS|USEROP_/,
				);
			}
			expect(await ctx.db.select().from(sponsorshipReservations)).toEqual([]);
			// counted as its own outage cause, which the chain-policy alert watches, not as the signer
			const metrics = (await ctx.app.inject({ method: "GET", url: "/metrics" }))
				.body;
			expect(metrics).toMatch(
				/giano_sponsorship_unavailable_total\{cause="chain-policy"\} [1-9]/,
			);
		} finally {
			await ctx.db
				.update(chainRelayPolicy)
				.set({ policy: stored.policy })
				.where(eq(chainRelayPolicy.chainId, 31337));
		}

		// fixed: sponsored again on the next decision
		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);
		expect(body.result?.paymaster).toBeTruthy();
	});
});

// ── the stub/data split ───────────────────────────────────────────────────────

describe("stub versus data", () => {
	beforeEach(async () => {
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);
	});

	/**
	 * The split is the point. The stub call runs during estimation, possibly repeatedly, and is also
	 * what the wallet's review screen calls before it renders an approve button — so it must not
	 * reserve, or the ledger would fill with claims for operations nobody approved.
	 */
	it("reserves nothing on a stub call and reserves on a data call", async () => {
		const session = await newSession(`split-${Math.random()}`);
		const op = candidateOp(session.walletAddress, execute(TOKEN, TRANSFER));

		await rpc(session.token, "pm_getPaymasterStubData", op);
		await rpc(session.token, "pm_getPaymasterStubData", op);

		const afterStubs = await ctx.app.inject({
			method: "GET",
			url: "/v1/admin/sponsorship/balance?chainId=31337",
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
		});
		expect((afterStubs.json() as { reservedWei: string }).reservedWei).toBe(
			"0",
		);

		await rpc(session.token, "pm_getPaymasterData", op);

		const afterData = await ctx.app.inject({
			method: "GET",
			url: "/v1/admin/sponsorship/balance?chainId=31337",
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
		});
		expect(
			BigInt((afterData.json() as { reservedWei: string }).reservedWei),
		).toBeGreaterThan(0n);
	});

	it("labels the decision and signature metrics with the tenant slug, never the tenant id (B4)", async () => {
		const session = await newSession(`metric-label-${Math.random()}`);
		const op = candidateOp(session.walletAddress, execute(TOKEN, TRANSFER));
		const signed = await rpc(session.token, "pm_getPaymasterData", op);
		expect(signed.result).toBeDefined();

		const metrics = (await ctx.app.inject({ method: "GET", url: "/metrics" }))
			.body;
		const lines = (name: string) =>
			metrics.split("\n").filter((line) => line.startsWith(`${name}{`));
		for (const name of [
			"giano_sponsorship_decisions_total",
			"giano_sponsorship_signatures_total",
		]) {
			expect(lines(name).length).toBeGreaterThan(0);
			for (const line of lines(name))
				expect(line).toContain(`tenant="${TENANT_A.slug}"`);
		}
		expect(metrics).not.toContain(tenantAId);
	});

	it("returns a stub whose signature is the same length as a real one", async () => {
		const session = await newSession(`stublen-${Math.random()}`);
		const op = candidateOp(session.walletAddress, execute(TOKEN, TRANSFER));

		const stub = await rpc(session.token, "pm_getPaymasterStubData", op);
		const real = await rpc(session.token, "pm_getPaymasterData", op);
		assert(stub.result, "expected stub data");
		assert(real.result, "expected paymaster data");
		const stubData = stub.result.paymasterData;
		const realData = real.result.paymasterData;
		expect(stubData.length).toBe(realData.length);
		expect(stubData).not.toBe(realData);
	});

	// The chain enforces one operation per (sender, nonce); the ledger must not reserve twice for it.
	it("refuses a second authorisation for the same operation", async () => {
		const session = await newSession(`double-${Math.random()}`);
		const op = candidateOp(session.walletAddress, execute(TOKEN, TRANSFER));

		expect(
			(await rpc(session.token, "pm_getPaymasterData", op)).error,
		).toBeUndefined();
		const second = await rpc(session.token, "pm_getPaymasterData", op);
		expect(second.error?.data?.reason).toBe("insufficient-balance");
	});

	/**
	 * D5's scenario at the HTTP boundary. Several authorisations requested in parallel against a
	 * balance that covers only some: the overdrawing ones must be refused *before* a signature
	 * exists, because the chain cannot undo a settlement.
	 */
	it("refuses concurrently requested authorisations that would collectively overdraw", async () => {
		const session = await newSession(`concurrent-${Math.random()}`);

		// The charge per operation, computed the way the service does: gas prefund + pinned fee +
		// overhead bound. Funding 2.5× it means exactly two of the three can be authorised.
		const gasPrefund =
			2_000_000_000n * (50_000n + 500_000n + 150_000n + 100_000n + 200_000n);
		const feeWei = 100_000_000_000_000n;
		const overheadWei =
			2_000_000_000n * (40_000n + ((200_000n + 100_000n) * 1000n) / 10_000n);
		const singleCharge = gasPrefund + feeWei + overheadWei;

		await setConfig(ADMIN_KEY, {
			...generousConfig,
			maxCostPerTxWei: (singleCharge * 2n).toString(),
		});
		await fund(tenantAId, (singleCharge * 5n) / 2n);

		const results = await Promise.all([
			rpc(
				session.token,
				"pm_getPaymasterData",
				candidateOp(session.walletAddress, execute(TOKEN, TRANSFER), {
					nonce: "0x1",
				}),
			),
			rpc(
				session.token,
				"pm_getPaymasterData",
				candidateOp(session.walletAddress, execute(TOKEN, TRANSFER), {
					nonce: "0x2",
				}),
			),
			rpc(
				session.token,
				"pm_getPaymasterData",
				candidateOp(session.walletAddress, execute(TOKEN, TRANSFER), {
					nonce: "0x3",
				}),
			),
		]);

		// Two signed, one refused before a signature existed — which is the only order in which the
		// chain cannot be left settling more than the tenant holds.
		expect(results.filter((r) => r.result)).toHaveLength(2);
		const refused = results.filter((r) => r.error);
		expect(refused).toHaveLength(1);
		expect(refused[0].error?.data?.reason).toBe("insufficient-balance");
	});
});

// ── rules as records (openspec sponsorship-rules-api) ─────────────────────────

describe("sponsorship rules as records", () => {
	const THIRD = "0x5555555555555555555555555555555555555555" as Address;

	beforeEach(async () => {
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);
	});

	async function rulesOf(tenantId: string) {
		return ctx.db
			.select()
			.from(tenantSponsorshipRules)
			.where(eq(tenantSponsorshipRules.tenantId, tenantId));
	}

	it("creates a rule with no reference and no expiry for a contract named alone", async () => {
		const rules = await rulesOf(tenantAId);
		expect(rules).toHaveLength(1);
		expect(rules[0]).toMatchObject({
			contract: TOKEN,
			functions: [TRANSFER],
			clientReference: null,
			expiresAt: null,
		});
	});

	it("ignores an expired rule", async () => {
		await ctx.db.insert(tenantSponsorshipRules).values({
			tenantId: tenantAId,
			chainId: 31337,
			contract: OTHER,
			functions: "all",
			expiresAt: new Date(Date.now() - 1_000),
		});
		const session = await newSession(`expired-${Math.random()}`);
		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(OTHER, TRANSFER)),
		);
		expect(body.error?.data?.reason).toBe("contract-not-allowed");
	});

	it("allows a call to a contract whose rule has a reference and a future expiry", async () => {
		await ctx.db.insert(tenantSponsorshipRules).values({
			tenantId: tenantAId,
			chainId: 31337,
			contract: OTHER,
			functions: "all",
			clientReference: "milestone-1",
			expiresAt: new Date(Date.now() + 60_000),
		});
		const session = await newSession(`referenced-${Math.random()}`);
		const body = await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(OTHER, TRANSFER)),
		);
		expect(body.error).toBeUndefined();
	});

	it("records the rule that allowed a decision", async () => {
		const session = await newSession(`rule-ids-${Math.random()}`);
		await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);
		const [rule] = await rulesOf(tenantAId);
		const res = await ctx.app.inject({
			method: "GET",
			url: "/v1/admin/sponsorship/decisions?chainId=31337",
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
		});
		const [decision] = (
			res.json() as { decisions: Array<{ outcome: string; ruleIds: string[] }> }
		).decisions;
		expect(decision.outcome).toBe("allowed");
		expect(decision.ruleIds).toEqual([rule.id]);
	});

	const ruleEvents = async () =>
		(
			await ctx.db
				.select()
				.from(tenantSponsorshipRuleEvents)
				.where(eq(tenantSponsorshipRuleEvents.tenantId, tenantAId))
		).length;

	const writeSettings = (
		method: "PUT" | "PATCH",
		body: unknown,
		ifMatch?: string,
	) =>
		ctx.app.inject({
			method,
			url: "/v1/admin/sponsorship?chainId=31337",
			headers: {
				authorization: `Bearer ${ADMIN_KEY}`,
				...(ifMatch === undefined ? {} : { "if-match": ifMatch }),
			},
			payload: body as object,
		});

	it.each([
		["PUT", { ...generousSettings, allowlist: [] }],
		[
			"PUT",
			{
				...generousSettings,
				allowlist: [{ contract: OTHER, functions: "all" }],
			},
		],
		["PATCH", { allowlist: [{ contract: OTHER, functions: "all" }] }],
	] as const)(
		"refuses a settings %s that names allowlist, pointing to the rules routes, and changes nothing",
		async (method, body) => {
			const before = await ruleEvents();
			const res = await writeSettings(method, body, '"1"');
			expect(res.statusCode).toBe(400);
			const refusal = res.json() as {
				error: string;
				issues: Array<{ path: string; message: string }>;
			};
			expect(refusal.error).toBe("validation");
			expect(refusal.issues).toHaveLength(1);
			expect(refusal.issues[0].path).toBe("allowlist");
			expect(refusal.issues[0].message).toContain(
				"/v1/admin/sponsorship/rules",
			);
			expect(await ruleEvents()).toBe(before);
			expect((await rulesOf(tenantAId)).map((r) => r.contract)).toEqual([
				TOKEN,
			]);
			const [row] = await ctx.db
				.select({ version: tenantSponsorship.version })
				.from(tenantSponsorship)
				.where(eq(tenantSponsorship.tenantId, tenantAId));
			expect(row.version).toBe(1);
		},
	);

	it.each([
		["PUT", { enabled: true, maxCostPerTxWei: "12345" }],
		["PATCH", { maxCostPerTxWei: "12345" }],
	] as const)(
		"refuses a settings %s without If-Match with 428, and changes nothing",
		async (method, body) => {
			const res = await writeSettings(method, body);
			expect(res.statusCode).toBe(428);
			expect((res.json() as { error: string }).error).toBe(
				"precondition-required",
			);
			const [row] = await ctx.db
				.select()
				.from(tenantSponsorship)
				.where(eq(tenantSponsorship.tenantId, tenantAId));
			expect(row.version).toBe(1);
			expect(row.config).toMatchObject({
				maxCostPerTxWei: generousSettings.maxCostPerTxWei,
			});
		},
	);

	it("requires If-Match of a tenant with no settings too: version 0", async () => {
		await ctx.db.delete(tenantSponsorship);
		expect((await writeSettings("PUT", generousSettings)).statusCode).toBe(428);
		const stale = await writeSettings("PUT", generousSettings, '"3"');
		expect(stale.statusCode).toBe(412);
		expect(stale.json()).toMatchObject({
			error: "version-mismatch",
			currentVersion: 0,
		});
		const first = await writeSettings("PUT", generousSettings, '"0"');
		expect(first.statusCode).toBe(200);
		expect((first.json() as { version: number }).version).toBe(1);
	});

	it.each(["PUT", "PATCH"] as const)(
		"changes no rule on a settings %s, and returns settings without an allowlist",
		async (method) => {
			const before = await ruleEvents();
			const res = await writeSettings(
				method,
				method === "PUT"
					? { enabled: true, maxCostPerTxWei: "12345" }
					: { maxCostPerTxWei: "12345" },
				'"1"',
			);
			expect(res.statusCode).toBe(200);
			expect((res.json() as { config: unknown }).config).toEqual({
				enabled: true,
				maxCostPerTxWei: "12345",
			});
			expect(await ruleEvents()).toBe(before);
			expect(await rulesOf(tenantAId)).toHaveLength(1);
		},
	);

	it("leaves the settings version alone when a rule is created, changed or removed", async () => {
		const headers = { authorization: `Bearer ${ADMIN_KEY}` };
		const created = await ctx.app.inject({
			method: "POST",
			url: "/v1/admin/sponsorship/rules?chainId=31337",
			headers,
			payload: { contract: OTHER, functions: "all" },
		});
		expect(created.statusCode).toBe(201);
		const id = (created.json() as { id: string }).id;
		await ctx.app.inject({
			method: "PATCH",
			url: `/v1/admin/sponsorship/rules/${id}?chainId=31337`,
			headers,
			payload: { functions: [TRANSFER] },
		});
		await ctx.app.inject({
			method: "DELETE",
			url: `/v1/admin/sponsorship/rules/${id}?chainId=31337`,
			headers,
		});
		// The version read before the rule writes still writes the settings.
		const res = await writeSettings("PATCH", { maxCostPerTxWei: "777" }, '"1"');
		expect(res.statusCode, res.body).toBe(200);
	});

	describe("an allowlist an earlier release stored", () => {
		const leftover = [
			{ contract: OTHER, functions: "all" },
			{ contract: THIRD, functions: "all" },
		];
		const storedConfig = async () =>
			(
				await ctx.db
					.select({ config: tenantSponsorship.config })
					.from(tenantSponsorship)
					.where(eq(tenantSponsorship.tenantId, tenantAId))
			)[0].config as Record<string, unknown>;

		beforeEach(async () => {
			await ctx.db
				.update(tenantSponsorship)
				.set({ config: { ...generousSettings, allowlist: leftover } })
				.where(eq(tenantSponsorship.tenantId, tenantAId));
			await ctx.db.insert(tenantSponsorshipHistory).values({
				tenantId: tenantAId,
				chainId: 31337,
				config: { ...generousSettings, allowlist: leftover },
			});
		});

		it("is not returned and does not make the settings invalid", async () => {
			const res = await ctx.app.inject({
				method: "GET",
				url: "/v1/admin/sponsorship?chainId=31337",
				headers: { authorization: `Bearer ${ADMIN_KEY}` },
			});
			expect(res.json()).toMatchObject({ configured: true, valid: true });
			expect((res.json() as { config: unknown }).config).toEqual(
				generousSettings,
			);
			const history = await ctx.app.inject({
				method: "GET",
				url: "/v1/admin/sponsorship/history?chainId=31337",
				headers: { authorization: `Bearer ${ADMIN_KEY}` },
			});
			for (const revision of (
				history.json() as { revisions: Array<{ config: object }> }
			).revisions)
				expect(revision.config).not.toHaveProperty("allowlist");
		});

		it("decides nothing: the rules do, and they are what they were", async () => {
			const session = await newSession(`leftover-${Math.random()}`);
			const allowed = await rpc(
				session.token,
				"pm_getPaymasterStubData",
				candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
			);
			expect(allowed.error).toBeUndefined();
			// OTHER is in the stored allowlist and has no rule.
			const refused = await rpc(
				session.token,
				"pm_getPaymasterStubData",
				candidateOp(session.walletAddress, execute(OTHER, TRANSFER)),
			);
			expect(refused.error?.data?.reason).toBe("contract-not-allowed");
			expect((await rulesOf(tenantAId)).map((r) => r.contract)).toEqual([
				TOKEN,
			]);
		});

		it("stays stored as it is through a settings write, which records a revision without it", async () => {
			const before = await ruleEvents();
			const patched = await writeSettings(
				"PATCH",
				{ maxCostPerTxWei: "4242" },
				'"1"',
			);
			expect(patched.statusCode, patched.body).toBe(200);
			expect((patched.json() as { config: unknown }).config).toEqual({
				enabled: true,
				maxCostPerTxWei: "4242",
			});
			expect(await storedConfig()).toEqual({
				enabled: true,
				maxCostPerTxWei: "4242",
				allowlist: leftover,
			});
			const replaced = await writeSettings("PUT", { enabled: false }, '"2"');
			expect(replaced.statusCode, replaced.body).toBe(200);
			expect(await storedConfig()).toEqual({
				enabled: false,
				allowlist: leftover,
			});
			const [latest] = await ctx.db
				.select({ config: tenantSponsorshipHistory.config })
				.from(tenantSponsorshipHistory)
				.where(eq(tenantSponsorshipHistory.tenantId, tenantAId))
				.orderBy(desc(tenantSponsorshipHistory.createdAt))
				.limit(1);
			expect(latest.config).toEqual({ enabled: false });
			// No rule was read, created or removed on the way.
			expect(await ruleEvents()).toBe(before);
			expect((await rulesOf(tenantAId)).map((r) => r.contract)).toEqual([
				TOKEN,
			]);
		});

		it("is not written into the settings a tenant with none creates", async () => {
			await ctx.db.delete(tenantSponsorship);
			await writeSettings("PUT", generousSettings, '"0"');
			expect(await storedConfig()).toEqual(generousSettings);
		});
	});

	it("records each rule change as an event", async () => {
		await setConfig(ADMIN_KEY, {
			...generousConfig,
			rules: [{ contract: THIRD, functions: "all" }],
		});
		const events = await ctx.db
			.select()
			.from(tenantSponsorshipRuleEvents)
			.where(eq(tenantSponsorshipRuleEvents.tenantId, tenantAId));
		expect(events.map((e) => e.action).sort()).toEqual([
			"created",
			"created",
			"deleted",
		]);
		expect(events.every((e) => e.createdByKeyHash !== null)).toBe(true);
	});
});

// ── R-06: the audit trail ─────────────────────────────────────────────────────

describe("decision records", () => {
	it("records both allowed and refused decisions, including pre-flight ones", async () => {
		const session = await newSession(`audit-${Math.random()}`);
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);

		await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);
		await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(OTHER, TRANSFER)),
		);

		const res = await ctx.app.inject({
			method: "GET",
			url: "/v1/admin/sponsorship/decisions?chainId=31337",
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
		});
		const decisions = (
			res.json() as {
				decisions: Array<{
					outcome: string;
					reason: string | null;
					method: string;
				}>;
			}
		).decisions;

		expect(
			decisions.some((d) => d.outcome === "allowed" && d.method === "stub"),
		).toBe(true);
		// The record stores the *stable* reason, so a dashboard can group by it; the human-readable
		// detail lives in the rule results alongside it.
		const refusal = decisions.find((d) => d.outcome === "refused");
		expect(refusal?.reason).toBe("contract-not-allowed");
	});

	it("keeps one tenant's decisions out of another's view", async () => {
		const session = await newSession(`isolation-${Math.random()}`);
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 10n ** 18n);
		await rpc(
			session.token,
			"pm_getPaymasterStubData",
			candidateOp(session.walletAddress, execute(TOKEN, TRANSFER)),
		);

		const res = await ctx.app.inject({
			method: "GET",
			url: "/v1/admin/sponsorship/decisions?chainId=31337",
			headers: { authorization: `Bearer ${TENANT_B.adminKey}` },
		});
		expect((res.json() as { decisions: unknown[] }).decisions).toHaveLength(0);
	});
});

// ── the admin write path ──────────────────────────────────────────────────────

describe("tenant configuration", () => {
	it("rejects an invalid rule set with per-path messages, and stores nothing", async () => {
		const res = await setConfig(ADMIN_KEY, { enabled: true });
		expect(res.statusCode).toBe(400);
		const issues = (
			res.json() as { issues: Array<{ path: string }> }
		).issues.map((i) => i.path);
		expect(issues).toContain("maxCostPerTxWei");

		const rows = await ctx.db
			.select()
			.from(tenantSponsorship)
			.where(eq(tenantSponsorship.tenantId, tenantAId));
		expect(rows).toHaveLength(0);
	});

	it("normalises a function signature to a selector on write", async () => {
		await setConfig(ADMIN_KEY, {
			enabled: true,
			maxCostPerTxWei: "1000",
			rules: [{ contract: TOKEN, functions: ["transfer(address,uint256)"] }],
		});

		const res = await ctx.app.inject({
			method: "GET",
			url: "/v1/admin/sponsorship/rules?chainId=31337",
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
		});
		const { rules } = res.json() as { rules: Array<{ functions: string[] }> };
		expect(rules[0].functions).toEqual([TRANSFER]);
	});

	it("records who changed the rules and when", async () => {
		await setConfig(ADMIN_KEY, generousConfig);
		await setConfig(ADMIN_KEY, { ...generousConfig, maxCostPerTxWei: "999" });

		const res = await ctx.app.inject({
			method: "GET",
			url: "/v1/admin/sponsorship/history?chainId=31337",
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
		});
		const revisions = (
			res.json() as { revisions: Array<{ createdByKeyHash: string | null }> }
		).revisions;
		expect(revisions.length).toBeGreaterThanOrEqual(2);
		// The key's hash, never the key itself.
		expect(revisions[0].createdByKeyHash).toMatch(/^[0-9a-f]{64}$/);
	});

	it("merges a partial update and re-validates the whole thing", async () => {
		await setConfig(ADMIN_KEY, generousConfig);

		const patched = await ctx.app.inject({
			method: "PATCH",
			url: "/v1/admin/sponsorship?chainId=31337",
			headers: { authorization: `Bearer ${ADMIN_KEY}`, "if-match": '"1"' },
			payload: { maxCostPerTxWei: "12345" },
		});
		expect(patched.statusCode).toBe(200);
		expect(
			(patched.json() as { config: { maxCostPerTxWei: string } }).config,
		).toMatchObject({
			maxCostPerTxWei: "12345",
		});

		// A patch must not be able to leave the settings in a state a full replace would reject.
		const broken = await ctx.app.inject({
			method: "PATCH",
			url: "/v1/admin/sponsorship?chainId=31337",
			headers: { authorization: `Bearer ${ADMIN_KEY}`, "if-match": '"2"' },
			payload: {
				maxCostPerTxWei: undefined,
				enabled: true,
				walletManagement: { enabled: "yes" },
			},
		});
		expect(broken.statusCode).toBe(400);
	});

	it("is scoped to the tenant whose key authorised the request", async () => {
		await setConfig(ADMIN_KEY, generousConfig);

		const other = await ctx.app.inject({
			method: "GET",
			url: "/v1/admin/sponsorship?chainId=31337",
			headers: { authorization: `Bearer ${TENANT_B.adminKey}` },
		});
		expect((other.json() as { configured: boolean }).configured).toBe(false);
		void tenantBId;
	});

	// D7: the balance moves only through the chain, and the fee is Giano's to set.
	it("offers no way for a tenant to set its own balance or fee", async () => {
		const res = await setConfig(ADMIN_KEY, {
			...generousConfig,
			balanceWei: "1000000",
			feeWei: "0",
		});
		expect(res.statusCode).toBe(400);
	});
});

describe("tenant reads", () => {
	it("reports the balance, the reservations and where to fund", async () => {
		await setConfig(ADMIN_KEY, generousConfig);
		await fund(tenantAId, 5n * 10n ** 17n);

		const res = await ctx.app.inject({
			method: "GET",
			url: "/v1/admin/sponsorship/balance?chainId=31337",
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
		});
		const body = res.json() as {
			balanceWei: string;
			availableWei: string;
			registered: boolean;
			blockNumber: string;
			fundingInstructions: { to: string; call: string; tenantId: string };
		};

		expect(body.balanceWei).toBe((5n * 10n ** 17n).toString());
		expect(body.registered).toBe(true);
		// The block height is what lets a tenant reproduce the figure from the chain.
		expect(body.blockNumber).toBe("100");
		expect(body.fundingInstructions.tenantId).toBe(
			`0x${tenantAId.replace(/-/g, "")}`,
		);
		expect(body.fundingInstructions.call).toContain("depositFor");
	});

	it("reports an unreachable chain as unavailable rather than as a zero balance", async () => {
		ctx.paymasterState.unreachable = true;
		const res = await ctx.app.inject({
			method: "GET",
			url: "/v1/admin/sponsorship/balance?chainId=31337",
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
		});
		expect(res.statusCode).toBe(503);
		// A category, never the error's message: viem's names the node's URL.
		expect(res.json()).toEqual({
			error: "chain-unreachable",
			message: "the chain's RPC failed (unreachable)",
		});
	});
});
