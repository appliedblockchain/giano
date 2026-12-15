import assert from "node:assert";
import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import type { Address, Hex } from "viem";
import { encodeFunctionData } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
	paymasterTenants,
	sponsorshipDecisions,
	sponsorshipReservations,
	tenants,
} from "../src/db/schema.js";
import { createKmsSignerAdapter } from "../src/services/kms-signer-adapter.js";
import { type FakeKmsOptions, fakeKms, KEY, KEY_ARN } from "./fake-kms.js";
import {
	ADMIN_KEY,
	type SponsorshipTestContext,
	startSponsorshipStack,
	stopTestStack,
	TENANT_A,
	TEST_SPONSORSHIP_SIGNER_KEY,
} from "./setup.js";
import {
	createAuthenticator,
	makeRegistrationResponse,
} from "./webauthn-fixtures.js";

/**
 * Sponsorship with an HSM (AWS KMS) signer, end to end through the HTTP surface, with a fake KMS client
 * (OpenSpec hsm-signing-keys, spec sponsorship-signer):
 *
 * - "The signer is in the paymaster's signer set before a chain is sponsored": an hsm key is refused
 *   until the signer-set check confirms it, and a local key never is.
 * - "A key-service outage degrades sponsorship without a crash": `/readyz` and sponsorship while KMS
 *   fails or does not answer, and their recovery with no restart.
 */

const TOKEN = "0x3333333333333333333333333333333333333333" as Address;
const TRANSFER = "0xa9059cbb" as Hex;
const ENTRY_POINT = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";
const HSM_ADDRESS = privateKeyToAccount(KEY).address.toLowerCase();
const LOCAL_ADDRESS = privateKeyToAccount(
	TEST_SPONSORSHIP_SIGNER_KEY,
).address.toLowerCase();
/** Short, so a test of a KMS call that never answers stays quick. */
const DEADLINE_MS = 300;

type RpcResult = {
	result?: { paymaster: string; paymasterData: string };
	error?: {
		code: number;
		message: string;
		data?: {
			reason: string;
			ruleResults: Array<{ rule: string; passed: boolean; detail?: string }>;
		};
	};
};

/** One stack and its helpers: a tenant with a funded balance, a session and a sponsorship call. */
function stackHelpers(get: () => SponsorshipTestContext) {
	let tenantId = "";

	async function setUp() {
		const ctx = get();
		const rows = await ctx.db
			.select({ id: tenants.id, slug: tenants.slug })
			.from(tenants);
		const row = rows.find((r) => r.slug === TENANT_A.slug);
		assert(row, "expected tenant A to exist");
		tenantId = row.id;
	}

	async function reset() {
		const ctx = get();
		await ctx.db.delete(sponsorshipDecisions);
		await ctx.db.delete(sponsorshipReservations);
		await ctx.db.delete(paymasterTenants);
		ctx.paymasterState.unreachable = false;
		ctx.paymasterState.signers = undefined;
		for (const chain of ctx.app.chains.all) chain.signerRegistered = undefined;
		const bytes16 = `0x${tenantId.replace(/-/g, "")}`;
		ctx.paymasterState.registered.add(bytes16);
		ctx.paymasterState.tenantBalances.set(bytes16, 10n ** 18n);
		await ctx.db.insert(paymasterTenants).values({
			tenantId,
			chainId: 31337,
			paymasterAddress: "0x15a2075f2407427c5dd0bde9d1966c48bd70e2f2",
			balanceWei: (10n ** 18n).toString(),
			deficitWei: "0",
		});
		const res = await ctx.app.inject({
			method: "PUT",
			url: "/v1/admin/sponsorship",
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
			payload: {
				enabled: true,
				maxCostPerTxWei: (10n ** 17n).toString(),
				allowlist: [{ contract: TOKEN, functions: [TRANSFER] }],
			},
		});
		expect(res.statusCode).toBe(200);
	}

	let externalUser = 0;
	async function newSession() {
		const ctx = get();
		const externalUserId = `hsm-user-${++externalUser}`;
		const auth = createAuthenticator();
		const options = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: { origin: TENANT_A.walletOrigin },
			payload: { externalUserId, kind: "registration" },
		});
		const verified = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TENANT_A.walletOrigin },
			payload: {
				externalUserId,
				response: makeRegistrationResponse(auth, {
					challenge: (options.json() as { challenge: string }).challenge,
					origin: TENANT_A.walletOrigin,
					rpId: TENANT_A.rpId,
				}),
			},
		});
		const body = verified.json() as {
			walletAddress: Address;
			session: { token: string };
		};
		return { token: body.session.token, walletAddress: body.walletAddress };
	}

	async function sponsor(
		method:
			| "pm_getPaymasterStubData"
			| "pm_getPaymasterData" = "pm_getPaymasterData",
	): Promise<RpcResult> {
		const ctx = get();
		const { token, walletAddress } = await newSession();
		const callData = encodeFunctionData({
			abi: gianoSmartWalletAbi,
			functionName: "execute",
			args: [TOKEN, 0n, `${TRANSFER}${"00".repeat(64)}` as Hex],
		});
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
					{
						sender: walletAddress,
						nonce: "0x0",
						callData,
						callGasLimit: "0x30d40",
						verificationGasLimit: "0x7a120",
						preVerificationGas: "0xc350",
						maxFeePerGas: "0x77359400",
						maxPriorityFeePerGas: "0x3b9aca00",
						paymasterVerificationGasLimit: "0x249f0",
						paymasterPostOpGasLimit: "0x186a0",
					},
					ENTRY_POINT,
					"0x7a69",
					{},
				],
			},
		});
		return res.json() as RpcResult;
	}

	return { setUp, reset, sponsor };
}

const refusedRules = (result: RpcResult) =>
	(result.error?.data?.ruleResults ?? [])
		.filter((rule) => !rule.passed)
		.map((rule) => rule.rule);

describe("an hsm (AWS KMS) sponsorship signer", () => {
	let ctx: SponsorshipTestContext;
	const kms: FakeKmsOptions = {};
	const helpers = stackHelpers(() => ctx);

	beforeAll(async () => {
		ctx = await startSponsorshipStack(
			{
				SPONSORSHIP_SIGNER_KIND: "hsm",
				SPONSORSHIP_SIGNER_KEY_REF: KEY_ARN,
				SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI: (10n ** 18n).toString(),
			},
			{
				hsmSignerAdapter: createKmsSignerAdapter({
					keyRef: KEY_ARN,
					client: fakeKms(kms).client,
					deadlineMs: DEADLINE_MS,
					// Every `/readyz` reaches the fake KMS, so a test sees a change at once.
					pingCacheMs: 0,
				}),
			},
		);
		await helpers.setUp();
	}, 180_000);

	afterAll(async () => {
		if (ctx) await stopTestStack(ctx);
	});

	beforeEach(async () => {
		kms.failGetPublicKey = false;
		kms.failSign = false;
		kms.hang = undefined;
		await helpers.reset();
	});

	describe("the signer-set check", () => {
		it("refuses sponsorship before the check has confirmed the address", async () => {
			const result = await helpers.sponsor();
			expect(result.error?.data?.reason).toBe("temporarily-unavailable");
			expect(refusedRules(result)).toEqual(["signer-registered"]);
		});

		it("sponsors on a chain whose paymaster has the address, with a KMS signature", async () => {
			ctx.paymasterState.signers = new Set([HSM_ADDRESS]);
			await ctx.app.chains.checkSignerSet();
			expect(ctx.app.chains.sole.signerRegistered).toBe(true);
			const stub = await helpers.sponsor("pm_getPaymasterStubData");
			expect(stub.error).toBeUndefined();
			const result = await helpers.sponsor();
			expect(result.error).toBeUndefined();
			// paymasterData carries the signer's address (bytes 25 to 44 of its 130).
			expect(result.result?.paymasterData.toLowerCase()).toContain(
				HSM_ADDRESS.slice(2),
			);
		});

		it("refuses, stub and real call, on a chain whose paymaster does not have the address", async () => {
			ctx.paymasterState.signers = new Set([LOCAL_ADDRESS]);
			await ctx.app.chains.checkSignerSet();
			expect(ctx.app.chains.sole.signerRegistered).toBe(false);
			for (const method of [
				"pm_getPaymasterStubData",
				"pm_getPaymasterData",
			] as const) {
				const result = await helpers.sponsor(method);
				expect(result.error?.data?.reason).toBe("temporarily-unavailable");
				expect(refusedRules(result)).toEqual(["signer-registered"]);
			}
			// Refused before anything was reserved or signed.
			expect(await ctx.db.select().from(sponsorshipReservations)).toEqual([]);
		});

		it("sponsors after the address is added, with no restart", async () => {
			ctx.paymasterState.signers = new Set();
			await ctx.app.chains.checkSignerSet();
			expect((await helpers.sponsor()).error?.data?.reason).toBe(
				"temporarily-unavailable",
			);
			ctx.paymasterState.signers.add(HSM_ADDRESS);
			await ctx.app.chains.checkSignerSet();
			expect((await helpers.sponsor()).error).toBeUndefined();
		});

		it("refuses after the address is removed while running", async () => {
			ctx.paymasterState.signers = new Set([HSM_ADDRESS]);
			await ctx.app.chains.checkSignerSet();
			expect((await helpers.sponsor()).error).toBeUndefined();
			ctx.paymasterState.signers.delete(HSM_ADDRESS);
			await ctx.app.chains.checkSignerSet();
			const result = await helpers.sponsor();
			expect(result.error?.data?.reason).toBe("temporarily-unavailable");
			expect(refusedRules(result)).toEqual(["signer-registered"]);
		});

		it("checks a chain that was unreachable once it is reachable, and sponsors only then", async () => {
			ctx.paymasterState.signers = new Set([HSM_ADDRESS]);
			ctx.paymasterState.unreachable = true;
			await ctx.app.chains.checkSignerSet();
			expect(ctx.app.chains.sole.signerRegistered).toBeUndefined();
			ctx.paymasterState.unreachable = false;
			expect((await helpers.sponsor()).error?.data?.reason).toBe(
				"temporarily-unavailable",
			);
			await ctx.app.chains.checkSignerSet();
			expect((await helpers.sponsor()).error).toBeUndefined();
		});

		it("starts with sponsorship unavailable while KMS is down, and checks once it can be reached", async () => {
			ctx.paymasterState.signers = new Set([HSM_ADDRESS]);
			kms.failGetPublicKey = true;
			kms.failSign = true;
			await ctx.app.chains.checkSignerSet();
			const readyz = await ctx.app.inject({ method: "GET", url: "/readyz" });
			expect(readyz.statusCode).toBe(503);
			expect((await helpers.sponsor()).error?.data?.reason).toBe(
				"temporarily-unavailable",
			);
			kms.failGetPublicKey = false;
			kms.failSign = false;
			await ctx.app.chains.checkSignerSet();
			expect(ctx.app.chains.sole.signerRegistered).toBe(true);
			expect((await helpers.sponsor()).error).toBeUndefined();
		});
	});

	describe("a key-service outage", () => {
		beforeEach(async () => {
			ctx.paymasterState.signers = new Set([HSM_ADDRESS]);
			await ctx.app.chains.checkSignerSet();
		});

		it("reports the signer unavailable and refuses sponsorship while KMS refuses Sign, then recovers", async () => {
			kms.failSign = true;
			const readyz = await ctx.app.inject({ method: "GET", url: "/readyz" });
			expect(readyz.statusCode).toBe(503);
			expect(readyz.json()).toMatchObject({
				message: "the sponsorship signer is unavailable",
			});
			// The Helm readinessProbe's check leaves out the shared signer, so the pod stays in its Service.
			const probe = await ctx.app.inject({
				method: "GET",
				url: "/readyz?signer=skip",
			});
			expect(probe.statusCode).toBe(200);
			expect(probe.json()).toEqual({ status: "ready" });
			const result = await helpers.sponsor();
			expect(result.error?.data?.reason).toBe("temporarily-unavailable");
			expect(refusedRules(result)).toContain("sign");
			// The reservation was released, not held until its TTL.
			const reservations = await ctx.db.select().from(sponsorshipReservations);
			expect(reservations.map((r) => r.state)).toEqual(["released"]);

			kms.failSign = false;
			const recovered = await ctx.app.inject({ method: "GET", url: "/readyz" });
			expect(recovered.statusCode).toBe(200);
			expect((await helpers.sponsor()).error).toBeUndefined();
		});

		it("fails at the deadline instead of waiting while KMS does not answer, then recovers", async () => {
			kms.hang = "Sign";
			let started = Date.now();
			const readyz = await ctx.app.inject({ method: "GET", url: "/readyz" });
			expect(readyz.statusCode).toBe(503);
			expect(readyz.json()).toMatchObject({
				message: "the sponsorship signer is unavailable",
			});
			expect(Date.now() - started).toBeLessThan(DEADLINE_MS + 2_000);

			started = Date.now();
			const result = await helpers.sponsor();
			expect(result.error?.data?.reason).toBe("temporarily-unavailable");
			expect(refusedRules(result)).toContain("sign");
			expect(Date.now() - started).toBeLessThan(DEADLINE_MS + 5_000);

			kms.hang = undefined;
			const recovered = await ctx.app.inject({ method: "GET", url: "/readyz" });
			expect(recovered.statusCode).toBe(200);
			expect((await helpers.sponsor()).error).toBeUndefined();
		});
	});
});

describe("a local sponsorship signer", () => {
	let ctx: SponsorshipTestContext;
	const helpers = stackHelpers(() => ctx);

	beforeAll(async () => {
		ctx = await startSponsorshipStack({
			SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI: (10n ** 18n).toString(),
		});
		await helpers.setUp();
	}, 180_000);

	afterAll(async () => {
		if (ctx) await stopTestStack(ctx);
	});

	beforeEach(async () => {
		await helpers.reset();
	});

	it("is not refused because the check has not run", async () => {
		expect((await helpers.sponsor()).error).toBeUndefined();
	});

	it("is not refused when its address is not yet in the signer set", async () => {
		ctx.paymasterState.signers = new Set();
		await ctx.app.chains.checkSignerSet();
		expect(ctx.app.chains.sole.signerRegistered).toBe(false);
		expect((await helpers.sponsor()).error).toBeUndefined();
	});
});
