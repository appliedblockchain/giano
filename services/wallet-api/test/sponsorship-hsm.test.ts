import { privateKeyToAccount } from "viem/accounts";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { sponsorshipReservations } from "../src/db/schema.js";
import { createKmsSignerAdapter } from "../src/services/kms-signer-adapter.js";
import { type FakeKmsOptions, fakeKms, KEY, KEY_ARN } from "./fake-kms.js";
import {
	type SponsorshipTestContext,
	startSponsorshipStack,
	stopTestStack,
	TEST_SPONSORSHIP_SIGNER_KEY,
} from "./setup.js";
import { refusedRules, stackHelpers } from "./sponsorship-helpers.js";

/**
 * Sponsorship with an HSM (AWS KMS) signer, end to end through the HTTP surface, with a fake KMS client
 * (OpenSpec hsm-signing-keys, spec sponsorship-signer):
 *
 * - "The signer is in the paymaster's signer set before a chain is sponsored": an hsm key is refused
 *   until the signer-set check confirms it, and a local key never is.
 * - "A key-service outage degrades sponsorship without a crash": `/readyz` and sponsorship while KMS
 *   fails or does not answer, and their recovery with no restart.
 */

const HSM_ADDRESS = privateKeyToAccount(KEY).address.toLowerCase();
const LOCAL_ADDRESS = privateKeyToAccount(
	TEST_SPONSORSHIP_SIGNER_KEY,
).address.toLowerCase();
/** Short, so a test of a KMS call that never answers stays quick. */
const DEADLINE_MS = 300;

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
				hsmSignerAdapterFor: (keyRef) =>
					createKmsSignerAdapter({
						keyRef,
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
		it("checks the chain itself when no check has run, and refuses when the address is missing", async () => {
			ctx.paymasterState.signers = new Set();
			const result = await helpers.sponsor();
			expect(result.error?.data?.reason).toBe("temporarily-unavailable");
			expect(refusedRules(result)).toEqual(["signer-registered"]);
			expect(ctx.app.chains.sole.signerSet?.registered).toBe(false);
		});

		it("checks the chain itself when no check has run, and sponsors when the address is there", async () => {
			ctx.paymasterState.signers = new Set([HSM_ADDRESS]);
			expect(ctx.app.chains.sole.signerSet).toBeUndefined();
			expect((await helpers.sponsor()).error).toBeUndefined();
			expect(ctx.app.chains.sole.signerSet?.registered).toBe(true);
		});

		it("sponsors on a chain whose paymaster has the address, with a KMS signature", async () => {
			ctx.paymasterState.signers = new Set([HSM_ADDRESS]);
			await ctx.app.chains.checkSignerSet();
			expect(ctx.app.chains.sole.signerSet?.registered).toBe(true);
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
			expect(ctx.app.chains.sole.signerSet?.registered).toBe(false);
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
			expect(ctx.app.chains.sole.signerSet?.registered).toBeUndefined();
			const refused = await helpers.sponsor();
			expect(refused.error?.data?.reason).toBe("temporarily-unavailable");
			expect(refusedRules(refused)).toEqual(["signer-registered"]);
			ctx.paymasterState.unreachable = false;
			// The request checks the chain itself before it signs.
			expect((await helpers.sponsor()).error).toBeUndefined();
			expect(ctx.app.chains.sole.signerSet?.registered).toBe(true);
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
			expect(ctx.app.chains.sole.signerSet?.registered).toBe(true);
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
		expect(ctx.app.chains.sole.signerSet?.registered).toBe(false);
		expect((await helpers.sponsor()).error).toBeUndefined();
	});
});
