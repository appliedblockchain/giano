import assert from "node:assert";
import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import type { Address, Hex } from "viem";
import { encodeFunctionData } from "viem";
import { expect } from "vitest";
import {
	paymasterTenants,
	sponsorshipDecisions,
	sponsorshipReservations,
	tenants,
} from "../src/db/schema.js";
import { ceremonyHelpers } from "./helpers/ceremony.js";
import { ADMIN_KEY, type SponsorshipTestContext, TENANT_A } from "./setup.js";

/**
 * Sponsorship requests through the HTTP surface, for the tests of the sponsorship signer: tenant A with a
 * funded balance and a rule for a token transfer, a new passkey session for each call, and the
 * paymaster JSON-RPC call.
 */

const TOKEN = "0x3333333333333333333333333333333333333333" as Address;
const TRANSFER = "0xa9059cbb" as Hex;
const ENTRY_POINT = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";

export type RpcResult = {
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

type Injecting = Pick<SponsorshipTestContext["app"], "inject">;

/** What the helpers below return of an injected response. */
export type SettingsWrite = {
	statusCode: number;
	body: string;
	headers: Record<string, unknown>;
	json: <T = unknown>() => T;
};

/** A contract to sponsor, as the body of `POST /v1/admin/sponsorship/rules` names it. */
export type RuleInput = { contract: string; functions: "all" | string[] };

/**
 * Writes a tenant's sponsorship settings the way a client must: reads the version, then sends it as
 * `If-Match`. Returns the response of the write.
 */
export async function writeSponsorshipSettings(
	app: Injecting,
	adminKey: string,
	settings: Record<string, unknown>,
	method: "PUT" | "PATCH" = "PUT",
): Promise<SettingsWrite> {
	const headers = { authorization: `Bearer ${adminKey}` };
	const read = await app.inject({
		method: "GET",
		url: "/v1/admin/sponsorship?chainId=31337",
		headers,
	});
	const version = (read.json() as { version?: number }).version ?? 0;
	return app.inject({
		method,
		url: "/v1/admin/sponsorship?chainId=31337",
		headers: { ...headers, "if-match": `"${version}"` },
		payload: settings,
	});
}

/**
 * Sets a tenant's sponsorship for a test: the settings, and when `rules` is given, exactly those
 * rules, through the rules routes (every existing rule is removed first). Returns the response of
 * the settings write; a rule the API refuses fails the test.
 */
export async function setSponsorship(
	app: Injecting,
	adminKey: string,
	{ rules, ...settings }: Record<string, unknown> & { rules?: RuleInput[] },
): Promise<SettingsWrite> {
	const written = await writeSponsorshipSettings(app, adminKey, settings);
	if (written.statusCode !== 200 || rules === undefined) return written;
	const headers = { authorization: `Bearer ${adminKey}` };
	const listed = await app.inject({
		method: "GET",
		url: "/v1/admin/sponsorship/rules?chainId=31337&limit=500",
		headers,
	});
	for (const rule of (listed.json() as { rules: { id: string }[] }).rules) {
		const removed = await app.inject({
			method: "DELETE",
			url: `/v1/admin/sponsorship/rules/${rule.id}?chainId=31337`,
			headers,
		});
		expect(removed.statusCode, removed.body).toBeLessThan(300);
	}
	for (const rule of rules) {
		const created = await app.inject({
			method: "POST",
			url: "/v1/admin/sponsorship/rules?chainId=31337",
			headers,
			payload: rule,
		});
		expect(created.statusCode, created.body).toBe(201);
	}
	return written;
}

/** One stack and its helpers: a tenant with a funded balance, a session and a sponsorship call. */
export function stackHelpers(
	get: () => SponsorshipTestContext,
	/** Prefixes each new user's external id; give each helper over one database its own. */
	userPrefix = "hsm-user",
) {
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
		for (const chain of ctx.app.chains.all) chain.signerSet = undefined;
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
		const res = await setSponsorship(ctx.app, ADMIN_KEY, {
			enabled: true,
			maxCostPerTxWei: (10n ** 17n).toString(),
			rules: [{ contract: TOKEN, functions: [TRANSFER] }],
		});
		expect(res.statusCode).toBe(200);
	}

	let externalUser = 0;
	const ceremony = ceremonyHelpers(get);
	async function newSession() {
		const body = await ceremony.register(`${userPrefix}-${++externalUser}`);
		return {
			token: body.session.token,
			walletAddress: body.walletAddress as Address,
		};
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

export const refusedRules = (result: RpcResult) =>
	(result.error?.data?.ruleResults ?? [])
		.filter((rule) => !rule.passed)
		.map((rule) => rule.rule);
