/**
 * The doctor's tenant roster read (scripts/doctor/paymaster.ts): it falls back to the tenant ids
 * the operator named only when the paymaster itself says it has no roster (a revert, or no return
 * data). A read that failed for any other reason is thrown, so an unreachable RPC is not reported
 * as a paymaster without a roster.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import {
	createPublicClient,
	custom,
	decodeFunctionData,
	encodeFunctionResult,
	type Hex,
	type PublicClient,
} from "viem";
import { gianoPaymasterAbi } from "../generated";
import {
	isMissingFunctionError,
	readTenantRoster,
} from "../scripts/doctor/paymaster";

const PAYMASTER = "0x00000000000000000000000000000000000000dd";
const TENANT = "11111111-1111-4111-8111-111111111111";
const TENANT_ID = "0x11111111111141118111111111111111";

type Answer = (functionName: string, args: readonly unknown[]) => Hex;

/** A client whose eth_call is answered by `answer`, by the paymaster function called. */
function clientAnswering(answer: Answer): PublicClient {
	return createPublicClient({
		transport: custom(
			{
				async request({ method, params }) {
					if (method !== "eth_call") throw new Error(`unexpected ${method}`);
					const { functionName, args } = decodeFunctionData({
						abi: gianoPaymasterAbi,
						data: (params as [{ data: Hex }])[0].data,
					});
					return answer(functionName, args ?? []);
				},
			},
			{ retryCount: 0 },
		),
	}) as PublicClient;
}

const record = (balance: bigint) =>
	({
		registered: true,
		enabled: true,
		hasFeeOverride: false,
		withdrawAddress: PAYMASTER,
		balance,
		deficit: 0n,
		feeWeiOverride: 0n,
	}) as const;

/** Answers getTenant with a funded record; `tenantCount` is the caller's. */
const withTenant =
	(tenantCount: () => Hex): Answer =>
	(functionName) => {
		if (functionName === "tenantCount") return tenantCount();
		if (functionName === "getTenant")
			return encodeFunctionResult({
				abi: gianoPaymasterAbi,
				functionName: "getTenant",
				result: record(5n),
			});
		throw new Error(`unexpected call of ${functionName}`);
	};

const rpcError = (code: number, message: string) => () => {
	throw Object.assign(new Error(message), { code });
};

test("the roster is read from the chain, in pages", async () => {
	const client = clientAnswering((functionName, args) => {
		if (functionName === "tenantCount")
			return encodeFunctionResult({
				abi: gianoPaymasterAbi,
				functionName: "tenantCount",
				result: 1n,
			});
		assert.equal(functionName, "getTenants");
		assert.deepEqual(args, [0n, 1n]);
		return encodeFunctionResult({
			abi: gianoPaymasterAbi,
			functionName: "getTenants",
			result: [[TENANT_ID], [record(7n)]],
		});
	});
	const { rows, source } = await readTenantRoster(client, PAYMASTER, {});
	assert.equal(source, "chain");
	assert.deepEqual(rows, [
		{
			id: TENANT_ID,
			registered: true,
			enabled: true,
			balance: 7n,
			deficit: 0n,
		},
	]);
});

test("a paymaster without tenantCount (no return data, or a revert) falls back to the named ids", async () => {
	for (const [what, tenantCount] of [
		["no return data", () => "0x" as Hex],
		["a revert", rpcError(3, "execution reverted")],
		[
			"a revert reported as an internal error",
			rpcError(-32603, "execution reverted"),
		],
	] as const) {
		const client = clientAnswering(withTenant(tenantCount));
		const named = await readTenantRoster(client, PAYMASTER, {
			tenants: TENANT,
		});
		assert.equal(named.source, "flags", what);
		assert.equal(named.rows.length, 1, what);
		assert.equal(named.rows[0].id, TENANT_ID, what);
		assert.equal(named.rows[0].balance, 5n, what);
		const none = await readTenantRoster(client, PAYMASTER, {});
		assert.deepEqual(none, { rows: [], source: "none" }, what);
	}
});

test("a roster read that failed for another reason is thrown, not read as a missing roster", async () => {
	for (const [what, tenantCount] of [
		[
			"an unreachable RPC",
			() => {
				throw new TypeError("fetch failed");
			},
		],
		["a gateway's internal error", rpcError(-32603, "upstream unavailable")],
		["a rate limit", rpcError(-32005, "rate limit exceeded")],
	] as const) {
		const client = clientAnswering(withTenant(tenantCount));
		await assert.rejects(
			readTenantRoster(client, PAYMASTER, { tenants: TENANT }),
			(error: unknown) => {
				assert.equal(isMissingFunctionError(error), false, what);
				return true;
			},
			what,
		);
	}
	assert.equal(isMissingFunctionError(new Error("execution reverted")), false);
});
