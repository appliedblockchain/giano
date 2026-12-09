import type { PublicClient } from "viem";
import { describe, expect, it } from "vitest";
import { createPaymasterReader } from "../src/services/paymaster-contract.js";

const PAYMASTER = "0x00000000000000000000000000000000000000aa" as const;
const TENANT = "0x0123456789abcdef0123456789abcdef" as const;

/** A client that answers the paymaster's views and records every read. */
function fakeClient({
	defaultFeeWei = 100n,
	override,
}: {
	defaultFeeWei?: bigint;
	override?: bigint;
} = {}) {
	const reads: string[] = [];
	const state = { defaultFeeWei };
	const client = {
		readContract: async ({ functionName }: { functionName: string }) => {
			reads.push(functionName);
			switch (functionName) {
				case "getTenant":
					return {
						registered: true,
						enabled: true,
						hasFeeOverride: override !== undefined,
						withdrawAddress: PAYMASTER,
						balance: 10n,
						deficit: 0n,
						feeWeiOverride: override ?? 0n,
					};
				case "postOpGasAllowance":
					return 50_000n;
				case "penaltyBps":
					return 1_000n;
				case "defaultFeeWei":
					return state.defaultFeeWei;
				default:
					throw new Error(`unexpected read ${functionName}`);
			}
		},
	} as unknown as PublicClient;
	return { client, reads, state };
}

describe("PaymasterReader.tenant", () => {
	it("makes one live read per decision: the record, with the default fee from the cached params", async () => {
		const { client, reads } = fakeClient();
		const reader = createPaymasterReader({ client, address: PAYMASTER });
		await reader.params();
		reads.length = 0;

		const first = await reader.tenant(TENANT);
		const second = await reader.tenant(TENANT);
		expect(first.feeWei).toBe(100n);
		expect(second.feeWei).toBe(100n);
		expect(reads).toEqual(["getTenant", "getTenant"]);
	});

	it("takes the tenant's fee override over the default, as GianoPaymaster.feeFor does", async () => {
		const { client } = fakeClient({ override: 7n });
		const reader = createPaymasterReader({ client, address: PAYMASTER });
		expect((await reader.tenant(TENANT)).feeWei).toBe(7n);
	});

	it("applies a new default fee once the params cache expires", async () => {
		const { client, state } = fakeClient();
		const reader = createPaymasterReader({
			client,
			address: PAYMASTER,
			cacheTtlMs: 0,
		});
		expect((await reader.tenant(TENANT)).feeWei).toBe(100n);
		state.defaultFeeWei = 200n;
		expect((await reader.tenant(TENANT)).feeWei).toBe(200n);
	});
});
