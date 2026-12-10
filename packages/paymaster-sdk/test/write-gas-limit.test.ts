import type { Hex } from "viem";
import { describe, expect, it } from "vitest";
import {
	GianoPaymasterClient,
	type PaymasterPublicClient,
	type PaymasterWalletClient,
} from "../src/client";
import { PaymasterSdkError } from "../src/errors";
import { GianoTimelockClient } from "../src/timelock";

const PAYMASTER = "0x4Bf0c2F63C4fA20D88B8126298fFFC64710Ece96" as const;
const TIMELOCK = "0x7111111111111111111111111111111111111111" as const;
const SENDER = "0x2222222222222222222222222222222222222222" as const;
const TENANT = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";
const OPERATION = `0x${"5a".repeat(32)}` as Hex;
const HASH = `0x${"ab".repeat(32)}` as Hex;

// Silent Data runs unsigned calls from a random address, so role-gated simulations fail.
function silentDataPublicClient() {
	const calls: string[] = [];
	const client = {
		simulateContract: async () => {
			calls.push("simulateContract");
			throw new Error("AccessControlUnauthorizedAccount(0x93aa…, role)");
		},
		estimateContractGas: async () => {
			calls.push("estimateContractGas");
			throw new Error("AccessControlUnauthorizedAccount(0x93aa…, role)");
		},
	} as unknown as PaymasterPublicClient;
	return { calls, client };
}

function wallet() {
	const written: { gas?: bigint; functionName?: string; value?: bigint }[] = [];
	const walletClient = {
		account: { address: SENDER, type: "json-rpc" },
		chain: undefined,
		writeContract: async (request: (typeof written)[number]) => {
			written.push(request);
			return HASH;
		},
	} as unknown as PaymasterWalletClient;
	return { written, walletClient };
}

describe("writeGasLimit", () => {
	it("sends a paymaster write with the fixed limit, without simulating or estimating", async () => {
		const { calls, client: publicClient } = silentDataPublicClient();
		const { written, walletClient } = wallet();
		const client = new GianoPaymasterClient({
			address: PAYMASTER,
			publicClient,
			walletClient,
			writeGasLimit: 1_000_000n,
		});

		const result = await client.depositFor(TENANT, 30_000_000_000_000_000n);

		expect(result.hash).toBe(HASH);
		expect(calls).toEqual([]);
		expect(written).toHaveLength(1);
		expect(written[0].gas).toBe(1_000_000n);
		expect(written[0].functionName).toBe("depositFor");
		expect(written[0].value).toBe(30_000_000_000_000_000n);
	});

	it("is kept by withWallet and by the timelock client the paymaster client creates", async () => {
		const { calls, client: publicClient } = silentDataPublicClient();
		const { written, walletClient } = wallet();
		const readOnly = new GianoPaymasterClient({
			address: PAYMASTER,
			publicClient,
			writeGasLimit: 750_000n,
		});

		await readOnly.withWallet(walletClient).depositFor(TENANT, 1n);
		await readOnly
			.withWallet(walletClient)
			.timelock(TIMELOCK)
			.cancel(OPERATION);

		expect(calls).toEqual([]);
		expect(written.map((request) => request.gas)).toEqual([750_000n, 750_000n]);
	});

	it("sends a timelock write with the fixed limit, without simulating or estimating", async () => {
		const { calls, client: publicClient } = silentDataPublicClient();
		const { written, walletClient } = wallet();
		const timelock = new GianoTimelockClient({
			address: TIMELOCK,
			paymaster: PAYMASTER,
			publicClient,
			walletClient,
			writeGasLimit: 2_000_000n,
		});

		await timelock.cancel(OPERATION);
		await new GianoTimelockClient({
			address: TIMELOCK,
			paymaster: PAYMASTER,
			publicClient,
			writeGasLimit: 2_000_000n,
		})
			.withWallet(walletClient)
			.cancel(OPERATION);

		expect(calls).toEqual([]);
		expect(written.map((request) => request.gas)).toEqual([
			2_000_000n,
			2_000_000n,
		]);
		expect(written[0].functionName).toBe("cancel");
	});

	it("still simulates every write when unset, so a refusal is named before anything is sent", async () => {
		const { calls, client: publicClient } = silentDataPublicClient();
		const { written, walletClient } = wallet();
		const client = new GianoPaymasterClient({
			address: PAYMASTER,
			publicClient,
			walletClient,
		});

		await expect(client.depositFor(TENANT, 1n)).rejects.toThrow();

		expect(calls).toEqual(["simulateContract"]);
		expect(written).toEqual([]);
	});

	it("refuses a limit that is not a positive number of gas units", () => {
		const { client: publicClient } = silentDataPublicClient();
		for (const writeGasLimit of [0n, -1n]) {
			expect(
				() =>
					new GianoPaymasterClient({
						address: PAYMASTER,
						publicClient,
						writeGasLimit,
					}),
			).toThrow(PaymasterSdkError);
			expect(
				() =>
					new GianoTimelockClient({
						address: TIMELOCK,
						paymaster: PAYMASTER,
						publicClient,
						writeGasLimit,
					}),
			).toThrow(PaymasterSdkError);
		}
	});
});
