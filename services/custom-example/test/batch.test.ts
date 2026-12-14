import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { describe, it } from "node:test";
import type { ActionApi } from "../src/lib/run.ts";

// batch.ts and its imports use extensionless relative imports (Vite resolves them). Node's test
// runner does not, so resolve "./x" to "./x.ts" here, then load batch.ts after the hook is in place.
registerHooks({
	resolve(specifier, context, next) {
		try {
			return next(specifier, context);
		} catch (error) {
			if (specifier.startsWith(".") && !/\.[cm]?[jt]sx?$/.test(specifier))
				return next(`${specifier}.ts`, context);
			throw error;
		}
	},
});
const { sendCallsParams, submitCalls } = await import("../src/lib/batch.ts");

const CHAIN_ID = 31337;
const WALLET = "0xa25927650FB4562358350Add9981b0A4Eae5B821";
const TOKEN = "0x5FbDB2315678afecb367f032d93F642f64180aa3";
const ID = `0x${"ab".repeat(32)}`;
const CALLS = [
	{ to: TOKEN, value: "0x0", data: "0x1234" },
	{ to: TOKEN, value: "0x0", data: "0x5678" },
] as const;

type Request = { method: string; params?: unknown };

/** A provider that answers from `answers`, in order per method, and records every request. */
function fakeApi(answers: Record<string, unknown[]>) {
	const requests: Request[] = [];
	const patches: Record<string, unknown>[] = [];
	const api = {
		id: "test",
		provider: {
			request: async ({ method, params }: Request) => {
				requests.push({ method, params });
				const queue = answers[method];
				if (!queue || queue.length === 0)
					throw new Error(`the method ${method} does not exist`);
				const answer = queue.length > 1 ? queue.shift() : queue[0];
				if (answer instanceof Error) throw answer;
				return answer;
			},
		},
		update: (patch: Record<string, unknown>) => patches.push(patch),
	} as unknown as ActionApi;
	return { api, requests, patches };
}

const supported = { "0x7a69": { atomic: { status: "supported" } } };
const receipt = { success: true, paymaster: TOKEN, actualGasCost: "0x1" };

describe("sendCallsParams", () => {
	it("asks for an atomic EIP-5792 2.0.0 batch on the chain, from the account", () => {
		assert.deepEqual(sendCallsParams(CHAIN_ID, WALLET, [...CALLS]), {
			version: "2.0.0",
			chainId: "0x7a69",
			from: WALLET,
			atomicRequired: true,
			calls: CALLS,
		});
	});
});

describe("submitCalls", () => {
	it("sends the batch, records its id, waits until it is final and keeps its status as the result", async () => {
		const { api, requests, patches } = fakeApi({
			wallet_getCapabilities: [supported],
			wallet_sendCalls: [{ id: ID }],
			wallet_getCallsStatus: [
				{ id: ID, status: 100, atomic: true },
				{ id: ID, status: 200, atomic: true, receipts: [] },
			],
			waitForUserOperationReceipt: [receipt],
		});
		const status = await submitCalls(api, WALLET, CHAIN_ID, [...CALLS]);
		assert.equal(status.status, 200);
		assert.deepEqual(
			requests.map((request) => request.method),
			[
				"wallet_getCapabilities",
				"wallet_sendCalls",
				"wallet_getCallsStatus",
				"wallet_getCallsStatus",
				"waitForUserOperationReceipt",
			],
		);
		assert.deepEqual(patches[0], { userOpHash: ID, status: "submitted" });
		// The receipt names the paymaster for payer attribution; the batch status stays the result.
		assert.ok(patches.some((patch) => patch.receipt === receipt));
		assert.equal(patches.at(-1)?.result, status);
	});

	it("refuses before any popup when the connector has no EIP-5792 batches", async () => {
		const { api, requests } = fakeApi({});
		await assert.rejects(
			submitCalls(api, WALLET, CHAIN_ID, [...CALLS]),
			/does not answer wallet_getCapabilities, so it has no EIP-5792 batches/,
		);
		assert.deepEqual(
			requests.map((request) => request.method),
			["wallet_getCapabilities"],
		);
	});

	it("refuses when the wallet reports no atomic batches on this chain", async () => {
		const { api, requests } = fakeApi({ wallet_getCapabilities: [{}] });
		await assert.rejects(
			submitCalls(api, WALLET, CHAIN_ID, [...CALLS]),
			/reports no atomic batches on chain 0x7a69/,
		);
		assert.equal(requests.length, 1);
	});
});
