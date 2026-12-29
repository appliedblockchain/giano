import { afterEach, describe, expect, it, vi } from "vitest";
import { createConnectOptions } from "../src/thin/connect-options";
import {
	GIANO_CAPABILITIES,
	getCapabilities,
	toCallsStatus,
} from "../src/thin/eip5792";
import { quantity, toHexChainId } from "../src/thin/encoding";
import {
	fetchUserOpReceipt,
	ReceiptUnreachableError,
	userOpReceiptUrl,
} from "../src/thin/receipt";
import { createSessionCache } from "../src/thin/session-cache";

const HASH = `0x${"ab".repeat(32)}`;
const SOURCE = { walletOrigin: "https://wallet.test", walletApiPath: "/api" };
const ADDRESS = "0x1111111111111111111111111111111111111111";

function memoryStorage(initial: Record<string, string> = {}) {
	const values = new Map(Object.entries(initial));
	return {
		values,
		getItem: (key: string) => values.get(key) ?? null,
		setItem: (key: string, value: string) => void values.set(key, value),
		removeItem: (key: string) => void values.delete(key),
	};
}

afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

describe("encoding", () => {
	it("writes a chain id as hex and passes a hex quantity through", () => {
		expect(toHexChainId(31337)).toBe("0x7a69");
		expect(quantity(255)).toBe("0xff");
		expect(quantity(255n)).toBe("0xff");
		expect(quantity("0x10")).toBe("0x10");
	});
});

describe("session cache", () => {
	const KEY = "giano:sdk:session:https://wallet.test:31337";

	it("reads and writes under a key namespaced by wallet origin and chain", () => {
		const storage = memoryStorage();
		const cache = createSessionCache({
			storage,
			walletOrigin: "https://wallet.test",
			chainId: 31337,
		});
		expect(cache.read()).toBeNull();
		cache.write({ accounts: [ADDRESS], chainId: "0x7a69" });
		expect(storage.values.get(KEY)).toBe(
			JSON.stringify({ accounts: [ADDRESS], chainId: "0x7a69" }),
		);
		expect(cache.read()).toEqual({ accounts: [ADDRESS], chainId: "0x7a69" });
		cache.write(null);
		expect(storage.values.has(KEY)).toBe(false);
	});

	it("does not read a session stored under the pre-namespacing key: the dApp is not connected", () => {
		const legacy = JSON.stringify({ accounts: [ADDRESS], chainId: "0x1" });
		const storage = memoryStorage({ "giano:sdk:session": legacy });
		const cache = createSessionCache({
			storage,
			walletOrigin: "https://wallet.test",
			chainId: 31337,
		});
		expect(cache.read()).toBeNull();
		// Nothing is migrated or removed, and connecting again writes the namespaced key.
		expect(storage.values.has(KEY)).toBe(false);
		expect(storage.values.get("giano:sdk:session")).toBe(legacy);
		cache.write({ accounts: [ADDRESS], chainId: "0x7a69" });
		expect(cache.read()).toEqual({ accounts: [ADDRESS], chainId: "0x7a69" });
	});

	it("reads null for a value that is not JSON, and keeps nothing without a storage", () => {
		const cache = createSessionCache({
			storage: memoryStorage({ [KEY]: "{not json" }),
			walletOrigin: "https://wallet.test",
			chainId: 31337,
		});
		expect(cache.read()).toBeNull();
		const none = createSessionCache({
			storage: undefined,
			walletOrigin: "https://wallet.test",
			chainId: 31337,
		});
		none.write({ accounts: [ADDRESS], chainId: "0x1" });
		expect(none.read()).toBeNull();
	});
});

describe("connect options", () => {
	it("returns the request's params untouched when there is nothing to add", () => {
		const params = [{ other: 1 }];
		expect(createConnectOptions({})(params)).toBe(params);
		expect(createConnectOptions({})(undefined)).toBeUndefined();
	});

	it("adds the provider's options, and lets the request's own hint win", () => {
		const withOptions = createConnectOptions({
			passkeyUserName: () => "maria@example.com",
			loginHint: ADDRESS,
			prompt: "create",
		});
		expect(withOptions(undefined)).toEqual([
			{
				loginHint: ADDRESS,
				prompt: "create",
				passkeyUserName: "maria@example.com",
			},
		]);
		const other = "0x2222222222222222222222222222222222222222";
		expect(withOptions([{ loginHint: other, kept: true }, "rest"])).toEqual([
			{
				kept: true,
				loginHint: other,
				prompt: "create",
				passkeyUserName: "maria@example.com",
			},
			"rest",
		]);
	});

	it("leaves out an invalid value with a warning that does not print it", () => {
		const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
		const withOptions = createConnectOptions({
			loginHint: "not-an-address",
			prompt: () => {
				throw new Error("secret");
			},
		});
		expect(withOptions(undefined)).toBeUndefined();
		expect(warn).toHaveBeenCalledTimes(2);
		for (const [message] of warn.mock.calls) {
			expect(String(message)).not.toContain("not-an-address");
			expect(String(message)).not.toContain("secret");
		}
	});
});

describe("EIP-5792 answers", () => {
	it("answers capabilities for the provider's chain only", () => {
		expect(getCapabilities([ADDRESS], 31337)).toEqual({
			"0x7a69": GIANO_CAPABILITIES,
		});
		expect(getCapabilities([ADDRESS, ["0x7a69", "0x1"]], 31337)).toEqual({
			"0x7a69": GIANO_CAPABILITIES,
		});
		expect(getCapabilities([ADDRESS, ["0x1", "nonsense"]], 31337)).toEqual({});
	});

	it("maps a receipt to a status: pending, succeeded, reverted", () => {
		expect(toCallsStatus(HASH, "0x7a69", null)).toEqual({
			version: "2.0.0",
			id: HASH,
			chainId: "0x7a69",
			atomic: true,
			status: 100,
			receipts: [],
		});
		const receipt = {
			success: true,
			logs: [{ address: ADDRESS, data: "0x", topics: ["0x01"] }],
			receipt: {
				blockHash: "0xb1",
				blockNumber: 16,
				gasUsed: "0x5208",
				transactionHash: "0x7c",
			},
		};
		expect(toCallsStatus(HASH, "0x7a69", receipt)).toMatchObject({
			status: 200,
			receipts: [
				{
					status: "0x1",
					blockNumber: "0x10",
					gasUsed: "0x5208",
					transactionHash: "0x7c",
					logs: [{ address: ADDRESS, data: "0x", topics: ["0x01"] }],
				},
			],
		});
		expect(
			toCallsStatus(HASH, "0x7a69", { ...receipt, success: false }),
		).toMatchObject({ status: 500, receipts: [{ status: "0x0" }] });
	});
});

describe("receipt route", () => {
	it("builds the public receipt URL", () => {
		expect(userOpReceiptUrl(SOURCE, HASH)).toBe(
			`https://wallet.test/api/v1/userops/${HASH}/receipt`,
		);
	});

	it("returns the body of a successful answer and the status of any other", async () => {
		const fetchMock = vi.fn(
			async () =>
				new Response(
					JSON.stringify({ receipt: { success: true }, chainId: 1 }),
				),
		);
		vi.stubGlobal("fetch", fetchMock);
		expect(await fetchUserOpReceipt(SOURCE, HASH)).toEqual({
			ok: true,
			receipt: { success: true },
			chainId: 1,
		});
		expect(fetchMock).toHaveBeenCalledWith(userOpReceiptUrl(SOURCE, HASH));

		vi.stubGlobal(
			"fetch",
			vi.fn(async () => new Response("nope", { status: 503 })),
		);
		expect(await fetchUserOpReceipt(SOURCE, HASH)).toEqual({
			ok: false,
			status: 503,
		});
	});

	it("wraps a request that failed outright, keeping what fetch threw", async () => {
		const failure = new TypeError("Failed to fetch");
		vi.stubGlobal(
			"fetch",
			vi.fn(async () => {
				throw failure;
			}),
		);
		const error = await fetchUserOpReceipt(SOURCE, HASH).catch(
			(caught: unknown) => caught,
		);
		expect(error).toBeInstanceOf(ReceiptUnreachableError);
		expect((error as ReceiptUnreachableError).cause).toBe(failure);
	});
});
