import { gianoPaymasterAbi } from "@appliedblockchain/giano-contracts";
import {
	createPublicClient,
	custom,
	decodeFunctionData,
	encodeAbiParameters,
	encodeEventTopics,
	encodeFunctionResult,
	type Hex,
	HttpRequestError,
	keccak256,
	pad,
	RpcRequestError,
	TimeoutError,
	toBytes,
	toHex,
} from "viem";
import { describe, expect, it } from "vitest";
import {
	GianoPaymasterClient,
	type PaymasterPublicClient,
} from "../src/client";

const ADDRESS = "0x4Bf0c2F63C4fA20D88B8126298fFFC64710Ece96" as const;
/** Deep enough that a genesis-anchored read would be refused; the point is that it is not. */
const HEAD = 46_979_411n;

const tenantId = (slug: string): Hex =>
	`0x${keccak256(toBytes(slug)).slice(2, 34)}` as Hex;

type Registration = { block: bigint; slug: string };
type Call = { fromBlock: bigint; toBlock: bigint };

/** A node with Base Sepolia's 10,000-block cap, serving `TenantRegistered` logs. */
function publicClient(
	head: bigint,
	registrations: readonly Registration[],
	cap = 10_000n,
) {
	const calls: Call[] = [];
	const client = {
		getBlockNumber: async () => head,
		getContractEvents: async ({ fromBlock, toBlock }: Call) => {
			if (toBlock - fromBlock + 1n > cap) {
				throw Object.assign(
					new Error("eth_getLogs is limited to a 10,000 range"),
					{ code: -32614 },
				);
			}
			calls.push({ fromBlock, toBlock });
			return registrations
				.filter((entry) => entry.block >= fromBlock && entry.block <= toBlock)
				.map((entry) => ({
					args: { tenantId: tenantId(entry.slug), slug: entry.slug },
				}));
		},
	};
	return { calls, client: client as unknown as PaymasterPublicClient };
}

describe("getTenantSlugs", () => {
	it("is one query at the head, whatever the chain’s depth", async () => {
		const { calls, client } = publicClient(HEAD, [
			{ block: HEAD - 40n, slug: "acme" },
		]);
		const page = await new GianoPaymasterClient({
			address: ADDRESS,
			publicClient: client,
		}).getTenantSlugs();

		expect(calls).toHaveLength(1);
		expect(calls[0]).toEqual({ fromBlock: HEAD - 8_999n, toBlock: HEAD });
		expect([...page.slugs.values()]).toEqual(["acme"]);
	});

	it("reports the window it read and where the previous one is", async () => {
		const { client } = publicClient(HEAD, []);
		const page = await new GianoPaymasterClient({
			address: ADDRESS,
			publicClient: client,
		}).getTenantSlugs();

		expect(page).toMatchObject({
			fromBlock: HEAD - 8_999n,
			toBlock: HEAD,
			older: { fromBlock: HEAD - 17_999n, toBlock: HEAD - 9_000n },
		});
	});

	it("omits a registration older than the window rather than widening for it", async () => {
		const { calls, client } = publicClient(HEAD, [
			{ block: HEAD - 40n, slug: "recent" },
			{ block: HEAD - 500_000n, slug: "ancient" },
		]);
		const page = await new GianoPaymasterClient({
			address: ADDRESS,
			publicClient: client,
		}).getTenantSlugs();

		expect([...page.slugs.values()]).toEqual(["recent"]);
		expect(calls).toHaveLength(1);
	});

	it("finds the older registration when paged back to it", async () => {
		const { client } = publicClient(HEAD, [
			{ block: HEAD - 12_000n, slug: "ancient" },
		]);
		const paymaster = new GianoPaymasterClient({
			address: ADDRESS,
			publicClient: client,
		});

		const first = await paymaster.getTenantSlugs();
		expect(first.slugs.size).toBe(0);

		const second = await paymaster.getTenantSlugs({ range: first.older });
		expect([...second.slugs.values()]).toEqual(["ancient"]);
	});

	it("filters on the indexed tenant id so the node skips the windows, not the caller", async () => {
		const filters: unknown[] = [];
		const { client } = publicClient(HEAD, []);
		const original = client.getContractEvents;
		client.getContractEvents = ((options: { args?: unknown }) => {
			filters.push(options.args);
			return original(options as never);
		}) as typeof client.getContractEvents;

		const wanted = tenantId("wanted");
		await new GianoPaymasterClient({
			address: ADDRESS,
			publicClient: client,
		}).getTenantSlugs({ tenantId: wanted });

		expect(filters).toEqual([{ tenantId: wanted }]);
	});

	it("narrows to a tighter node cap once and keeps the narrowed span", async () => {
		const { calls, client } = publicClient(HEAD, [], 2_000n);
		const paymaster = new GianoPaymasterClient({
			address: ADDRESS,
			publicClient: client,
		});

		const first = await paymaster.getTenantSlugs();
		expect(first.toBlock - first.fromBlock + 1n).toBe(1_125n);

		// The second read asks for the discovered span directly rather than re-failing its way down.
		const before = calls.length;
		const second = await paymaster.getTenantSlugs();
		expect(calls.length - before).toBe(1);
		expect(second.toBlock - second.fromBlock + 1n).toBe(1_125n);
	});
});

describe("getSponsorships", () => {
	it("reads one window at the head and says which", async () => {
		const { calls, client } = publicClient(HEAD, []);
		const page = await new GianoPaymasterClient({
			address: ADDRESS,
			publicClient: client,
		}).getSponsorships();

		expect(calls).toEqual([{ fromBlock: HEAD - 8_999n, toBlock: HEAD }]);
		expect(page.records).toEqual([]);
		expect(page.older).toEqual({
			fromBlock: HEAD - 17_999n,
			toBlock: HEAD - 9_000n,
		});
	});

	it("pages backwards through consecutive windows with no gap", async () => {
		const { calls, client } = publicClient(HEAD, []);
		const paymaster = new GianoPaymasterClient({
			address: ADDRESS,
			publicClient: client,
		});

		let page = await paymaster.getSponsorships();
		for (let i = 0; i < 3; i++)
			page = await paymaster.getSponsorships({ range: page.older });

		expect(calls).toHaveLength(4);
		for (let i = 1; i < calls.length; i++)
			expect(calls[i].toBlock).toBe(calls[i - 1].fromBlock - 1n);
	});

	it("honours an explicit range", async () => {
		const { calls, client } = publicClient(HEAD, []);
		await new GianoPaymasterClient({
			address: ADDRESS,
			publicClient: client,
		}).getSponsorships({
			range: { fromBlock: 1_000n, toBlock: 2_000n },
		});

		expect(calls).toEqual([{ fromBlock: 1_000n, toBlock: 2_000n }]);
	});
});

describe("listTenants", () => {
	/** The roster is a view call; only the labels come from logs. */
	const withRoster = (paymaster: GianoPaymasterClient, ids: readonly Hex[]) => {
		const record = {
			registered: true,
			enabled: true,
			hasFeeOverride: false,
			withdrawAddress: ADDRESS,
			balance: 0n,
			deficit: 0n,
			feeWeiOverride: 0n,
		};
		(paymaster as unknown as { read: unknown }).read = async (fn: string) => {
			if (fn === "defaultFeeWei") return 0n;
			if (fn === "tenantCount") return BigInt(ids.length);
			if (fn === "getTenants") return [ids, ids.map(() => record)];
			throw new Error(`unexpected read ${fn}`);
		};
		return paymaster;
	};

	it("returns every tenant even when only some have a label in the window", async () => {
		const { client } = publicClient(HEAD, [
			{ block: HEAD - 10n, slug: "labelled" },
		]);
		const ids = [tenantId("labelled"), tenantId("registered-long-ago")];

		const tenants = await withRoster(
			new GianoPaymasterClient({ address: ADDRESS, publicClient: client }),
			ids,
		).listTenants({ withSlugs: true });

		// The roster is complete; the label is what is best-effort.
		expect(tenants).toHaveLength(2);
		expect(tenants.map((tenant) => tenant.slug)).toEqual([
			"labelled",
			undefined,
		]);
		expect(tenants.map((tenant) => tenant.id)).toEqual(ids);
	});

	it("reads no logs at all when slugs are not asked for", async () => {
		const { calls, client } = publicClient(HEAD, []);
		await withRoster(
			new GianoPaymasterClient({ address: ADDRESS, publicClient: client }),
			[tenantId("a")],
		).listTenants();

		expect(calls).toHaveLength(0);
	});
});

describe("the roster on a real transport", () => {
	const ACME = tenantId("acme");
	const record = {
		registered: true,
		enabled: true,
		hasFeeOverride: false,
		withdrawAddress: ADDRESS,
		balance: 5n,
		deficit: 0n,
		feeWeiOverride: 0n,
	};
	const rpcError = (error: { code: number; message: string; data?: Hex }) =>
		new RpcRequestError({
			body: {},
			error,
			url: "http://rpc.test",
		});

	/**
	 * A viem client over a transport that answers like a node, so the errors the SDK classifies are
	 * the ones viem really builds. `tenantCount` and `getTenants` answer as the test says; the
	 * registration log of one tenant and its record are always there.
	 */
	function chain(answers: { tenantCount: () => Hex; getTenants?: () => Hex }) {
		const requests: string[] = [];
		const result = (functionName: string, value: unknown) =>
			encodeFunctionResult({
				abi: gianoPaymasterAbi,
				functionName,
				result: value,
			} as never);
		const client = createPublicClient({
			transport: custom(
				{
					request: async ({ method, params }) => {
						if (method === "eth_blockNumber") return toHex(HEAD);
						if (method === "eth_getLogs") {
							requests.push(method);
							return [
								{
									address: ADDRESS,
									topics: encodeEventTopics({
										abi: gianoPaymasterAbi,
										eventName: "TenantRegistered",
										args: { tenantId: ACME, withdrawAddress: ADDRESS },
									}),
									data: encodeAbiParameters([{ type: "string" }], ["acme"]),
									blockNumber: toHex(HEAD - 5n),
									blockHash: pad("0xb10c", { size: 32 }),
									transactionHash: pad("0x01", { size: 32 }),
									transactionIndex: "0x0",
									logIndex: "0x0",
									removed: false,
								},
							];
						}
						if (method !== "eth_call")
							throw new Error(`unexpected request ${method}`);
						const [{ data }] = params as [{ data: Hex }];
						const { functionName } = decodeFunctionData({
							abi: gianoPaymasterAbi,
							data,
						});
						requests.push(functionName);
						switch (functionName) {
							case "defaultFeeWei":
								return result(functionName, 7n);
							case "tenantCount":
								return answers.tenantCount();
							case "getTenants":
								return (
									answers.getTenants?.() ??
									result(functionName, [[ACME], [record]])
								);
							case "getTenant":
								return result(functionName, record);
							default:
								throw new Error(`unexpected call ${functionName}`);
						}
					},
				},
				{ retryCount: 0 },
			),
		});
		return {
			requests,
			paymaster: new GianoPaymasterClient({
				address: ADDRESS,
				publicClient: client as PaymasterPublicClient,
			}),
		};
	}

	/** The ways a node says "this proxy's implementation has no tenantCount". */
	const NO_ROSTER: Record<string, () => Hex> = {
		"a revert with no data (anvil, code 3)": () => {
			throw rpcError({ code: 3, message: "execution reverted", data: "0x" });
		},
		"a revert with no data (geth, code -32000)": () => {
			throw rpcError({ code: -32000, message: "execution reverted" });
		},
		"a revert reported as an internal error (code -32603)": () => {
			throw rpcError({
				code: -32603,
				message: "Transaction reverted without a reason",
			});
		},
		"no return data": () => "0x",
	};

	for (const [name, tenantCount] of Object.entries(NO_ROSTER)) {
		it(`rebuilds the roster from logs on a proxy that predates it: ${name}`, async () => {
			const { paymaster, requests } = chain({ tenantCount });
			expect(await paymaster.hasOnChainRoster()).toBe(false);

			const tenants = await paymaster.listTenants();
			expect(tenants.map((tenant) => tenant.id)).toEqual([ACME]);
			expect(tenants[0]).toMatchObject({ balance: 5n, effectiveFeeWei: 7n });
			// from the registration logs and one record read per id, never from getTenants
			expect(requests).toContain("eth_getLogs");
			expect(requests).toContain("getTenant");
			expect(requests).not.toContain("getTenants");
		});
	}

	/** Failures that say nothing about the roster. */
	const READ_FAILED: Record<string, () => Hex> = {
		"the RPC is unreachable": () => {
			throw new HttpRequestError({
				url: "http://rpc.test",
				details: "fetch failed",
			});
		},
		"the request timed out": () => {
			throw new TimeoutError({ body: {}, url: "http://rpc.test" });
		},
		"the RPC is rate limited": () => {
			throw rpcError({ code: -32005, message: "rate limit exceeded" });
		},
		"a gateway's internal error": () => {
			throw rpcError({ code: -32603, message: "Internal error" });
		},
	};

	for (const [name, tenantCount] of Object.entries(READ_FAILED)) {
		it(`throws, and reads no logs, when ${name}`, async () => {
			const { paymaster, requests } = chain({ tenantCount });
			await expect(paymaster.hasOnChainRoster()).rejects.toThrow();
			await expect(paymaster.listTenants()).rejects.toThrow();
			await expect(
				paymaster.listTenants({ withSlugs: true }),
			).rejects.toThrow();
			expect(requests).not.toContain("eth_getLogs");
			expect(requests).not.toContain("getTenant");
		});
	}

	it("reads the on-chain roster when there is one", async () => {
		const { paymaster, requests } = chain({
			tenantCount: () =>
				encodeFunctionResult({
					abi: gianoPaymasterAbi,
					functionName: "tenantCount",
					result: 1n,
				}),
		});
		expect(await paymaster.hasOnChainRoster()).toBe(true);
		expect((await paymaster.listTenants()).map((tenant) => tenant.id)).toEqual([
			ACME,
		]);
		expect(requests).not.toContain("eth_getLogs");
	});

	it("throws when a page of the roster fails, rather than answer from logs", async () => {
		const { paymaster, requests } = chain({
			tenantCount: () =>
				encodeFunctionResult({
					abi: gianoPaymasterAbi,
					functionName: "tenantCount",
					result: 1n,
				}),
			getTenants: () => {
				throw rpcError({ code: 3, message: "execution reverted", data: "0x" });
			},
		});
		await expect(paymaster.listTenants()).rejects.toThrow();
		expect(requests).not.toContain("eth_getLogs");
	});
});
