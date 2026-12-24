import { afterEach, describe, expect, it, vi } from "vitest";
import {
	loadWalletConfig,
	type RawWalletConfig,
	resolveWalletConfig,
} from "../src/config";

const chainEntry = {
	chainId: 31337,
	name: "Devnet",
	rpcUrl: "http://rpc.local",
	bundlerUrl: "http://bundler.local",
	factoryAddress: "0x1111111111111111111111111111111111111111" as const,
	sponsorship: "service" as const,
};

describe("resolveWalletConfig (WK-06)", () => {
	it("accepts the chain list", () => {
		const config = resolveWalletConfig({
			raw: { chains: [chainEntry], walletApiUrl: "/api" },
		});
		expect(config.chains).toHaveLength(1);
		expect(config.chains[0]).toMatchObject({
			chainId: 31337,
			sponsorship: "service",
			paymasterServiceUrl: "/api/v1/paymaster",
		});
	});

	it("serves one chain from a list of one entry", () => {
		const config = resolveWalletConfig({ raw: { chains: [chainEntry] } });
		expect(config.chains).toHaveLength(1);
		expect(config.chains[0].chainId).toBe(31337);
	});

	it("refuses the former single-chain shape, naming its fields and the shape to use (B16)", () => {
		const flat = chainEntry as unknown as RawWalletConfig;
		expect(() => resolveWalletConfig({ raw: flat })).toThrow(
			"wallet config: `chainId`, `name`, `rpcUrl`, `bundlerUrl`, `factoryAddress`, `sponsorship` at the top level are no longer read. " +
				'The single-chain shape was removed: put each chain in the `chains` list, as { "chains": [{ "chainId": 1 }] }',
		);
	});

	it.each([
		"chainId",
		"name",
		"rpcUrl",
		"bundlerUrl",
		"factoryAddress",
		"sponsorship",
		"paymasterServiceUrl",
		"testPaymasterAddress",
		"nativeCurrency",
	])(
		"refuses a top-level %s beside the list: it is never merged into a chain (B16)",
		(field) => {
			const raw = {
				chains: [chainEntry],
				[field]: field === "chainId" ? 1 : "x",
			} as unknown as RawWalletConfig;
			expect(() => resolveWalletConfig({ raw })).toThrow(
				`wallet config: \`${field}\` at the top level is no longer read.`,
			);
		},
	);

	it.each([
		["no `chains`", { walletApiUrl: "/api" }],
		["`chains` that is no list", { chains: { 31337: chainEntry } }],
	])("refuses a config with %s (B16)", (_, raw) => {
		expect(() =>
			resolveWalletConfig({ raw: raw as unknown as RawWalletConfig }),
		).toThrow(/`chains` is required: the list of chains this wallet serves/);
	});

	it.each([
		["null", null],
		["a list", [chainEntry]],
		["text", "chains"],
	])("refuses a config that is %s (B16)", (_, raw) => {
		expect(() =>
			resolveWalletConfig({ raw: raw as unknown as RawWalletConfig }),
		).toThrow(/expected an object with a `chains` list/);
	});

	it("fails fatally on a chain entry with no chainId (MC-42)", () => {
		const raw: RawWalletConfig = { chains: [{ rpcUrl: "http://rpc" }] };
		expect(() => resolveWalletConfig({ raw })).toThrow(/must set chainId/);
	});

	it("defaults rpcUrl and bundlerUrl to the wallet-api relays for that chain — a chain needs only its id", () => {
		const config = resolveWalletConfig({
			raw: {
				chains: [
					{ chainId: 31337, factoryAddress: chainEntry.factoryAddress },
					{ ...chainEntry, chainId: 84532, rpcUrl: "", bundlerUrl: "" },
				],
				walletApiUrl: "https://api.test",
			},
		});
		expect(
			config.chains.map((chain) => [chain.rpcUrl, chain.bundlerUrl]),
		).toEqual([
			["https://api.test/v1/rpc/31337", "https://api.test/v1/bundler/31337"],
			["https://api.test/v1/rpc/84532", "https://api.test/v1/bundler/84532"],
		]);
		// and the same-origin default when no walletApiUrl is given
		const sameOrigin = resolveWalletConfig({
			raw: {
				chains: [{ chainId: 31337, factoryAddress: chainEntry.factoryAddress }],
			},
		}).chains[0];
		expect([sameOrigin.rpcUrl, sameOrigin.bundlerUrl]).toEqual([
			"/api/v1/rpc/31337",
			"/api/v1/bundler/31337",
		]);
	});

	it("keeps explicit rpcUrl/bundlerUrl — dialling a node or bundler directly is a choice, not the default", () => {
		const chain = resolveWalletConfig({ raw: { chains: [chainEntry] } })
			.chains[0];
		expect([chain.rpcUrl, chain.bundlerUrl]).toEqual([
			"http://rpc.local",
			"http://bundler.local",
		]);
	});

	it("fails on a duplicate chainId", () => {
		expect(() =>
			resolveWalletConfig({ raw: { chains: [chainEntry, { ...chainEntry }] } }),
		).toThrow(/duplicate chainId 31337/);
	});

	it("fails when no factory is configured and the chain is not in the registry", () => {
		const raw: RawWalletConfig = {
			chains: [{ ...chainEntry, chainId: 999999, factoryAddress: undefined }],
		};
		expect(() => resolveWalletConfig({ raw })).toThrow(
			/factoryAddress required.*999999/,
		);
	});

	it("fails on an empty chain list", () => {
		expect(() => resolveWalletConfig({ raw: { chains: [] } })).toThrow(
			/at least one chain/,
		);
	});

	it("rejects an unknown sponsorship mode", () => {
		expect(() =>
			resolveWalletConfig({
				raw: { chains: [{ ...chainEntry, sponsorship: "maybe" }] },
			}),
		).toThrow(/sponsorship must be/);
	});

	it("defaults sponsorship from a configured test paymaster, falling back to the service", () => {
		const withTest = resolveWalletConfig({
			raw: {
				chains: [
					{
						...chainEntry,
						sponsorship: undefined,
						testPaymasterAddress: "0x2222222222222222222222222222222222222222",
					},
				],
			},
		});
		expect(withTest.chains[0].sponsorship).toBe("test-paymaster");
		const withoutTest = resolveWalletConfig({
			raw: { chains: [{ ...chainEntry, sponsorship: undefined }] },
		});
		expect(withoutTest.chains[0].sponsorship).toBe("service");
	});

	describe("the permissive test paymaster is refused in production builds (WK-05, R-29)", () => {
		const testPaymasterRaw: RawWalletConfig = {
			chains: [
				{
					...chainEntry,
					sponsorship: "test-paymaster",
					testPaymasterAddress: "0x2222222222222222222222222222222222222222",
				},
			],
		};

		it("refuses to load", () => {
			expect(() =>
				resolveWalletConfig({ raw: testPaymasterRaw, production: true }),
			).toThrow(/test paymaster.*production/);
		});

		it("loads with the explicit opt-in", () => {
			const config = resolveWalletConfig({
				raw: { ...testPaymasterRaw, allowTestPaymaster: true },
				production: true,
			});
			expect(config.chains[0].sponsorship).toBe("test-paymaster");
		});

		it("loads in a non-production build", () => {
			expect(
				resolveWalletConfig({ raw: testPaymasterRaw }).chains[0].sponsorship,
			).toBe("test-paymaster");
		});
	});

	it("refuses test-paymaster mode without a paymaster address", () => {
		expect(() =>
			resolveWalletConfig({
				raw: { chains: [{ ...chainEntry, sponsorship: "test-paymaster" }] },
			}),
		).toThrow(/no testPaymasterAddress/);
	});
});

describe("passkey device preference", () => {
	it("defaults a config that sets none, and reads the one it sets", () => {
		const raw = { chains: [chainEntry] };
		expect(resolveWalletConfig({ raw }).passkeyDevicePreference).toBe(
			"browser-default",
		);
		for (const preference of ["browser-default", "prefer-mobile"] as const) {
			expect(
				resolveWalletConfig({
					raw: { ...raw, passkeyDevicePreference: preference },
				}).passkeyDevicePreference,
			).toBe(preference);
		}
	});
	it("rejects invalid preference before a ceremony", () => {
		expect(() =>
			resolveWalletConfig({
				raw: {
					chains: [chainEntry],
					passkeyDevicePreference: "phone-only",
				} as unknown as RawWalletConfig,
			}),
		).toThrow(/passkeyDevicePreference/);
	});
});

describe("loadWalletConfig with the tenant config (WK-07)", () => {
	// An old file that still sets the tenant settings: the loader must ignore them.
	const fileRaw = {
		chains: [chainEntry],
		walletApiUrl: "/api",
		rpId: "wallet.test",
		allowedDappOrigins: ["https://from-file.example.com"],
		branding: { name: "File Wallet" },
	};
	const tenantBody = {
		rpId: "wallet.tenant.test",
		allowedDappOrigins: ["https://dapp.example.com"],
		branding: { name: "Tenant Wallet" },
	};
	/** What the wallet uses when the tenant config does not load. */
	const defaults = {
		allowedDappOrigins: [],
		branding: { name: "Giano" },
		rpId: globalThis.location?.hostname ?? "",
	};

	type TenantAnswer = (init?: RequestInit) => Promise<Response>;

	/** A fetch that serves the file at its own URL and `tenant` at the tenant config URL. */
	const fakeFetch = (tenant: TenantAnswer) => {
		const calls: string[] = [];
		const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			calls.push(url);
			if (url === "/api/v1/tenant-config") return tenant(init);
			return Response.json(fileRaw);
		}) as typeof globalThis.fetch;
		return { fetch, calls };
	};

	// Each test uses its own file URL, because the loader caches per URL.
	let n = 0;
	const load = (tenant: TenantAnswer) => {
		const { fetch, calls } = fakeFetch(tenant);
		const config = loadWalletConfig({ url: `/config-${++n}.json`, fetch });
		return { config, calls };
	};

	afterEach(() => {
		vi.useRealTimers();
		vi.restoreAllMocks();
	});

	it("takes the allowlist, branding and rpId from the tenant config", async () => {
		const { config, calls } = load(async () => Response.json(tenantBody));
		const loaded = await config;
		expect(calls[1]).toBe("/api/v1/tenant-config");
		expect(loaded.allowedDappOrigins).toEqual(["https://dapp.example.com"]);
		expect(loaded.branding).toEqual({ name: "Tenant Wallet" });
		expect(loaded.rpId).toBe("wallet.tenant.test");
		expect(loaded.chains).toHaveLength(1);
	});

	it("fails on a file of the former single-chain shape, with the message, before asking wallet-api (B16)", async () => {
		const calls: string[] = [];
		const fetch = (async (input: RequestInfo | URL) => {
			calls.push(String(input));
			return Response.json({ ...chainEntry, walletApiUrl: "/api" });
		}) as typeof globalThis.fetch;
		const url = `/config-${++n}.json`;
		await expect(loadWalletConfig({ url, fetch })).rejects.toThrow(
			/`chainId`.* at the top level are no longer read\. The single-chain shape was removed: put each chain in the `chains` list/,
		);
		expect(calls).toEqual([url]);
	});

	it("takes an empty tenant allowlist as it is", async () => {
		const { config } = load(async () =>
			Response.json({ ...tenantBody, allowedDappOrigins: [] }),
		);
		expect((await config).allowedDappOrigins).toEqual([]);
	});

	it.each<[string, TenantAnswer]>([
		[
			"a 404 (the host is no tenant)",
			async () => Response.json({ error: "not-found" }, { status: 404 }),
		],
		["a network error", async () => Promise.reject(new TypeError("offline"))],
		["a 500", async () => Response.json({}, { status: 500 })],
		[
			"an allowlist that is not a list of strings",
			async () => Response.json({ ...tenantBody, allowedDappOrigins: [1] }),
		],
		[
			"a branding without a name",
			async () => Response.json({ ...tenantBody, branding: {} }),
		],
	])(
		"uses the defaults, not the file's values, after %s",
		async (_, tenant) => {
			const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
			const loaded = await load(tenant).config;
			expect(loaded).toMatchObject(defaults);
			expect(warn).toHaveBeenCalledOnce();
		},
	);

	it("caches a load that got the tenant config", async () => {
		const { fetch, calls } = fakeFetch(async () => Response.json(tenantBody));
		const url = `/config-${++n}.json`;
		const first = await loadWalletConfig({ url, fetch });
		expect(await loadWalletConfig({ url, fetch })).toBe(first);
		expect(calls).toHaveLength(2);
	});

	it("asks again after a failed tenant config, and then takes it", async () => {
		vi.spyOn(console, "warn").mockImplementation(() => {});
		let up = false;
		const { fetch } = fakeFetch(async () =>
			up ? Response.json(tenantBody) : Promise.reject(new TypeError("offline")),
		);
		const url = `/config-${++n}.json`;
		expect(await loadWalletConfig({ url, fetch })).toMatchObject(defaults);
		up = true;
		const again = await loadWalletConfig({ url, fetch });
		expect(again.allowedDappOrigins).toEqual(["https://dapp.example.com"]);
	});

	it("gives up on the tenant config after 5 seconds and uses the defaults", async () => {
		vi.useFakeTimers();
		vi.spyOn(console, "warn").mockImplementation(() => {});
		const { config } = load(
			(init) =>
				new Promise((_, reject) => {
					init?.signal?.addEventListener("abort", () =>
						reject(new DOMException("aborted", "AbortError")),
					);
				}),
		);
		await vi.advanceTimersByTimeAsync(5_000);
		expect(await config).toMatchObject(defaults);
	});
});
