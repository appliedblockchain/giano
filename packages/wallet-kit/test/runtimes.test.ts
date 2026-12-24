import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import {
	createWalletApiInjection,
	toGianoSmartAccount,
} from "@appliedblockchain/giano-wallet-core";
import { decodeFunctionData, defineChain, type Hex } from "viem";
import {
	createBundlerClient,
	entryPoint09Address,
	toWebAuthnAccount,
} from "viem/account-abstraction";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { WalletChainConfig, WalletConfig } from "../src/config";
import { failureCode } from "../src/failure-code";
import {
	bundlerOptions,
	createWalletRuntimes,
	sessionHttp,
} from "../src/runtimes";

const chain = (chainId: number): WalletChainConfig => ({
	chainId,
	name: `Chain ${chainId}`,
	rpcUrl: `http://rpc-${chainId}.local`,
	bundlerUrl: `http://bundler-${chainId}.local`,
	factoryAddress: "0x1111111111111111111111111111111111111111",
	sponsorship: "off",
	paymasterServiceUrl: "/api/v1/paymaster",
});

const config: WalletConfig = {
	chains: [chain(31337), chain(31338)],
	walletApiUrl: "/api",
	allowedDappOrigins: ["https://app.test"],
	rpId: "wallet.test",
	branding: { name: "Test Wallet" },
};

describe("createWalletRuntimes (WK-01…WK-03)", () => {
	it("resolves runtimes lazily and memoises per chain (WK-02, MC-44)", () => {
		const runtimes = createWalletRuntimes(config);
		const first = runtimes.runtimeFor(31337);
		expect(runtimes.runtimeFor(31337)).toBe(first);
		expect(runtimes.servedChainIds).toEqual([31337, 31338]);
	});

	it("shares ONE wallet-api injection across all runtimes (WK-03, MC-76)", () => {
		const runtimes = createWalletRuntimes(config);
		const a = runtimes.runtimeFor(31337);
		const b = runtimes.runtimeFor(31338);
		expect(a).not.toBe(b);
		expect(a.injection).toBe(b.injection);
		expect(a.externalUserId).toBe(b.externalUserId);
	});

	it("refuses a chain outside the served list", () => {
		const runtimes = createWalletRuntimes(config);
		expect(() => runtimes.runtimeFor(1)).toThrow(/does not serve chain 1/);
		expect(() => runtimes.descriptorFor(1)).toThrow(/does not serve chain 1/);
	});

	it("fails fatally on an empty chain list", () => {
		expect(() => createWalletRuntimes({ ...config, chains: [] })).toThrow(
			/at least one chain/,
		);
	});

	it("names a new passkey after the brand alone, and never renames it (openspec app-passkey-names)", async () => {
		const runtimes = createWalletRuntimes(config);
		const { injection } = runtimes.runtimeFor(31337);
		expect(await injection.getNameForCredential()).toBe("Test Wallet");
		// The provider has no hook that renames a passkey after its wallet.
		expect(injection).not.toHaveProperty("getNameForWallet");
	});

	it("builds each runtime's provider on its own chain, with no submission hook on the injection", async () => {
		const runtimes = createWalletRuntimes(config);
		const a = runtimes.runtimeFor(31337);
		const b = runtimes.runtimeFor(31338);
		expect(await a.provider.request({ method: "eth_chainId" })).toBe("0x7a69");
		expect(await b.provider.request({ method: "eth_chainId" })).toBe("0x7a6a");
		// One chain per provider: it cannot be switched to another chain's bundler (MC-43).
		await expect(
			a.provider.request({
				method: "wallet_switchEthereumChain",
				params: [{ chainId: "0x7a6a" }],
			}),
		).rejects.toThrow(/Unknown chain: 31338/);
		// Operations go through the bundler client, which is pointed at wallet-api's relay.
		expect(a.injection).not.toHaveProperty("submitUserOperation");
	});

	it("hands over a registration once, then forgets it", async () => {
		localStorage.clear();
		const fetchMock = vi.fn(
			async () =>
				new Response(
					JSON.stringify({
						verified: true,
						walletAddress: "0x00000000000000000000000000000000000acc01",
						credentialId: "cred-1",
						session: { token: "tok", expiresAt: "2099-01-01T00:00:00Z" },
					}),
					{ status: 200, headers: { "content-type": "application/json" } },
				),
		);
		vi.stubGlobal("fetch", fetchMock);
		try {
			const runtimes = createWalletRuntimes(config);
			expect(runtimes.takeRegistration?.()).toBeNull();
			await runtimes
				.runtimeFor(31337)
				.injection.onCredentialCreated("Test Wallet", new Uint8Array([1]), {
					id: "AQ",
					rawId: new Uint8Array([1]).buffer,
					type: "public-key",
					authenticatorAttachment: null,
					response: {
						clientDataJSON: new Uint8Array([1]).buffer,
						attestationObject: new Uint8Array([1]).buffer,
						getTransports: () => [],
					},
					getClientExtensionResults: () => ({}),
				} as never);
			expect(runtimes.takeRegistration?.()).toEqual({
				credentialId: "cred-1",
				walletAddress: "0x00000000000000000000000000000000000acc01",
			});
			expect(runtimes.takeRegistration?.()).toBeNull();
		} finally {
			vi.unstubAllGlobals();
			localStorage.clear();
		}
	});

	it("answers not-applicable to the pre-flight when sponsorship is off (R-09)", async () => {
		const runtimes = createWalletRuntimes(config);
		await expect(
			runtimes.runtimeFor(31337).checkSponsorship({}),
		).resolves.toEqual({ state: "not-applicable" });
	});
});

describe("the sponsorship pre-flight for a batch (WK-13, WK-14)", () => {
	const WALLET = "0x00000000000000000000000000000000000acc01" as const;
	const TOKEN = "0x2222222222222222222222222222222222222222" as const;
	const ESCROW = "0x3333333333333333333333333333333333333333" as const;
	const PAYMASTER = "0x4444444444444444444444444444444444444444" as const;

	afterEach(() => {
		vi.unstubAllGlobals();
		localStorage.clear();
	});

	/**
	 * A runtime with the sponsorship service on and a real Giano account connected. `fetch` answers
	 * the chain's RPC, and records what the sponsorship service is asked.
	 */
	async function sponsoredRuntime(
		/** What the sponsorship service answers; sponsors everything by default. */
		service: object = { result: { paymaster: PAYMASTER, paymasterData: "0x" } },
	) {
		const asked: { callData: Hex; sender: string }[] = [];
		vi.stubGlobal(
			"fetch",
			vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				const body = JSON.parse(String(init?.body)) as {
					id: number;
					method: string;
					params: unknown[];
				};
				const answer = (result: unknown) =>
					new Response(
						JSON.stringify({ jsonrpc: "2.0", id: body.id, result }),
						{
							headers: { "content-type": "application/json" },
						},
					);
				if (String(input).endsWith("/v1/paymaster")) {
					asked.push(body.params[0] as { callData: Hex; sender: string });
					return new Response(
						JSON.stringify({ jsonrpc: "2.0", id: body.id, ...service }),
						{ headers: { "content-type": "application/json" } },
					);
				}
				switch (body.method) {
					case "eth_getBlockByNumber":
						return answer({
							number: "0x1",
							hash: `0x${"11".repeat(32)}`,
							parentHash: `0x${"00".repeat(32)}`,
							timestamp: "0x1",
							baseFeePerGas: "0x3b9aca00",
							transactions: [],
						});
					case "eth_maxPriorityFeePerGas":
					case "eth_gasPrice":
						return answer("0x3b9aca00");
					// The account's nonce at the EntryPoint.
					case "eth_call":
						return answer(`0x${"00".repeat(32)}`);
					default:
						throw new Error(`unexpected RPC ${body.method}`);
				}
			}),
		);
		// The service binds the request to a session; without one the client does not ask at all.
		localStorage.setItem("giano:session-token", "session-token");
		const runtime = createWalletRuntimes({
			...config,
			chains: [{ ...chain(31337), sponsorship: "service" }],
		}).runtimeFor(31337);
		const account = await toGianoSmartAccount({
			client: runtime.publicClient,
			owners: [
				toWebAuthnAccount({
					credential: { id: "credential", publicKey: `0x${"12".repeat(64)}` },
				}),
			],
			address: WALLET,
			factoryAddress: runtime.factoryAddress,
		});
		vi.spyOn(runtime.provider, "getSmartAccount").mockReturnValue(account);
		return { runtime, account, asked };
	}

	it("asks once, about the executeBatch callData the provider would submit", async () => {
		const { runtime, account, asked } = await sponsoredRuntime();
		const calls = [
			{ to: TOKEN, value: "0x0", data: "0x095ea7b3" },
			{ to: ESCROW, value: "0x5", data: "0xabcdef01" },
		] as const;

		await expect(runtime.checkSponsorship(calls)).resolves.toEqual({
			state: "sponsored",
		});

		expect(asked).toHaveLength(1);
		expect(asked[0].sender).toBe(WALLET);
		// wallet_sendCalls hands the provider's submitUserOperation these calls, and viem encodes
		// them with the account's own encoder: the bytes the user operation carries and the
		// passkey signs.
		const submitted = await account.encodeCalls(
			calls.map((call) => ({
				to: call.to,
				value: BigInt(call.value),
				data: call.data,
			})),
		);
		expect(asked[0].callData).toBe(submitted);
		expect(
			decodeFunctionData({
				abi: gianoSmartWalletAbi,
				data: asked[0].callData,
			}),
		).toEqual({
			functionName: "executeBatch",
			args: [
				[
					{ target: TOKEN, value: 0n, data: "0x095ea7b3" },
					{ target: ESCROW, value: 5n, data: "0xabcdef01" },
				],
			],
		});
	});

	it("asks about a batch of one exactly as about a single transaction", async () => {
		const { runtime, asked } = await sponsoredRuntime();
		const transaction = {
			to: TOKEN,
			value: "0x0",
			data: "0x095ea7b3",
		} as const;
		await runtime.checkSponsorship(transaction);
		await runtime.checkSponsorship([transaction]);
		expect(asked).toHaveLength(2);
		expect(asked[1].callData).toBe(asked[0].callData);
		expect(
			decodeFunctionData({
				abi: gianoSmartWalletAbi,
				data: asked[0].callData,
			}).functionName,
		).toBe("execute");
	});

	it("answers one refusal for the whole batch", async () => {
		const { runtime, asked } = await sponsoredRuntime({
			error: {
				code: -32002,
				message: "contract not allowed",
				data: { reason: "contract-not-allowed", ruleResults: [] },
			},
		});
		await expect(
			runtime.checkSponsorship([
				{ to: TOKEN, data: "0x095ea7b3" },
				{ to: ESCROW, data: "0xabcdef01" },
			]),
		).resolves.toMatchObject({
			state: "refused",
			reason: "contract-not-allowed",
		});
		expect(asked).toHaveLength(1);
	});
});

describe("fee-before-paymaster is held by construction (WK-04, WK-27)", () => {
	const viemChain = defineChain({
		id: 31337,
		name: "Devnet",
		nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
		rpcUrls: { default: { http: ["http://rpc.local"] } },
	});
	const estimate = async () => ({ maxFeePerGas: 2n, maxPriorityFeePerGas: 1n });
	const stubClient = {
		getPaymasterData: async () => ({}),
		getPaymasterStubData: async () => ({}),
	} as never;
	const plainFetch = ((input: RequestInfo | URL, init?: RequestInit) =>
		globalThis.fetch(input, init)) as typeof fetch;

	it("always wires the fee estimator into userOperation, in every sponsorship mode", async () => {
		for (const descriptor of [
			chain(31337),
			{ ...chain(31337), sponsorship: "service" as const },
			{
				...chain(31337),
				sponsorship: "test-paymaster" as const,
				testPaymasterAddress:
					"0x2222222222222222222222222222222222222222" as const,
			},
		]) {
			const options = bundlerOptions(
				descriptor,
				viemChain,
				estimate,
				descriptor.sponsorship === "service" ? stubClient : undefined,
				plainFetch,
			);
			// viem populates fees during prepareUserOperation via this hook — BEFORE the
			// paymaster hooks run. There is no construction path without it.
			await expect(options.userOperation.estimateFeesPerGas()).resolves.toEqual(
				{ maxFeePerGas: 2n, maxPriorityFeePerGas: 1n },
			);
		}
	});

	it("attaches paymaster hooks only alongside the fee hook", () => {
		const sponsored = bundlerOptions(
			{ ...chain(31337), sponsorship: "service" },
			viemChain,
			estimate,
			stubClient,
			plainFetch,
		);
		expect("paymaster" in sponsored && sponsored.paymaster).toBeTruthy();
		expect(sponsored.userOperation.estimateFeesPerGas).toBeTypeOf("function");

		const off = bundlerOptions(
			chain(31337),
			viemChain,
			estimate,
			undefined,
			plainFetch,
		);
		expect("paymaster" in off).toBe(false);
	});

	it("refuses test-paymaster mode without an address", () => {
		expect(() =>
			bundlerOptions(
				{ ...chain(31337), sponsorship: "test-paymaster" },
				viemChain,
				estimate,
				undefined,
				plainFetch,
			),
		).toThrow(/no testPaymasterAddress/);
	});
});

describe("a refusal of the bundler relay keeps its failure code (design D9)", () => {
	const signed = {
		sender: "0x2222222222222222222222222222222222222222",
		nonce: 0n,
		callData: "0x",
		callGasLimit: 1n,
		verificationGasLimit: 1n,
		preVerificationGas: 1n,
		maxFeePerGas: 1n,
		maxPriorityFeePerGas: 1n,
		signature: "0x",
	} as const;

	/** Sends through a bundler client built as a runtime builds it, against a relay that refuses. */
	const refusedWith = async (code: number, message: string) => {
		const relay = vi.fn(
			async (_input: RequestInfo | URL, init?: RequestInit) => {
				const { id } = JSON.parse(String(init?.body)) as { id: number };
				// The relay answers a refusal with HTTP 200 and a JSON-RPC error.
				return new Response(
					JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } }),
					{ status: 200, headers: { "content-type": "application/json" } },
				);
			},
		);
		const descriptor = chain(31337);
		const bundler = createBundlerClient({
			...bundlerOptions(
				descriptor,
				defineChain({
					id: 31337,
					name: "Chain 31337",
					nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
					rpcUrls: { default: { http: [descriptor.rpcUrl] } },
				}),
				async () => ({ maxFeePerGas: 1n, maxPriorityFeePerGas: 1n }),
				undefined,
				relay as never,
			),
		});
		const error = await bundler
			.sendUserOperation({ ...signed, entryPointAddress: entryPoint09Address })
			.then(
				() => null,
				(caught: unknown) => caught,
			);
		expect(relay).toHaveBeenCalledOnce();
		return error;
	};

	it.each([
		[-32020, "policy-rejected"],
		[-32021, "rate-limited"],
		[-32022, "duplicate"],
		[-32023, "unavailable"],
	])("reads %i through viem's own errors as %s", async (code, expected) => {
		const error = await refusedWith(code, "refused by the relay");
		expect(error).toBeInstanceOf(Error);
		expect(failureCode(error)).toBe(expected);
	});
});

describe("the bundler transport carries the wallet-api session", () => {
	const RELAY = "https://wallet.test/api/v1/bundler/31337";
	const respond = (status: number) =>
		vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
			const { id } = JSON.parse(String(init?.body)) as { id: number };
			return new Response(
				JSON.stringify(
					status === 200
						? { jsonrpc: "2.0", id, result: "0x7a69" }
						: { error: "unauthorized" },
				),
				{ status, headers: { "content-type": "application/json" } },
			);
		});
	const injectionWith = (fetchImpl: ReturnType<typeof respond>) => {
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			sessionToken: "session-token",
			fetch: fetchImpl as never,
		});
		const ended = vi.fn();
		injection.onSessionEnded(ended);
		return { injection, ended };
	};
	const header = (call: unknown[], name: string) =>
		new Headers((call[1] as RequestInit).headers).get(name);

	it("sends the bearer read at call time, so the session as it is now is what goes", async () => {
		const fetchMock = respond(200);
		const { injection } = injectionWith(fetchMock);
		const transport = sessionHttp(
			RELAY,
			injection.sessionFetch,
		)({
			retryCount: 0,
		});

		await transport.request({ method: "eth_chainId" });
		expect(header(fetchMock.mock.calls[0], "authorization")).toBe(
			"Bearer session-token",
		);
		expect(header(fetchMock.mock.calls[0], "content-type")).toBe(
			"application/json",
		);
		expect(String(fetchMock.mock.calls[0][0])).toBe(RELAY);

		injection.onUnauthorized();
		await transport.request({ method: "eth_chainId" });
		expect(header(fetchMock.mock.calls[1], "authorization")).toBeNull();
	});

	it("ends the session on wallet-api's 401, and only then (G5)", async () => {
		const fetchMock = respond(503);
		const { injection, ended } = injectionWith(fetchMock);
		const transport = sessionHttp(
			RELAY,
			injection.sessionFetch,
		)({
			retryCount: 0,
		});

		await expect(
			transport.request({ method: "eth_chainId" }),
		).rejects.toThrow();
		expect(ended).not.toHaveBeenCalled();

		fetchMock.mockImplementation(respond(401));
		const refused = await transport
			.request({ method: "eth_chainId" })
			.catch((error: unknown) => error);
		// what the host reads to answer 4100: the status, and that the URL is wallet-api's
		expect((refused as { status?: number }).status).toBe(401);
		expect(injection.isWalletApiUrl((refused as { url: string }).url)).toBe(
			true,
		);
		expect(ended).toHaveBeenCalledExactlyOnceWith("unauthorized");
		expect(injection.getSessionToken()).toBeNull();
	});

	it("sends a bundler dialled directly no token, and its 401 does not end the session", async () => {
		const fetchMock = respond(401);
		const { injection, ended } = injectionWith(fetchMock);
		const transport = sessionHttp(
			"https://bundler.example/rpc",
			injection.sessionFetch,
		)({ retryCount: 0 });

		await expect(
			transport.request({ method: "eth_chainId" }),
		).rejects.toThrow();
		expect(header(fetchMock.mock.calls[0], "authorization")).toBeNull();
		expect(ended).not.toHaveBeenCalled();
		expect(injection.getSessionToken()).toBe("session-token");
	});
});
