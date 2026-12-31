import { custom, defineChain } from "viem";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CreateGianoWalletProviderParams } from "../src";

/** What the provider did with the popup transport, in order. */
const popup = vi.hoisted(() => ({
	events: [] as string[],
	requests: [] as { method: string; params: unknown; options: unknown }[],
	answer: (async () => undefined) as (
		method: string,
		params: unknown,
	) => Promise<unknown>,
	/** The wallet's events, as the newest provider listens to them. */
	handlers: new Map<string, (data: unknown) => void>(),
}));

// The popup transport is the one part that needs a browser: everything else runs as shipped.
vi.mock("@appliedblockchain/giano-wallet-transport", async (original) => {
	class TransportClient {
		isConnected = false;
		supportedChainIds: readonly number[] = [];
		async connect() {
			popup.events.push("connect");
			this.isConnected = true;
		}
		async request(method: string, params: unknown, options: unknown) {
			popup.events.push(`request:${method}`);
			popup.requests.push({ method, params, options });
			return popup.answer(method, params);
		}
		on(event: string, handler: (data: unknown) => void) {
			popup.handlers.set(event, handler);
			return () => {};
		}
		dismissPopup() {
			popup.events.push("dismiss");
			this.isConnected = false;
		}
		disconnect() {
			this.isConnected = false;
		}
	}
	class PopupManager {
		current = { focus: () => popup.events.push("focus") };
	}
	return { ...(await original<object>()), TransportClient, PopupManager };
});

const {
	createGianoConnector,
	createGianoWalletProvider,
	GIANO_CAPABILITIES,
	TransportError,
	TransportRpcError,
} = await import("../src");
const { TransportClient } = await import(
	"@appliedblockchain/giano-wallet-transport"
);

const chain = defineChain({
	id: 31337,
	name: "test",
	nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
	rpcUrls: { default: { http: ["http://rpc.test"] } },
});
const HEX_CHAIN = "0x7a69";
const ACCOUNT = "0x1111111111111111111111111111111111111111";
const USER_OP_HASH = `0x${"ab".repeat(32)}`;
const BUNDLE_TX = `0x${"cd".repeat(32)}`;
const BLOCK_HASH = `0x${"ef".repeat(32)}`;

/** A user operation receipt, as the bundler's eth_getUserOperationReceipt gives it. */
const userOperationReceipt = (success: boolean) => ({
	userOpHash: USER_OP_HASH,
	sender: ACCOUNT,
	nonce: "0x1",
	actualGasCost: "0x5208",
	actualGasUsed: "0x5208",
	success,
	// The operation's own logs: a subset of the bundle transaction's.
	logs: [
		{
			address: "0x2222222222222222222222222222222222222222",
			data: "0x01",
			topics: [`0x${"aa".repeat(32)}`],
			blockNumber: "0x10",
			logIndex: "0x3",
		},
	],
	receipt: {
		transactionHash: BUNDLE_TX,
		blockHash: BLOCK_HASH,
		blockNumber: "0x10",
		gasUsed: "0x1e240",
		// The bundle transaction itself succeeded, whatever the operation did.
		status: "0x1",
		logs: [{ address: "0x3333333333333333333333333333333333333333" }, {}, {}],
	},
});

function build(
	options: Partial<
		Pick<
			CreateGianoWalletProviderParams,
			"passkeyUserName" | "loginHint" | "prompt"
		>
	> = {},
) {
	/** The chain's RPC node: nothing in this file may reach it. */
	const readPath = vi.fn(async ({ method }: { method: string }) => {
		throw new Error(`the read path was asked for ${method}`);
	});
	const stored = new Map<string, string>();
	const provider = createGianoWalletProvider({
		walletUrl: "https://wallet.test/popup",
		chain,
		transport: custom({ request: readPath }, { retryCount: 0 }),
		storage: {
			getItem: (key) => stored.get(key) ?? null,
			setItem: (key, value) => void stored.set(key, value),
			removeItem: (key) => void stored.delete(key),
		},
		...options,
	});
	return { provider, readPath, stored };
}

const fetchMock = vi.fn<typeof fetch>();
/** Makes the receipt route answer this receipt (or none). */
const receiptRoute = (
	receipt: unknown,
	status = 200,
	extra: Record<string, unknown> = {},
) =>
	fetchMock.mockImplementation(
		async () =>
			new Response(JSON.stringify({ receipt, ...extra }), {
				status,
				headers: { "content-type": "application/json" },
			}),
	);

beforeEach(() => {
	popup.events.length = 0;
	popup.requests.length = 0;
	popup.answer = async () => undefined;
	fetchMock.mockReset();
	vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

describe("wallet_sendCalls", () => {
	const request = [
		{
			version: "2.0.0",
			chainId: HEX_CHAIN,
			from: ACCOUNT,
			atomicRequired: true,
			calls: [
				{
					to: "0x2222222222222222222222222222222222222222",
					data: "0x095ea7b3",
				},
				{ to: "0x3333333333333333333333333333333333333333", value: "0x5" },
			],
		},
	];

	it("opens the wallet with the request as sent, and closes the popup once it is answered", async () => {
		const { provider, readPath } = build();
		popup.answer = async () => ({ id: USER_OP_HASH });
		await expect(
			provider.request({ method: "wallet_sendCalls", params: request }),
		).resolves.toEqual({ id: USER_OP_HASH });
		expect(popup.events).toEqual([
			"connect",
			"request:wallet_sendCalls",
			"dismiss",
		]);
		expect(popup.requests[0].params).toBe(request);
		expect(readPath).not.toHaveBeenCalled();
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it("closes the popup when the wallet refuses, and passes the refusal on", async () => {
		const { provider, readPath } = build();
		popup.answer = async () => {
			throw new TransportRpcError(4001, "User rejected the request");
		};
		await expect(
			provider.request({ method: "wallet_sendCalls", params: request }),
		).rejects.toMatchObject({ code: 4001 });
		expect(popup.events.at(-1)).toBe("dismiss");
		expect(readPath).not.toHaveBeenCalled();
	});
});

describe("wallet_getCapabilities", () => {
	const supported = { [HEX_CHAIN]: { atomic: { status: "supported" } } };

	it("answers atomic batches for the provider's chain, with no popup and no session", async () => {
		const { provider, readPath } = build();
		expect(provider.isConnected()).toBe(false);
		for (const params of [undefined, [], [ACCOUNT], [ACCOUNT, undefined]]) {
			await expect(
				provider.request({ method: "wallet_getCapabilities", params }),
			).resolves.toEqual(supported);
		}
		expect(GIANO_CAPABILITIES).toEqual({ atomic: { status: "supported" } });
		expect(popup.events).toEqual([]);
		expect(readPath).not.toHaveBeenCalled();
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it("answers only the chains asked about", async () => {
		const { provider, readPath } = build();
		// Its own chain, however the id is written, alone or among others.
		for (const chainIds of [[HEX_CHAIN], ["0x7A69"], ["0x1", HEX_CHAIN]]) {
			await expect(
				provider.request({
					method: "wallet_getCapabilities",
					params: [ACCOUNT, chainIds],
				}),
			).resolves.toEqual(supported);
		}
		// A chain the provider is not bound to: no entry for it, and none for its own either.
		for (const chainIds of [["0x1"], ["0x1", "0x2105"], [], ["not-a-chain"]]) {
			await expect(
				provider.request({
					method: "wallet_getCapabilities",
					params: [ACCOUNT, chainIds],
				}),
			).resolves.toEqual({});
		}
		expect(popup.events).toEqual([]);
		expect(readPath).not.toHaveBeenCalled();
	});
});

describe("wallet_getCallsStatus", () => {
	const status = (provider: ReturnType<typeof build>["provider"]) =>
		provider.request({
			method: "wallet_getCallsStatus",
			params: [USER_OP_HASH],
		});

	it("reads the receipt route once, with no popup and no RPC node", async () => {
		const { provider, readPath } = build();
		receiptRoute(null);
		await status(provider);
		expect(fetchMock).toHaveBeenCalledOnce();
		expect(String(fetchMock.mock.calls[0][0])).toBe(
			`https://wallet.test/api/v1/userops/${USER_OP_HASH}/receipt`,
		);
		expect(popup.events).toEqual([]);
		expect(readPath).not.toHaveBeenCalled();
	});

	it("answers 100 with no receipts while the operation has no receipt", async () => {
		const { provider } = build();
		receiptRoute(null);
		await expect(status(provider)).resolves.toEqual({
			version: "2.0.0",
			id: USER_OP_HASH,
			chainId: HEX_CHAIN,
			atomic: true,
			status: 100,
			receipts: [],
		});
	});

	it("answers 200 with the bundle transaction and the operation's own logs when it succeeded", async () => {
		const { provider } = build();
		receiptRoute(userOperationReceipt(true));
		await expect(status(provider)).resolves.toEqual({
			version: "2.0.0",
			id: USER_OP_HASH,
			chainId: HEX_CHAIN,
			atomic: true,
			status: 200,
			receipts: [
				{
					logs: [
						{
							address: "0x2222222222222222222222222222222222222222",
							data: "0x01",
							topics: [`0x${"aa".repeat(32)}`],
						},
					],
					status: "0x1",
					blockHash: BLOCK_HASH,
					blockNumber: "0x10",
					gasUsed: "0x1e240",
					transactionHash: BUNDLE_TX,
				},
			],
		});
	});

	it("answers 500 and a 0x0 receipt when the operation reverted inside a successful bundle", async () => {
		const { provider } = build();
		const receipt = userOperationReceipt(false);
		expect(receipt.receipt.status).toBe("0x1");
		receiptRoute(receipt);
		const result = (await status(provider)) as {
			status: number;
			receipts: { status: string; transactionHash: string }[];
		};
		expect(result.status).toBe(500);
		expect(result.receipts).toHaveLength(1);
		expect(result.receipts[0]).toMatchObject({
			status: "0x0",
			transactionHash: BUNDLE_TX,
		});
	});

	it("writes a block number and gas the bundler gave as numbers as hex", async () => {
		const { provider } = build();
		const receipt = userOperationReceipt(true);
		receiptRoute({
			...receipt,
			receipt: { ...receipt.receipt, blockNumber: 16, gasUsed: 123456 },
		});
		const result = (await status(provider)) as {
			receipts: { blockNumber: string; gasUsed: string }[];
		};
		expect(result.receipts[0]).toMatchObject({
			blockNumber: "0x10",
			gasUsed: "0x1e240",
		});
	});

	it("reports the batch's own chain, from the route, when it went through another chain's provider", async () => {
		const { provider } = build();
		const other = chain.id + 1;
		const otherHex = `0x${other.toString(16)}`;
		receiptRoute(null, 200, { chainId: other });
		await expect(status(provider)).resolves.toMatchObject({
			chainId: otherHex,
			status: 100,
		});
		receiptRoute(userOperationReceipt(true), 200, { chainId: other });
		await expect(status(provider)).resolves.toMatchObject({
			chainId: otherHex,
			status: 200,
		});
	});

	it("assumes its own chain when the route names none (a wallet-api older than the field)", async () => {
		const { provider } = build();
		for (const chainId of [undefined, null, "0x1", 1.5, 0, -1]) {
			receiptRoute(userOperationReceipt(true), 200, { chainId });
			await expect(status(provider)).resolves.toMatchObject({
				chainId: HEX_CHAIN,
			});
		}
	});

	it("refuses an id that cannot be a user operation hash with 5730, without asking anything", async () => {
		const { provider, readPath } = build();
		for (const params of [undefined, [], ["0x1234"], ["my-batch"], [42]]) {
			await expect(
				provider.request({ method: "wallet_getCallsStatus", params }),
			).rejects.toMatchObject({ code: 5730 });
		}
		expect(fetchMock).not.toHaveBeenCalled();
		expect(readPath).not.toHaveBeenCalled();
	});

	it("reports a failed read as an error, never as pending", async () => {
		const { provider } = build();
		receiptRoute(null, 429);
		await expect(status(provider)).rejects.toMatchObject({
			code: -32603,
			message: expect.stringContaining("429"),
		});
		fetchMock.mockRejectedValue(new Error("network down"));
		await expect(status(provider)).rejects.toMatchObject({
			code: -32603,
			message: expect.stringContaining("network down"),
		});
	});
});

describe("wallet_showCallsStatus", () => {
	it("is refused with 4200, with no popup, no fetch and no RPC node", async () => {
		const { provider, readPath } = build();
		await expect(
			provider.request({
				method: "wallet_showCallsStatus",
				params: [USER_OP_HASH],
			}),
		).rejects.toMatchObject({ code: 4200 });
		expect(popup.events).toEqual([]);
		expect(fetchMock).not.toHaveBeenCalled();
		expect(readPath).not.toHaveBeenCalled();
	});
});

describe("the read path", () => {
	it("still answers an ordinary read, so the checks above mean something", async () => {
		const readPath = vi.fn(async () => "0x10");
		const provider = createGianoWalletProvider({
			walletUrl: "https://wallet.test",
			chain,
			transport: custom({ request: readPath }, { retryCount: 0 }),
			storage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
		});
		await expect(provider.request({ method: "eth_blockNumber" })).resolves.toBe(
			"0x10",
		);
		expect(readPath).toHaveBeenCalledOnce();
		expect(popup.events).toEqual([]);
	});
});

describe("passkeyUserName (openspec app-passkey-names)", () => {
	const connect = { method: "eth_requestAccounts" };
	/** The params of each connect that reached the wallet. */
	const sent = () =>
		popup.requests
			.filter(({ method }) => method === "eth_requestAccounts")
			.map(({ params }) => params);
	const warn = vi.spyOn(console, "warn");

	beforeEach(() => {
		warn.mockReset().mockImplementation(() => {});
		popup.answer = async (method) =>
			method === "eth_requestAccounts" ? [ACCOUNT] : HEX_CHAIN;
	});

	it("is sent with the connect, trimmed", async () => {
		const { provider } = build({ passkeyUserName: " maria@example.com " });
		await provider.request(connect);
		expect(sent()).toEqual([[{ passkeyUserName: "maria@example.com" }]]);
		expect(warn).not.toHaveBeenCalled();
	});

	it("keeps the application's other connect params", async () => {
		const { provider } = build({ passkeyUserName: "Maria" });
		await provider.request({ ...connect, params: [{ other: 1 }] });
		expect(sent()).toEqual([[{ other: 1, passkeyUserName: "Maria" }]]);
	});

	it("is read at each connect when it is a function", async () => {
		let user: string | undefined;
		const { provider } = build({ passkeyUserName: () => user });
		await provider.request(connect);
		user = "Maria";
		await provider.request(connect);
		user = "Ana";
		await provider.request(connect);
		expect(sent()).toEqual([
			undefined,
			[{ passkeyUserName: "Maria" }],
			[{ passkeyUserName: "Ana" }],
		]);
		expect(warn).not.toHaveBeenCalled();
	});

	it("changes nothing when it is not given", async () => {
		const { provider } = build();
		await provider.request(connect);
		expect(sent()).toEqual([undefined]);
	});

	it.each([
		["an invalid name", "maria\u202E@example.com"],
		["a name that is too long", `maria${"a".repeat(120)}`],
		[
			"a function that throws",
			() => {
				throw new Error("no profile for maria@example.com");
			},
		],
		["a promise", (async () => "maria") as never],
	])(
		"connects without %s, and warns without printing it",
		async (_, passkeyUserName) => {
			const { provider } = build({ passkeyUserName });
			await expect(provider.request(connect)).resolves.toEqual([ACCOUNT]);
			expect(sent()).toEqual([undefined]);
			expect(warn).toHaveBeenCalledTimes(1);
			expect(JSON.stringify(warn.mock.calls)).not.toContain("maria");
		},
	);

	it("connects without the name of an async function that rejects, and leaves no unhandled rejection", async () => {
		// The browser prints an unhandled rejection with its error, which may contain the email.
		const unhandled = vi.fn();
		process.on("unhandledRejection", unhandled);
		try {
			const { provider } = build({
				passkeyUserName: (async () => {
					throw new Error("no profile for maria@example.com");
				}) as never,
			});
			await expect(provider.request(connect)).resolves.toEqual([ACCOUNT]);
			await new Promise((resolve) => setTimeout(resolve, 0));
		} finally {
			process.off("unhandledRejection", unhandled);
		}
		expect(unhandled).not.toHaveBeenCalled();
		expect(sent()).toEqual([undefined]);
		expect(warn).toHaveBeenCalledTimes(1);
		expect(JSON.stringify(warn.mock.calls)).not.toContain("maria");
	});

	it("is sent by the wagmi connector's connect", async () => {
		const { provider } = build({ passkeyUserName: "Maria" });
		await createGianoConnector({ provider })({} as never).connect();
		expect(sent()).toEqual([[{ passkeyUserName: "Maria" }]]);
	});
});

describe("loginHint and prompt (openspec account-selection-on-connect)", () => {
	const connect = { method: "eth_requestAccounts" };
	const OTHER = "0x2222222222222222222222222222222222222222";
	/** The params of each connect that reached the wallet. */
	const sent = () =>
		popup.requests
			.filter(({ method }) => method === "eth_requestAccounts")
			.map(({ params }) => params);
	const warn = vi.spyOn(console, "warn");

	beforeEach(() => {
		warn.mockReset().mockImplementation(() => {});
		popup.answer = async (method) =>
			method === "eth_requestAccounts" ? [ACCOUNT] : HEX_CHAIN;
	});

	it("are sent with the connect, beside the user's name", async () => {
		const { provider } = build({
			loginHint: ACCOUNT,
			prompt: "select_account",
			passkeyUserName: "Maria",
		});
		await provider.request(connect);
		expect(sent()).toEqual([
			[
				{
					loginHint: ACCOUNT,
					prompt: "select_account",
					passkeyUserName: "Maria",
				},
			],
		]);
		expect(warn).not.toHaveBeenCalled();
	});

	it("are read at each connect when they are functions", async () => {
		let account: string | undefined;
		const { provider } = build({
			loginHint: () => account,
			prompt: () => (account ? undefined : "create"),
		});
		await provider.request(connect);
		account = ACCOUNT;
		await provider.request(connect);
		expect(sent()).toEqual([[{ prompt: "create" }], [{ loginHint: ACCOUNT }]]);
	});

	it("give way to the ones of the request itself", async () => {
		const { provider } = build({
			loginHint: ACCOUNT,
			prompt: "select_account",
		});
		await provider.request({
			...connect,
			params: [{ loginHint: OTHER, prompt: "create" }],
		});
		expect(sent()).toEqual([[{ loginHint: OTHER, prompt: "create" }]]);
	});

	it("apply when the request's own value is undefined", async () => {
		const { provider } = build({ loginHint: ACCOUNT, prompt: "create" });
		await provider.request({
			...connect,
			params: [{ loginHint: undefined, prompt: "select_account" }],
		});
		await provider.request({
			...connect,
			params: [{ loginHint: OTHER, prompt: undefined }],
		});
		expect(sent()).toEqual([
			[{ loginHint: ACCOUNT, prompt: "select_account" }],
			[{ loginHint: OTHER, prompt: "create" }],
		]);
		expect(warn).not.toHaveBeenCalled();
	});

	it("apply when the request's own value is invalid, with a warning that does not print it", async () => {
		const { provider } = build({ loginHint: ACCOUNT });
		await provider.request({
			...connect,
			params: [{ loginHint: "maria@example.com", prompt: "maria" }],
		});
		expect(sent()).toEqual([[{ loginHint: ACCOUNT }]]);
		expect(warn).toHaveBeenCalledTimes(2);
		expect(JSON.stringify(warn.mock.calls)).not.toContain("maria");
	});

	it.each([
		["a hint that is not an address", { loginHint: "maria@example.com" }],
		["an unknown prompt", { prompt: "maria" as never }],
		[
			"a function that throws",
			{
				loginHint: () => {
					throw new Error("no wallet for maria");
				},
			},
		],
		["a promise", { loginHint: (async () => "maria") as never }],
	])(
		"connects without %s, and warns without printing it",
		async (_, options) => {
			const { provider } = build(options);
			await expect(provider.request(connect)).resolves.toEqual([ACCOUNT]);
			expect(sent()).toEqual([undefined]);
			expect(warn).toHaveBeenCalledTimes(1);
			expect(JSON.stringify(warn.mock.calls)).not.toContain("maria");
		},
	);

	it("are sent by the wagmi connector's connect", async () => {
		const { provider } = build({ loginHint: ACCOUNT, prompt: "create" });
		await createGianoConnector({ provider })({} as never).connect();
		expect(sent()).toEqual([[{ loginHint: ACCOUNT, prompt: "create" }]]);
	});
});

describe("signOut (openspec app-sign-out)", () => {
	const connect = { method: "eth_requestAccounts" };
	const KEY = "giano:sdk:sign-out:https://wallet.test";
	let handle: unknown;

	beforeEach(() => {
		handle = "handle-1";
		popup.answer = async (method) => {
			if (method === "eth_requestAccounts") return [ACCOUNT];
			if (method !== "giano_getSignOutHandle") return HEX_CHAIN;
			if (handle instanceof Error) throw handle;
			return handle;
		};
		fetchMock.mockImplementation(async () => Response.json({ ok: true }));
	});

	it("ends the wallet session with one form request that survives a navigation, and opens no popup", async () => {
		const { provider, stored } = build();
		await provider.request(connect);
		popup.events.length = 0;
		await expect(provider.signOut()).resolves.toEqual({ ended: true });
		expect(popup.events).toEqual([]);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		const [url, init] = fetchMock.mock.calls[0];
		expect(url).toBe("https://wallet.test/api/v1/sessions/revoke");
		expect(init).toMatchObject({
			method: "POST",
			keepalive: true,
			credentials: "omit",
		});
		// No header of ours: with one, the browser would send a CORS preflight first.
		expect(init?.headers).toBeUndefined();
		expect(String(init?.body)).toBe("token=handle-1");
		expect(stored.size).toBe(0);
	});

	it("starts the request before the application hears of the disconnect, which may leave the page", async () => {
		const { provider } = build();
		await provider.request(connect);
		const calls: number[] = [];
		provider.on("disconnect", () => calls.push(fetchMock.mock.calls.length));
		const done = provider.signOut();
		expect(calls).toEqual([1]);
		await done;
	});

	it.each([
		["is unreachable", async () => Promise.reject(new TypeError("offline"))],
		["answers an error", async () => new Response(null, { status: 503 })],
	])(
		"says so when the wallet service %s, and can be tried again",
		async (_, answer) => {
			const { provider } = build();
			await provider.request(connect);
			fetchMock.mockImplementationOnce(answer as typeof fetch);
			await expect(provider.signOut()).resolves.toEqual({ ended: false });
			await expect(provider.signOut()).resolves.toEqual({ ended: true });
			expect(fetchMock).toHaveBeenCalledTimes(2);
			// The handle is used up.
			await expect(provider.signOut()).resolves.toEqual({ ended: false });
			expect(fetchMock).toHaveBeenCalledTimes(2);
		},
	);

	it("still ends the wallet session after a disconnect()", async () => {
		const { provider, stored } = build();
		await provider.request(connect);
		provider.disconnect();
		expect(fetchMock).not.toHaveBeenCalled();
		expect(stored.get(KEY)).toBe("handle-1");
		await expect(provider.signOut()).resolves.toEqual({ ended: true });
	});

	it.each([
		["refuses the method", new TransportRpcError(4200, "unsupported")],
		["has no handle", null],
	])(
		"connects to a wallet that %s, and then reports that it ended nothing",
		async (_, answer) => {
			const { provider, stored } = build();
			// From an earlier session: it must not be reported as this one's.
			stored.set(KEY, "handle-0");
			handle = answer;
			await expect(provider.request(connect)).resolves.toEqual([ACCOUNT]);
			await expect(provider.signOut()).resolves.toEqual({ ended: false });
			expect(fetchMock).not.toHaveBeenCalled();
		},
	);

	it("follows the wallet to a new session of the same user", async () => {
		const { provider, stored } = build();
		await provider.request(connect);
		handle = "handle-2";
		// The user signs in again in the management view, which then closes.
		const answer = popup.answer;
		popup.answer = async (method, params) => {
			if (method !== "giano_openWalletManagement")
				return answer(method, params);
			popup.handlers.get("accountsChanged")?.([ACCOUNT]);
			await vi.waitFor(() => expect(stored.get(KEY)).toBe("handle-2"));
		};
		await provider.openWalletManagement();
		expect(stored.get(KEY)).toBe("handle-2");
	});

	/** Makes the wallet answer this method in this way, and every other one as before. */
	const answerTo = (asked: string, answer: () => Promise<unknown>) => {
		const others = popup.answer;
		popup.answer = (method, params) =>
			method === asked ? answer() : others(method, params);
	};
	const revokedHandles = () =>
		fetchMock.mock.calls.map(([, init]) => String(init?.body));
	const notConnected = () =>
		new TransportRpcError(4100, "not connected", { reason: "not-connected" });
	const popupClosed = () =>
		new TransportError("POPUP_CLOSED", "the wallet popup was closed");

	it("ends the session of a sign-in made in a wallet view, which the wallet does not announce", async () => {
		const { provider, stored } = build();
		await provider.request(connect);
		answerTo("giano_openWalletManagement", async () => {
			handle = "handle-2";
		});
		await provider.openWalletManagement();
		expect(stored.get(KEY)).toBe("handle-2");
		expect(popup.events.at(-1)).toBe("dismiss");
		await expect(provider.signOut()).resolves.toEqual({ ended: true });
		expect(revokedHandles()).toEqual(["token=handle-2"]);
	});

	it("does not confirm the sign-out when another user signed in in a wallet view", async () => {
		const { provider } = build();
		await provider.request(connect);
		answerTo("giano_openWalletManagement", async () => {
			handle = notConnected();
		});
		await provider.openWalletManagement();
		await expect(provider.signOut()).resolves.toEqual({ ended: false });
	});

	it.each([
		["giano_openWalletManagement", () => popupClosed()],
		["eth_requestAccounts", () => popupClosed()],
	])(
		"when the user closes the window during %s, ends the session it knows without confirming it",
		async (method, closed) => {
			const { provider } = build();
			await provider.request(connect);
			answerTo(method, async () => {
				handle = closed();
				throw closed();
			});
			await expect(provider.request({ method })).rejects.toThrow();
			await expect(provider.signOut()).resolves.toEqual({ ended: false });
			expect(revokedHandles()).toEqual(["token=handle-1"]);
		},
	);

	it("keeps the handle when the popup never opened, because nobody could sign in", async () => {
		const { provider, stored } = build();
		await provider.request(connect);
		const open = vi
			.spyOn(TransportClient.prototype, "connect")
			.mockRejectedValueOnce(new TransportError("POPUP_BLOCKED", "blocked"));
		await expect(provider.request(connect)).rejects.toMatchObject({
			code: "POPUP_BLOCKED",
		});
		open.mockRestore();
		expect(stored.get(KEY)).toBe("handle-1");
	});

	it("does not confirm the sign-out after a connect that signed another user in and then failed", async () => {
		const { provider } = build();
		await provider.request(connect);
		provider.disconnect();
		answerTo("eth_requestAccounts", async () => {
			handle = notConnected();
			throw new TransportRpcError(4001, "user rejected");
		});
		await expect(provider.request(connect)).rejects.toMatchObject({
			code: 4001,
		});
		await expect(provider.signOut()).resolves.toEqual({ ended: false });
	});

	it("keeps the handle after a connect the user cancelled without signing in", async () => {
		const { provider } = build();
		await provider.request(connect);
		answerTo("eth_requestAccounts", async () => {
			throw new TransportRpcError(4001, "user rejected");
		});
		await expect(provider.request(connect)).rejects.toMatchObject({
			code: 4001,
		});
		await expect(provider.signOut()).resolves.toEqual({ ended: true });
	});

	it.each([
		["signOut", "giano_getSignOutHandle"],
		["disconnect", "eth_chainId"],
	] as const)(
		"does not connect an application that calls %s() while its connect finishes",
		async (leave, during) => {
			const { provider } = build();
			const connected = vi.fn();
			provider.on("connect", connected);
			answerTo(during, async () => {
				await provider[leave]();
				throw new TransportError("DISCONNECTED", "disconnected");
			});
			await expect(provider.request(connect)).rejects.toMatchObject({
				code: "DISCONNECTED",
			});
			expect(provider.isConnected()).toBe(false);
			expect(connected).not.toHaveBeenCalled();
		},
	);

	it.each(["accountsChanged", "disconnect"])(
		"resolves when the application's %s listener throws, and the application is disconnected",
		async (event) => {
			const error = vi.spyOn(console, "error").mockImplementation(() => {});
			const { provider, stored } = build();
			await provider.request(connect);
			const heard = vi.fn();
			provider.on("disconnect", heard);
			provider.on(event, () => {
				throw new Error("a bug in the application");
			});
			await expect(provider.signOut()).resolves.toEqual({ ended: true });
			expect(provider.isConnected()).toBe(false);
			expect(heard).toHaveBeenCalledOnce();
			expect(stored.size).toBe(0);
			expect(error).toHaveBeenCalledOnce();
			error.mockRestore();
		},
	);

	it("reads the handle in a later popup when it could not be read at the connect", async () => {
		const { provider, stored } = build();
		await provider.request(connect);
		handle = new TransportRpcError(-32603, "the wallet service is down");
		await provider.request(connect);
		// Until then, the handle it knows is used, and nothing is confirmed.
		await expect(provider.signOut()).resolves.toEqual({ ended: false });
		expect(revokedHandles()).toEqual(["token=handle-1"]);

		handle = "handle-2";
		answerTo("personal_sign", async () => {
			popup.handlers.get("accountsChanged")?.([ACCOUNT]);
			await vi.waitFor(() => expect(stored.get(KEY)).toBe("handle-2"));
			return "0x";
		});
		await provider.request({
			method: "personal_sign",
			params: ["0x68656c6c6f", ACCOUNT],
		});
		await expect(provider.signOut()).resolves.toEqual({ ended: true });
	});

	it("asks a wallet that never gave a handle only at a connect", async () => {
		const { provider } = build();
		handle = null;
		await provider.request(connect);
		popup.requests.length = 0;
		popup.handlers.get("accountsChanged")?.([ACCOUNT]);
		expect(popup.requests).toEqual([]);
	});
});

describe("the wallet's own views", () => {
	it.each([
		["openWalletManagement", "giano_openWalletManagement"],
		["reviewPendingMembers", "giano_reviewPendingMembers"],
	] as const)(
		"%s sends no parameters, resolves with nothing, and closes the popup",
		async (view, method) => {
			// Whatever a wallet answers, the application gets none of it (WM-40).
			popup.answer = async (asked) =>
				asked === method ? [{ label: "Maria", status: "filled" }] : HEX_CHAIN;
			const { provider } = build();
			await expect(provider[view]()).resolves.toBeUndefined();
			expect(popup.requests.at(-1)).toEqual({
				method,
				params: undefined,
				options: { timeoutMs: null },
			});
			expect(popup.events.at(-1)).toBe("dismiss");
		},
	);

	const views = [
		["giano_openWalletManagement"],
		["giano_reviewPendingMembers"],
	] as const;

	it.each(views)(
		"%s through request() has no timeout either, and returns nothing",
		async (method) => {
			popup.answer = async () => [{ label: "Maria", status: "filled" }];
			const { provider, readPath } = build();
			await expect(provider.request({ method })).resolves.toBeNull();
			expect(popup.requests).toEqual([
				{ method, params: undefined, options: { timeoutMs: null } },
			]);
			expect(popup.events.at(-1)).toBe("dismiss");
			expect(readPath).not.toHaveBeenCalled();
		},
	);

	it("passes parameters given to request() on, for the wallet to refuse", async () => {
		popup.answer = async () => {
			throw new TransportRpcError(4200, "no parameters");
		};
		const { provider } = build();
		const params = [{ id: "invite-1" }];
		await expect(
			provider.request({ method: "giano_reviewPendingMembers", params }),
		).rejects.toMatchObject({ code: 4200 });
		expect(popup.requests[0].params).toBe(params);
	});

	it.each(views)(
		"%s rejects with 4001 when the user closes the window",
		async (method) => {
			popup.answer = async () => {
				throw new TransportError("POPUP_CLOSED", "the wallet popup was closed");
			};
			const { provider } = build();
			const closed =
				method === "giano_reviewPendingMembers"
					? provider.reviewPendingMembers()
					: provider.openWalletManagement();
			await expect(closed).rejects.toMatchObject({ code: 4001 });
			await expect(provider.request({ method })).rejects.toMatchObject({
				code: 4001,
			});
		},
	);

	it("does not report another transport failure as the user's rejection", async () => {
		popup.answer = async () => {
			throw new TransportError("DISCONNECTED", "wallet closed the session");
		};
		const { provider } = build();
		await expect(provider.reviewPendingMembers()).rejects.toMatchObject({
			code: "DISCONNECTED",
		});
	});

	/** A wallet that shows one request at a time, as the real one does, until `close` is called. */
	function busyWallet() {
		let close = () => {};
		let busy = false;
		popup.answer = (_method) => {
			if (busy)
				return Promise.reject(
					new TransportRpcError(-32603, "another request is already pending"),
				);
			busy = true;
			return new Promise((resolve) => {
				close = () => {
					busy = false;
					resolve(null);
				};
			});
		};
		return { close: () => close() };
	}

	it("asked for again while open, comes to the front and settles with the open one", async () => {
		const wallet = busyWallet();
		const { provider } = build();
		const first = provider.reviewPendingMembers();
		const second = provider.reviewPendingMembers();
		const third = provider.request({ method: "giano_reviewPendingMembers" });
		await vi.waitFor(() => expect(popup.requests).toHaveLength(1));
		expect(popup.events.filter((event) => event === "focus")).toHaveLength(2);
		expect(popup.events).not.toContain("dismiss");

		wallet.close();
		await expect(first).resolves.toBeUndefined();
		await expect(second).resolves.toBeUndefined();
		await expect(third).resolves.toBeNull();
		expect(popup.requests).toHaveLength(1);
		expect(popup.events.filter((event) => event === "dismiss")).toHaveLength(1);

		// Closed: the next call opens it again.
		const again = provider.reviewPendingMembers();
		await vi.waitFor(() => expect(popup.requests).toHaveLength(2));
		wallet.close();
		await expect(again).resolves.toBeUndefined();
	});

	it("refused because another view is open, leaves that view's popup open", async () => {
		const wallet = busyWallet();
		const { provider } = build();
		const review = provider.reviewPendingMembers();
		await vi.waitFor(() => expect(popup.requests).toHaveLength(1));
		await expect(provider.openWalletManagement()).rejects.toMatchObject({
			code: -32603,
		});
		expect(popup.events).not.toContain("dismiss");
		wallet.close();
		await expect(review).resolves.toBeUndefined();
		expect(popup.events.at(-1)).toBe("dismiss");
	});

	it("closes the popup when the wallet refuses the view", async () => {
		popup.answer = async (method) => {
			if (method !== "giano_reviewPendingMembers") return HEX_CHAIN;
			throw new TransportRpcError(4200, "no such screen");
		};
		const { provider } = build();
		await expect(provider.reviewPendingMembers()).rejects.toMatchObject({
			code: 4200,
		});
		expect(popup.events.at(-1)).toBe("dismiss");
	});
});

describe("wallet_revokePermissions (WK-34)", () => {
	const connect = { method: "eth_requestAccounts" };
	const revoke = {
		method: "wallet_revokePermissions",
		params: [{ eth_accounts: {} }],
	};
	const KEY = "giano:sdk:sign-out:https://wallet.test";

	beforeEach(() => {
		popup.answer = async (method) => {
			if (method === "eth_requestAccounts") return [ACCOUNT];
			if (method === "giano_getSignOutHandle") return "handle-1";
			if (method === "wallet_revokePermissions") return null;
			return HEX_CHAIN;
		};
		fetchMock.mockImplementation(async () => Response.json({ ok: true }));
		// As the real transport does: closing a live popup is reported to the provider.
		vi.spyOn(TransportClient.prototype, "disconnect").mockImplementation(
			function (this: { isConnected: boolean }) {
				const wasConnected = this.isConnected;
				this.isConnected = false;
				popup.events.push("close");
				if (wasConnected)
					popup.handlers.get("disconnect")?.(
						new TransportError("DISCONNECTED", "disconnected"),
					);
			} as never,
		);
	});
	afterEach(() => {
		vi.useRealTimers();
		vi.restoreAllMocks();
	});

	/** Makes the wallet answer the revoke in this way, and every other request as before. */
	const answerRevoke = (answer: () => Promise<unknown>) => {
		const others = popup.answer;
		popup.answer = (method, params) =>
			method === "wallet_revokePermissions" ? answer() : others(method, params);
	};

	/** A connected provider, with what the application hears from then on. */
	async function connected() {
		const built = build();
		await built.provider.request(connect);
		popup.events.length = 0;
		popup.requests.length = 0;
		const disconnected = vi.fn();
		const accountsChanged = vi.fn();
		built.provider.on("disconnect", disconnected);
		built.provider.on("accountsChanged", accountsChanged);
		return { ...built, disconnected, accountsChanged };
	}

	const expectDisconnectedOnce = async ({
		provider,
		disconnected,
		accountsChanged,
	}: Awaited<ReturnType<typeof connected>>) => {
		expect(provider.isConnected()).toBe(false);
		await expect(provider.request({ method: "eth_accounts" })).resolves.toEqual(
			[],
		);
		expect(disconnected).toHaveBeenCalledOnce();
		expect(accountsChanged.mock.calls).toEqual([[[]]]);
	};

	it("asks the wallet to forget the connection, then disconnects and closes the popup", async () => {
		const app = await connected();
		await expect(app.provider.request(revoke)).resolves.toBeNull();
		expect(popup.events).toEqual([
			"connect",
			"request:wallet_revokePermissions",
			"close",
		]);
		expect(popup.requests).toEqual([
			{
				method: "wallet_revokePermissions",
				params: revoke.params,
				options: { timeoutMs: 10_000 },
			},
		]);
		await expectDisconnectedOnce(app);
		expect(app.readPath).not.toHaveBeenCalled();
	});

	it("tells the application once when the wallet announces the disconnect itself", async () => {
		const app = await connected();
		answerRevoke(async () => {
			// What the wallet relays while it answers the request.
			popup.handlers.get("accountsChanged")?.([]);
			popup.handlers.get("disconnect")?.({ code: 4900, message: "bye" });
			return null;
		});
		await expect(app.provider.request(revoke)).resolves.toBeNull();
		await expectDisconnectedOnce(app);
	});

	it("still disconnects when the browser blocks the popup", async () => {
		const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
		const app = await connected();
		vi.spyOn(TransportClient.prototype, "connect").mockRejectedValueOnce(
			new TransportError("POPUP_BLOCKED", "blocked"),
		);
		await expect(app.provider.request(revoke)).resolves.toBeNull();
		expect(popup.requests).toEqual([]);
		await expectDisconnectedOnce(app);
		expect(warn).toHaveBeenCalledOnce();
	});

	it.each([
		["answers with an error", new TransportRpcError(-32603, "not saved")],
		[
			"says the application is not connected",
			new TransportRpcError(4100, "not connected", {
				reason: "not-connected",
			}),
		],
		[
			"window is closed by the user",
			new TransportError("POPUP_CLOSED", "the wallet popup was closed"),
		],
		[
			"does not answer in time",
			new TransportError("REQUEST_TIMEOUT", "no response"),
		],
	])("still disconnects when the wallet %s", async (_, failure) => {
		const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
		const app = await connected();
		answerRevoke(async () => {
			throw failure;
		});
		await expect(app.provider.request(revoke)).resolves.toBeNull();
		await expectDisconnectedOnce(app);
		expect(warn).toHaveBeenCalledOnce();
	});

	it("still disconnects when the popup opens and the handshake never ends", async () => {
		const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
		const app = await connected();
		vi.useFakeTimers();
		vi.spyOn(TransportClient.prototype, "connect").mockReturnValueOnce(
			new Promise(() => {}),
		);
		const revoked = app.provider.request(revoke);
		await vi.advanceTimersByTimeAsync(9_999);
		expect(app.disconnected).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(1);
		await expect(revoked).resolves.toBeNull();
		expect(popup.events).toEqual(["close"]);
		await expectDisconnectedOnce(app);
		expect(warn).toHaveBeenCalledOnce();
	});

	it("opens no popup for a provider with no connected account", async () => {
		const { provider } = build();
		const disconnected = vi.fn();
		provider.on("disconnect", disconnected);
		await expect(provider.request(revoke)).resolves.toBeNull();
		expect(popup.events).toEqual(["close"]);
		expect(popup.requests).toEqual([]);
		expect(disconnected).toHaveBeenCalledOnce();
	});

	it("asks the wallet once when called again while it runs", async () => {
		const app = await connected();
		const [first, second] = [
			app.provider.request(revoke),
			app.provider.request(revoke),
		];
		await expect(first).resolves.toBeNull();
		await expect(second).resolves.toBeNull();
		expect(popup.requests).toHaveLength(1);
		await expectDisconnectedOnce(app);
	});

	it("disconnects at once for a disconnect() called while it runs, and tells the application once", async () => {
		const app = await connected();
		answerRevoke(async () => {
			app.provider.disconnect();
			expect(app.provider.isConnected()).toBe(false);
			throw new TransportError("DISCONNECTED", "disconnected");
		});
		vi.spyOn(console, "warn").mockImplementation(() => {});
		await expect(app.provider.request(revoke)).resolves.toBeNull();
		await expectDisconnectedOnce(app);
	});

	it("resolves when a listener of the application throws", async () => {
		const error = vi.spyOn(console, "error").mockImplementation(() => {});
		const app = await connected();
		app.provider.on("disconnect", () => {
			throw new Error("a bug in the application");
		});
		await expect(app.provider.request(revoke)).resolves.toBeNull();
		await expectDisconnectedOnce(app);
		expect(error).toHaveBeenCalledOnce();
	});

	it("can connect again afterwards, and hears the wallet's events again", async () => {
		const app = await connected();
		await app.provider.request(revoke);
		await expect(app.provider.request(connect)).resolves.toEqual([ACCOUNT]);
		expect(app.provider.isConnected()).toBe(true);
		popup.handlers.get("disconnect")?.({ code: 4900, message: "bye" });
		expect(app.provider.isConnected()).toBe(false);
		expect(app.disconnected).toHaveBeenCalledTimes(2);
	});

	it("keeps the user signed in to the wallet, and a signOut() after it still ends the session", async () => {
		const app = await connected();
		await app.provider.request(revoke);
		expect(fetchMock).not.toHaveBeenCalled();
		expect(app.stored.get(KEY)).toBe("handle-1");
		await expect(app.provider.signOut()).resolves.toEqual({ ended: true });
	});

	it("is what the wagmi connector's disconnect sends, and that never rejects", async () => {
		vi.spyOn(console, "warn").mockImplementation(() => {});
		const app = await connected();
		answerRevoke(async () => {
			throw new TransportRpcError(-32603, "not saved");
		});
		const connector = createGianoConnector({ provider: app.provider })(
			{} as never,
		);
		await expect(connector.disconnect()).resolves.toBeUndefined();
		expect(popup.requests.map(({ method }) => method)).toEqual([
			"wallet_revokePermissions",
		]);
		await expect(connector.isAuthorized()).resolves.toBe(false);
	});

	it.each(["disconnect", "signOut"] as const)(
		"%s() stays local: it opens no popup and asks the wallet nothing",
		async (leave) => {
			const app = await connected();
			await app.provider[leave]();
			expect(popup.events).toEqual(["close"]);
			expect(popup.requests).toEqual([]);
			await expectDisconnectedOnce(app);
		},
	);
});
