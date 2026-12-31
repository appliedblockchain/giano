import { afterEach, describe, expect, it, vi } from "vitest";
import { TransportClient } from "../src/client";
import { isNotConnectedError, TransportRpcError } from "../src/errors";
import { type RequestContext, TransportHost } from "../src/host";
import { PopupManager } from "../src/popup-manager";
import {
	NOT_AN_OWNER_REASON,
	NOT_CONNECTED_REASON,
	PENDING_ERROR_EVENT,
	PROTOCOL_VERSION,
	RPC_ERRORS,
} from "../src/protocol";
import { createWindowPair, FakeWindow, flush } from "./fake-windows";

const DAPP = "https://dapp.example.com";
const WALLET = "https://wallet.example.com";

function setup(
	options: {
		allowedOrigins?: string[];
		onRequest?: (
			method: string,
			params: unknown,
			context: RequestContext,
		) => Promise<unknown>;
		chainId?: number;
		servedChainIds?: number[];
		onConnected?: (context: { chainId: number }) => void;
		onClosed?: () => void;
	} = {},
) {
	const pair = createWindowPair(DAPP, WALLET);

	const popupManager = new PopupManager({
		url: `${WALLET}/connect`,
		parent: {
			open: () => pair.popupHandle as unknown as Window,
			screenX: 0,
			screenY: 0,
			innerWidth: 1440,
			innerHeight: 900,
		} as never,
	});

	const client = new TransportClient({
		walletUrl: `${WALLET}/connect`,
		chainId: options.chainId ?? 31337,
		sdkVersion: "1.0.0-test",
		listenWindow: pair.dappWindow as unknown as Window,
		popupManager,
		handshakeTimeoutMs: 500,
		requestTimeoutMs: 1_000,
	});

	const host = new TransportHost({
		walletVersion: "2.0.0-test",
		allowedOrigins: options.allowedOrigins ?? [DAPP],
		servedChainIds: options.servedChainIds ?? [31337, 31338],
		onRequest: options.onRequest ?? (async (method) => `handled:${method}`),
		hostWindow: pair.hostWindow as unknown as Window,
		onConnected: options.onConnected,
		onClosed: options.onClosed,
	});

	const connect = async () => {
		const connected = client.connect();
		host.start(); // popup "loads" and announces ready
		await connected;
	};

	return { pair, client, host, connect };
}

afterEach(() => {
	vi.useRealTimers();
});

describe("handshake", () => {
	it("completes ready → handshake → ack and pins the dApp origin", async () => {
		const { client, host, connect } = setup();
		await connect();
		expect(client.isConnected).toBe(true);
		expect(host.dappOrigin).toBe(DAPP);
	});

	it("rejects connect on handshake timeout (e.g. COOP severed opener)", async () => {
		const { client } = setup();
		// host never starts — no ready ever arrives
		await expect(client.connect()).rejects.toMatchObject({
			code: "HANDSHAKE_TIMEOUT",
		});
	});

	it("refuses handshakes from origins not in the allowlist, with a reason", async () => {
		const { client, host, connect } = setup({
			allowedOrigins: ["https://only-this.example.com"],
		});
		await expect(connect()).rejects.toMatchObject({
			code: "HANDSHAKE_REFUSED",
			reason: "origin-not-allowed",
		});
		expect(host.dappOrigin).toBeNull();
		expect(client.isConnected).toBe(false);
	});

	it("fails closed: an empty allowlist rejects every handshake", async () => {
		const { client, host, connect } = setup({ allowedOrigins: [] });
		await expect(connect()).rejects.toMatchObject({
			code: "HANDSHAKE_REFUSED",
			reason: "origin-not-allowed",
		});
		expect(host.dappOrigin).toBeNull();
		expect(client.isConnected).toBe(false);
	});

	it("the explicit '*' entry allows any origin (dev escape hatch)", async () => {
		const { client, host, connect } = setup({ allowedOrigins: ["*"] });
		await connect();
		expect(client.isConnected).toBe(true);
		expect(host.dappOrigin).toBe(DAPP);
	});
});

describe("chain negotiation", () => {
	it("grants the requested chain and advertises the served list", async () => {
		const { client, host, connect } = setup({
			chainId: 31338,
			servedChainIds: [31337, 31338],
		});
		await connect();
		expect(client.isConnected).toBe(true);
		expect(host.chainId).toBe(31338);
		expect(client.supportedChainIds).toEqual([31337, 31338]);
	});

	it("refuses an unserved chain with 4902 and reports the served chains (MC-03, MC-04)", async () => {
		const { client, host, connect } = setup({
			chainId: 10,
			servedChainIds: [31337, 31338],
		});
		await expect(connect()).rejects.toMatchObject({
			name: "UnsupportedChainError",
			code: RPC_ERRORS.UNSUPPORTED_CHAIN,
			reason: "unsupported-chain",
			requestedChainId: 10,
			supportedChainIds: [31337, 31338],
		});
		expect(host.chainId).toBeNull();
		expect(client.isConnected).toBe(false);
	});

	it("refuses a handshake that names no chain — there is no default chain (MC-11)", async () => {
		const { pair, host } = setup();
		host.start();
		const nacks: unknown[] = [];
		pair.dappWindow.addEventListener("message", (event) => {
			const data = event.data as {
				type?: string;
				payload?: { reason?: string; supportedChainIds?: number[] };
			};
			if (data?.type === "handshake:nack") nacks.push(data.payload);
		});
		// a raw handshake with no chainId, as an old SDK would send it
		pair.popupHandle.postMessage(
			{
				giano: PROTOCOL_VERSION,
				id: "01OLDSDKHANDSHAKE000000000",
				type: "handshake",
				payload: { sdkVersion: "old", capabilities: [] },
			},
			WALLET,
		);
		await flush();
		expect(host.chainId).toBeNull();
		expect(nacks).toMatchObject([
			{ reason: "chain-required", supportedChainIds: [31337, 31338] },
		]);
	});

	it("serves no rpc on a session whose chain was refused", async () => {
		const onRequest = vi.fn(async () => "should-never-run");
		const { pair, connect } = setup({
			chainId: 10,
			servedChainIds: [31337],
			onRequest,
		});
		await expect(connect()).rejects.toMatchObject({
			reason: "unsupported-chain",
		});
		pair.popupHandle.postMessage(
			{
				giano: PROTOCOL_VERSION,
				id: "01AFTERNACKRPC000000000000",
				type: "rpc",
				payload: { method: "eth_accounts" },
			},
			WALLET,
		);
		await flush();
		expect(onRequest).not.toHaveBeenCalled();
	});

	it("fails loudly when the granted chain differs from the requested one (MC-06)", async () => {
		const pair = createWindowPair(DAPP, WALLET);
		const popupManager = new PopupManager({
			url: `${WALLET}/connect`,
			parent: {
				open: () => pair.popupHandle as unknown as Window,
				screenX: 0,
				screenY: 0,
				innerWidth: 1440,
				innerHeight: 900,
			} as never,
		});
		const client = new TransportClient({
			walletUrl: `${WALLET}/connect`,
			chainId: 31337,
			listenWindow: pair.dappWindow as unknown as Window,
			popupManager,
			handshakeTimeoutMs: 500,
		});
		const connected = client.connect();
		// a misbehaving wallet grants a DIFFERENT chain than requested
		pair.dappWindowHandle.postMessage(
			{
				giano: PROTOCOL_VERSION,
				id: "01MISBEHAVINGACK0000000000",
				type: "handshake:ack",
				payload: {
					walletVersion: "x",
					capabilities: [],
					chainId: 31338,
					supportedChainIds: [31338],
				},
			},
			DAPP,
		);
		await expect(connected).rejects.toMatchObject({
			name: "UnsupportedChainError",
			requestedChainId: 31337,
		});
		expect(client.isConnected).toBe(false);
	});

	it("exposes the granted chain on the request context — what hosts route runtimes by", async () => {
		let seenChainId: number | undefined;
		const { client, connect } = setup({
			chainId: 31338,
			onRequest: async () => "ok",
			onConnected: (context) => {
				seenChainId = context.chainId;
			},
		});
		await connect();
		expect(seenChainId).toBe(31338);
		expect(client.isConnected).toBe(true);
	});
});

describe("rpc", () => {
	it("round-trips a request and response", async () => {
		const { client, connect } = setup({
			onRequest: async (method, params) => ({ echo: { method, params } }),
		});
		await connect();
		const result = await client.request("eth_accounts", ["a", 1]);
		expect(result).toEqual({
			echo: { method: "eth_accounts", params: ["a", 1] },
		});
	});

	it("relays EIP-1193 errors (4001 user rejected)", async () => {
		const { client, connect } = setup({
			onRequest: async () => {
				throw new TransportRpcError(
					RPC_ERRORS.USER_REJECTED,
					"User rejected the request",
				);
			},
		});
		await connect();
		await expect(
			client.request("eth_sendTransaction", [{}]),
		).rejects.toMatchObject({
			name: "TransportRpcError",
			code: 4001,
			message: "User rejected the request",
		});
	});

	it("relays a 4100 with its not-connected marker, and tells it apart from other 4100s (WK-34)", async () => {
		const refusals = [
			new TransportRpcError(RPC_ERRORS.UNAUTHORIZED, "not connected", {
				reason: NOT_CONNECTED_REASON,
			}),
			new TransportRpcError(RPC_ERRORS.UNAUTHORIZED, "self-call refused"),
			new TransportRpcError(RPC_ERRORS.UNAUTHORIZED, "session ended", {
				reason: "idle",
			}),
		];
		const { client, connect } = setup({
			onRequest: async () => {
				throw refusals.shift();
			},
		});
		await connect();
		const errors: unknown[] = [];
		for (let i = 0; i < 3; i++) {
			errors.push(
				await client
					.request("eth_sendTransaction", [{}])
					.catch((error: unknown) => error),
			);
		}
		expect(errors).toMatchObject([
			{ code: 4100 },
			{ code: 4100 },
			{ code: 4100 },
		]);
		expect(errors.map(isNotConnectedError)).toEqual([true, false, false]);
	});

	it("does not take a 4900 or a non-RPC error for a not-connected refusal", () => {
		expect(
			isNotConnectedError(
				new TransportRpcError(RPC_ERRORS.DISCONNECTED, "gone", {
					reason: NOT_CONNECTED_REASON,
				}),
			),
		).toBe(false);
		expect(
			isNotConnectedError(
				Object.assign(new Error("x"), {
					code: 4100,
					data: { reason: NOT_CONNECTED_REASON },
				}),
			),
		).toBe(false);
		expect(isNotConnectedError(null)).toBe(false);
	});

	it("maps unexpected handler failures to internal errors", async () => {
		const { client, connect } = setup({
			onRequest: async () => {
				throw new Error("boom");
			},
		});
		await connect();
		await expect(client.request("eth_chainId")).rejects.toMatchObject({
			code: RPC_ERRORS.INTERNAL,
		});
	});

	it("throws NOT_CONNECTED before connect", async () => {
		const { client } = setup();
		await expect(client.request("eth_chainId")).rejects.toMatchObject({
			code: "NOT_CONNECTED",
		});
	});
});

describe("events", () => {
	it("delivers wallet events to subscribed handlers", async () => {
		const { client, host, connect } = setup();
		await connect();
		const seen: unknown[] = [];
		client.on("accountsChanged", (data) => seen.push(data));
		host.sendEvent("accountsChanged", ["0xabc"]);
		await flush();
		expect(seen).toEqual([["0xabc"]]);
	});
});

describe("hostile messages", () => {
	it("host ignores rpc from a non-pinned origin/window", async () => {
		const { pair, client, host, connect } = setup({
			onRequest: async () => "should-not-leak",
		});
		await connect();

		// attacker window injects a valid-looking rpc from a different origin
		const attacker = new FakeWindow("https://evil.example.com");
		pair.popupWindow.receive(
			{
				giano: PROTOCOL_VERSION,
				id: "01ATTACKERMSG0000000000000",
				type: "rpc",
				payload: { method: "eth_accounts" },
			},
			attacker,
		);
		await flush();

		// and a spoofed handshake cannot re-pin the origin
		pair.popupWindow.receive(
			{
				giano: PROTOCOL_VERSION,
				id: "01ATTACKERMSG0000000000001",
				type: "handshake",
				payload: { sdkVersion: "x", capabilities: [] },
			},
			attacker,
		);
		await flush();
		expect(host.dappOrigin).toBe(DAPP);
		expect(client.isConnected).toBe(true);
	});

	it("client drops responses that do not come from the wallet origin", async () => {
		const { pair, client, connect } = setup({
			onRequest: () => new Promise(() => {}),
		});
		await connect();
		const request = client.request("eth_chainId");

		// spoofed response from wrong origin — listener receives origin=evil
		const evil = new FakeWindow("https://evil.example.com");
		for (const listener of [...pair.dappWindow.listeners]) {
			listener({
				data: {
					giano: PROTOCOL_VERSION,
					id: "x".repeat(26),
					type: "rpc:response",
					payload: { result: "spoofed" },
				},
				origin: evil.origin,
				source: evil,
			});
		}
		await expect(request).rejects.toMatchObject({ code: "REQUEST_TIMEOUT" });
	});

	it("drops malformed envelopes", async () => {
		const { pair, host, connect } = setup();
		await connect();
		pair.popupWindow.receive({ garbage: true }, pair.dappWindow);
		pair.popupWindow.receive(
			{ giano: 999, id: "short", type: "rpc" },
			pair.dappWindow,
		);
		await flush();
		expect(host.dappOrigin).toBe(DAPP); // still healthy
	});

	it("host ignores a handshake from an allowlisted origin that is not its opener", async () => {
		const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
		const connected: number[] = [];
		const { pair, client, host } = setup({
			onConnected: (context) => connected.push(context.chainId),
		});
		host.start();

		// Another window of the SAME allowlisted origin (a second tab holding a reference to the
		// popup) sends a well-formed handshake before the real opener does.
		const replies: unknown[] = [];
		const otherTab = Object.assign(new FakeWindow(DAPP), {
			postMessage: (data: unknown) => replies.push(data),
		});
		pair.popupWindow.receive(
			{
				giano: PROTOCOL_VERSION,
				id: "01NOTOPENERMSG000000000000",
				type: "handshake",
				payload: { sdkVersion: "x", capabilities: [], chainId: 31337 },
			},
			otherTab,
		);
		await flush();
		expect(host.dappOrigin).toBeNull();
		expect(host.chainId).toBeNull();
		expect(connected).toEqual([]);
		expect(replies).toEqual([]); // neither an ack nor a nack
		expect(warn).toHaveBeenCalledTimes(1);

		// The session was not taken: the real opener still completes its handshake.
		const ready = client.connect();
		pair.dappWindowHandle.postMessage(
			{
				giano: PROTOCOL_VERSION,
				id: "01READYAGAINMSG00000000000",
				type: "ready",
			},
			"*",
		);
		await ready;
		expect(host.dappOrigin).toBe(DAPP);
		expect(connected).toEqual([31337]);
		await expect(client.request("eth_chainId")).resolves.toBe(
			"handled:eth_chainId",
		);
		warn.mockRestore();
	});

	it("host accepts no handshake when the wallet has no opener", async () => {
		const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
		const pair = createWindowPair(DAPP, WALLET);
		const host = new TransportHost({
			allowedOrigins: [DAPP],
			servedChainIds: [31337],
			onRequest: async () => "should-not-leak",
			hostWindow: { ...pair.hostWindow, opener: null } as unknown as Window,
		});
		expect(() => host.start()).not.toThrow();

		const replies: unknown[] = [];
		const dapp = Object.assign(new FakeWindow(DAPP), {
			postMessage: (data: unknown) => replies.push(data),
		});
		pair.popupWindow.receive(
			{
				giano: PROTOCOL_VERSION,
				id: "01NOOPENERMSG0000000000000",
				type: "handshake",
				payload: { sdkVersion: "x", capabilities: [], chainId: 31337 },
			},
			dapp,
		);
		await flush();
		expect(host.dappOrigin).toBeNull();
		expect(replies).toEqual([]);
		warn.mockRestore();
	});

	it("a framed host serves nothing", async () => {
		const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
		const pair = createWindowPair(DAPP, WALLET);
		const announced: unknown[] = [];
		pair.dappWindow.addEventListener("message", (event) =>
			announced.push(event.data),
		);
		const connected: number[] = [];
		const host = new TransportHost({
			allowedOrigins: [DAPP],
			servedChainIds: [31337],
			onRequest: async () => "should-not-leak",
			onConnected: (context) => connected.push(context.chainId),
			// `top` is another window: the wallet document is inside a frame.
			hostWindow: {
				...pair.hostWindow,
				top: new FakeWindow(DAPP),
			} as unknown as Window,
		});
		expect(() => host.start()).not.toThrow();
		expect(warn).toHaveBeenCalledTimes(1);
		expect(pair.popupWindow.listeners.size).toBe(0);

		// Even its own opener gets no ready announcement and no answer to a handshake.
		pair.popupHandle.postMessage(
			{
				giano: PROTOCOL_VERSION,
				id: "01FRAMEDHOSTMSG00000000000",
				type: "handshake",
				payload: { sdkVersion: "x", capabilities: [], chainId: 31337 },
			},
			WALLET,
		);
		await flush();
		expect(announced).toEqual([]);
		expect(host.dappOrigin).toBeNull();
		expect(connected).toEqual([]);
		warn.mockRestore();
	});

	it("a top-level host whose top is itself starts normally", async () => {
		const pair = createWindowPair(DAPP, WALLET);
		const hostWindow: Record<string, unknown> = { ...pair.hostWindow };
		hostWindow.top = hostWindow;
		const host = new TransportHost({
			allowedOrigins: [DAPP],
			servedChainIds: [31337],
			onRequest: async () => null,
			hostWindow: hostWindow as unknown as Window,
		});
		host.start();
		expect(pair.popupWindow.listeners.size).toBe(1);
	});
});

describe("teardown", () => {
	it("client disconnect notifies the host", async () => {
		let closed = false;
		const pairSetup = setup({
			onClosed: () => {
				closed = true;
			},
		});
		await pairSetup.connect();
		pairSetup.client.disconnect();
		await flush();
		expect(closed).toBe(true);
		expect(pairSetup.client.isConnected).toBe(false);
	});

	it("pending requests reject when the popup closes", async () => {
		const { pair, client, connect } = setup({
			onRequest: () => new Promise(() => {}),
		});
		await connect();
		const request = client.request("eth_sendTransaction", [{}]);
		pair.popupHandle.close();
		// popup close watcher polls every 400ms; attach the rejection handler immediately
		// (a detached sleep here used to surface as an unhandled rejection)
		await expect(request).rejects.toMatchObject({ code: "POPUP_CLOSED" });
	});
});

describe("request timeouts (QA-1 bug 7)", () => {
	it("a request with timeoutMs null outlives the client's request timeout", async () => {
		let answer: ((value: unknown) => void) | undefined;
		const { client, connect } = setup({
			onRequest: () =>
				new Promise((resolve) => {
					answer = resolve;
				}),
		});
		await connect();
		const request = client.request("giano_openWalletManagement", undefined, {
			timeoutMs: null,
		});
		// Past the client's 1 s request timeout.
		await new Promise((resolve) => setTimeout(resolve, 1_200));
		answer?.(null);
		await expect(request).resolves.toBeNull();
	});

	it("other requests still time out", async () => {
		const { client, connect } = setup({
			onRequest: () => new Promise(() => {}),
		});
		await connect();
		await expect(client.request("eth_chainId")).rejects.toMatchObject({
			code: "REQUEST_TIMEOUT",
		});
	});
});

describe("an announced error (QA-1 refusal screen)", () => {
	const refusal = {
		code: RPC_ERRORS.UNAUTHORIZED,
		message: "not an owner",
		data: { reason: NOT_AN_OWNER_REASON },
	};

	it("settles with the announced error when the user closes the popup", async () => {
		const { pair, client, connect } = setup({
			onRequest: (_method, _params, context) => {
				context.announceError?.(refusal);
				return new Promise(() => {});
			},
		});
		await connect();
		const request = client.request("eth_requestAccounts");
		await flush();
		pair.popupHandle.close();
		await expect(request).rejects.toMatchObject({
			code: RPC_ERRORS.UNAUTHORIZED,
			data: { reason: NOT_AN_OWNER_REASON },
		});
	});

	it("settles with the announced error when the request times out", async () => {
		const { client, connect } = setup({
			onRequest: (_method, _params, context) => {
				context.announceError?.(refusal);
				return new Promise(() => {});
			},
		});
		await connect();
		await expect(client.request("eth_requestAccounts")).rejects.toMatchObject({
			code: RPC_ERRORS.UNAUTHORIZED,
			data: { reason: NOT_AN_OWNER_REASON },
		});
	});

	it("keeps POPUP_CLOSED for a request nothing was announced for", async () => {
		const { pair, client, connect } = setup({
			onRequest: () => new Promise(() => {}),
		});
		await connect();
		const request = client.request("eth_requestAccounts");
		await flush();
		pair.popupHandle.close();
		await expect(request).rejects.toMatchObject({ code: "POPUP_CLOSED" });
	});

	it("does not hand the announcement to event listeners", async () => {
		const { client, connect } = setup({
			onRequest: (_method, _params, context) => {
				context.announceError?.(refusal);
				return Promise.resolve("done");
			},
		});
		await connect();
		const seen: string[] = [];
		client.on(PENDING_ERROR_EVENT, () => seen.push("event"));
		await expect(client.request("eth_requestAccounts")).resolves.toBe("done");
		expect(seen).toEqual([]);
	});
});
