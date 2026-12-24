import {
	GianoAddressMismatchError,
	GianoChainMismatchError,
	GianoNotConnectedError,
	SEND_CALLS_ERRORS,
	SendCallsRequestError,
	SessionEndedError,
} from "@appliedblockchain/giano-wallet-core";
import {
	RPC_ERRORS,
	TransportRpcError,
} from "@appliedblockchain/giano-wallet-transport";
import { describe, expect, it } from "vitest";
import {
	createRequestStore,
	type PendingRequest,
	toRpcError,
} from "../src/requests";
import type { WalletRuntime } from "../src/runtimes";
import { pendingOf } from "./helpers";

const input = (
	overrides: Partial<Omit<PendingRequest, "approve" | "reject">> = {},
) => ({
	kind: "connect" as const,
	method: "eth_requestAccounts",
	params: undefined,
	dappOrigin: "https://app.test",
	chainId: 31337,
	chainName: "Devnet",
	runtime: {} as WalletRuntime,
	...overrides,
});

describe("the single-slot consent queue (WK-10)", () => {
	it("offers a second button only for a connect with an alternative, and says which was pressed", async () => {
		const store = createRequestStore();
		const plain = store.requestConsent(input());
		expect(store.current?.approveAlternative).toBeUndefined();
		pendingOf(store).approve();
		await expect(plain).resolves.toBe("primary");

		const session = store.requestConsent(
			input({ connect: { primary: "session", alternative: "other-passkey" } }),
		);
		expect(store.current?.approveAlternative).toBeDefined();
		pendingOf(store).approve();
		await expect(session).resolves.toBe("primary");

		const choice = store.requestConsent(
			input({
				connect: { primary: "held-passkey", alternative: "new-wallet" },
			}),
		);
		pendingOf(store).approveAlternative?.();
		await expect(choice).resolves.toBe("alternative");
		expect(store.current).toBeNull();
	});

	it("exposes the pending request as subscribable state and resolves on approve", async () => {
		const store = createRequestStore();
		const seen: (PendingRequest | null)[] = [];
		store.subscribe((pending) => seen.push(pending));

		const consent = store.requestConsent(input());
		expect(store.current?.kind).toBe("connect");
		expect(store.current?.chainName).toBe("Devnet");

		pendingOf(store).approve();
		await expect(consent).resolves.toBe("primary");
		expect(store.current).toBeNull();
		expect(seen).toEqual([
			null,
			expect.objectContaining({ kind: "connect" }),
			null,
		]);
	});

	it("carries the calls of a transaction request, and leaves params as the application sent them", async () => {
		const store = createRequestStore();
		const single = [{ to: "0x1111111111111111111111111111111111111111" }];
		const sent = store.requestConsent(
			input({
				kind: "transaction",
				method: "eth_sendTransaction",
				params: single,
				calls: [
					{ to: single[0].to as `0x${string}`, value: "0x0", data: "0x" },
				],
			}),
		);
		expect(store.current?.params).toBe(single);
		expect(store.current?.calls).toEqual([
			{ to: single[0].to, value: "0x0", data: "0x" },
		]);
		pendingOf(store).approve();
		await sent;

		const calls = [
			{ to: single[0].to as `0x${string}`, value: "0x0", data: "0x095ea7b3" },
			{ to: single[0].to as `0x${string}`, value: "0x5", data: "0x" },
		] as const;
		const batch = [{ version: "2.0.0", chainId: "0x7a69", calls }];
		const batched = store.requestConsent(
			input({
				kind: "transaction",
				method: "wallet_sendCalls",
				params: batch,
				calls,
			}),
		);
		expect(store.current?.params).toBe(batch);
		expect(store.current?.calls).toEqual(calls);
		pendingOf(store).approve();
		await batched;

		// Other kinds carry none.
		const connect = store.requestConsent(input());
		expect(store.current?.calls).toBeUndefined();
		pendingOf(store).approve();
		await connect;
	});

	it("maps a rejection to EIP-1193 4001 (WK-09)", async () => {
		const store = createRequestStore();
		const consent = store.requestConsent(input());
		pendingOf(store).reject();
		await expect(consent).rejects.toMatchObject({
			code: RPC_ERRORS.USER_REJECTED,
		});
	});

	it("answers a request whose session ended with 4100, not 4001 (G5)", async () => {
		const store = createRequestStore();
		const consent = store.requestConsent(input({ kind: "transaction" }));
		pendingOf(store).sessionEnded();
		await expect(consent).rejects.toMatchObject({
			code: RPC_ERRORS.UNAUTHORIZED,
		});
		expect(store.current).toBeNull();
	});

	it("refuses a second request while one is pending, rather than queueing silently", async () => {
		const store = createRequestStore();
		const first = store.requestConsent(input());
		await expect(
			store.requestConsent(
				input({ method: "eth_sendTransaction", kind: "transaction" }),
			),
		).rejects.toMatchObject({
			code: RPC_ERRORS.INTERNAL,
		});
		pendingOf(store).approve();
		await first;
	});
});

describe("toRpcError", () => {
	it("maps a refused session to 4100 Unauthorized, never 4001 (G5)", () => {
		// as viem wraps what a paymaster hook threw
		const wrapped = new Error("prepare failed", {
			cause: new Error("hook failed", { cause: new SessionEndedError() }),
		});
		expect(toRpcError(wrapped).code).toBe(RPC_ERRORS.UNAUTHORIZED);
		// as viem reports the bundler relay's 401: a status and the URL it came from
		const relay = "https://wallet.test/api/v1/bundler/31337";
		const isWalletApiUrl = (url: string) =>
			url.startsWith("https://wallet.test/api/");
		const http401 = Object.assign(new Error("HTTP request failed"), {
			status: 401,
			url: relay,
		});
		expect(
			toRpcError(new Error("send failed", { cause: http401 }), isWalletApiUrl)
				.code,
		).toBe(RPC_ERRORS.UNAUTHORIZED);
		const http503 = Object.assign(new Error("HTTP request failed"), {
			status: 503,
			url: relay,
		});
		expect(toRpcError(http503, isWalletApiUrl).code).toBe(RPC_ERRORS.INTERNAL);
	});

	it("leaves another service's 401 as that service's error, not the end of the session (G5)", () => {
		// a bundler dialled directly, refusing a missing API key
		const http401 = Object.assign(new Error("HTTP request failed"), {
			status: 401,
			url: "https://bundler.example/rpc?apikey=",
		});
		const isWalletApiUrl = (url: string) =>
			url.startsWith("https://wallet.test/api/");
		expect(toRpcError(http401, isWalletApiUrl).code).toBe(RPC_ERRORS.INTERNAL);
		// and without a way to tell, a bare 401 is not taken as the session's end either
		expect(
			toRpcError(Object.assign(new Error("x"), { status: 401 })).code,
		).toBe(RPC_ERRORS.INTERNAL);
	});

	it("answers a refused wallet_sendCalls request with its own EIP-5792 code", () => {
		const error = toRpcError(
			new SendCallsRequestError(
				SEND_CALLS_ERRORS.UNSUPPORTED_CHAIN,
				"wallet_sendCalls: this wallet session is bound to chain 31337, not 1",
			),
		);
		expect(error).toBeInstanceOf(TransportRpcError);
		expect(error).toMatchObject({
			code: 5710,
			message: expect.stringContaining("chain 31337"),
		});
	});

	it("passes a TransportRpcError through", () => {
		const error = new TransportRpcError(RPC_ERRORS.UNSUPPORTED_METHOD, "nope");
		expect(toRpcError(error)).toBe(error);
	});

	it("maps a WebAuthn abort to 4001", () => {
		const abort = Object.assign(
			new Error("The operation either timed out or was not allowed"),
			{ name: "NotAllowedError" },
		);
		expect(toRpcError(abort).code).toBe(RPC_ERRORS.USER_REJECTED);
	});

	it("does not read a lost session off an error's message: only the typed error is 4900", () => {
		expect(toRpcError(new Error("Giano not connected")).code).toBe(
			RPC_ERRORS.INTERNAL,
		);
	});

	it("maps the provider's typed not-connected error to 4900, whatever its message", () => {
		const typed = toRpcError(new GianoNotConnectedError());
		expect(typed.code).toBe(RPC_ERRORS.DISCONNECTED);
		expect(typed.message).toBe("Wallet session expired — reconnect");
		expect(toRpcError(new GianoNotConnectedError("no account")).code).toBe(
			RPC_ERRORS.DISCONNECTED,
		);
		// The same error from another copy of wallet-core: recognised by its name.
		const foreign = Object.assign(new Error("no account"), {
			name: "GianoNotConnectedError",
		});
		expect(toRpcError(foreign).code).toBe(RPC_ERRORS.DISCONNECTED);
	});

	it("keeps an address or chain mismatch an internal error with its message", () => {
		const address = toRpcError(new GianoAddressMismatchError());
		expect(address.code).toBe(RPC_ERRORS.INTERNAL);
		expect(address.message).toBe("Address mismatch");
		const chain = toRpcError(new GianoChainMismatchError());
		expect(chain.code).toBe(RPC_ERRORS.INTERNAL);
		expect(chain.message).toBe("Chain mismatch");
	});

	it("does not read another error's 4900 code as a lost session", () => {
		const other = Object.assign(new Error("the node went away"), {
			code: 4900,
		});
		expect(toRpcError(other).code).toBe(RPC_ERRORS.INTERNAL);
	});

	it("maps everything else to an internal error", () => {
		expect(toRpcError(new Error("boom")).code).toBe(RPC_ERRORS.INTERNAL);
	});
});
