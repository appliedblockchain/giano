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
	type ConnectOffer,
	createRequestStore,
	type PendingRequest,
	SCREEN_KINDS,
	toRpcError,
} from "../src/requests";
import type { WalletRuntime } from "../src/runtimes";
import { pendingOf } from "./helpers";

const screen = {
	dappOrigin: "https://app.test",
	chainId: 31337,
	chainName: "Devnet",
	runtime: {} as WalletRuntime,
};

/** A connect, as the host gives it to the store. */
const connect = (
	offer: ConnectOffer = { primary: "default", alternative: "held-passkey" },
) => ({
	kind: "connect" as const,
	method: "eth_requestAccounts",
	offer,
	...screen,
});

/** A transaction of one call. */
const transaction = () => ({
	kind: "transaction" as const,
	method: "eth_sendTransaction",
	params: [{ to: TO }],
	calls: [{ to: TO, value: "0x0", data: "0x" }] as const,
	...screen,
});

const TO = "0x1111111111111111111111111111111111111111" as const;

/** The actions a pending request has: its function-valued fields. */
const actionsOf = (pending: PendingRequest | null) =>
	Object.entries(pending ?? {})
		.filter(([, value]) => typeof value === "function")
		.map(([name]) => name)
		.sort();

describe("the single-slot consent queue (WK-10)", () => {
	it("gives a connect its alternative, and says which button was pressed", async () => {
		const store = createRequestStore();
		const plain = store.requestConsent(connect());
		expect(pendingOf(store, "connect").approveAlternative).toBeDefined();
		pendingOf(store).approve();
		await expect(plain).resolves.toBe("primary");

		const choice = store.requestConsent(
			connect({ primary: "held-passkey", alternative: "new-wallet" }),
		);
		pendingOf(store, "connect").approveAlternative?.();
		await expect(choice).resolves.toBe("alternative");
		expect(store.current).toBeNull();
	});

	it("offers a new account only for a connect with a session and account selection", async () => {
		const store = createRequestStore();
		const selection = {
			account: null,
			differentAccount: false,
			prompt: null,
			lead: null,
		};
		const without = store.requestConsent(
			connect({ primary: "session", alternative: "other-passkey" }),
		);
		expect(pendingOf(store, "connect").approveNewAccount).toBeUndefined();
		pendingOf(store).approve();
		await without;

		const signedOut = store.requestConsent(
			connect({ primary: "default", alternative: "held-passkey", selection }),
		);
		expect(pendingOf(store, "connect").approveNewAccount).toBeUndefined();
		pendingOf(store).approve();
		await signedOut;

		const offered = store.requestConsent(
			connect({ primary: "session", alternative: "other-passkey", selection }),
		);
		pendingOf(store, "connect").approveNewAccount?.();
		await expect(offered).resolves.toBe("new-account");
	});

	it("gives each kind the actions it has, and no other (design D7)", async () => {
		const store = createRequestStore();
		const notice = { reason: "not-an-owner-on-chain", message: "no" } as const;
		const created = {
			walletAddress: TO,
			credentialId: "c",
			credential: null,
			rename: async () => true,
		};
		const mismatch = {
			expected: TO,
			account: { address: TO, credential: null },
		};
		const cases = [
			[connect(), ["approve", "approveAlternative", "reject"]],
			[
				{ kind: "account-mismatch", method: "m", notice: mismatch, ...screen },
				["approve", "approveAlternative", "reject"],
			],
			[transaction(), ["approve", "reject", "sessionEnded"]],
			[
				{ kind: "sign", method: "personal_sign", params: ["0x"], ...screen },
				["approve", "reject"],
			],
			[
				{
					kind: "invite",
					method: "giano_inviteMember",
					label: "Ana",
					...screen,
				},
				["approve", "reject"],
			],
			[{ kind: "refusal", method: "m", notice, ...screen }, ["close"]],
			[{ kind: "created", method: "m", notice: created, ...screen }, ["close"]],
			[{ kind: "manage", method: "m", ...screen }, ["close"]],
			[{ kind: "pending-members", method: "m", ...screen }, ["close"]],
		] as const;
		// Every kind is covered.
		expect(cases.map(([input]) => input.kind).sort()).toEqual(
			[...SCREEN_KINDS].sort(),
		);
		for (const [input, actions] of cases) {
			const consent = store.requestConsent(input);
			// `rename` is the created notice's own, not an action of the request.
			expect(actionsOf(store.current), input.kind).toEqual([...actions]);
			const pending = store.current;
			if (pending && "close" in pending) pending.close();
			else pendingOf(store).approve();
			await expect(consent, input.kind).resolves.toBe("primary");
			expect(store.current).toBeNull();
		}
	});

	it("exposes the pending request as subscribable state and resolves on approve", async () => {
		const store = createRequestStore();
		const seen: (PendingRequest | null)[] = [];
		store.subscribe((pending) => seen.push(pending));

		const consent = store.requestConsent(connect());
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
		const single = [{ to: TO }];
		const sent = store.requestConsent({
			...transaction(),
			params: single,
		});
		expect(pendingOf(store, "transaction").params).toBe(single);
		expect(pendingOf(store, "transaction").calls).toEqual([
			{ to: TO, value: "0x0", data: "0x" },
		]);
		pendingOf(store).approve();
		await sent;

		const calls = [
			{ to: TO, value: "0x0", data: "0x095ea7b3" },
			{ to: TO, value: "0x5", data: "0x" },
		] as const;
		const batch = [{ version: "2.0.0", chainId: "0x7a69", calls }];
		const batched = store.requestConsent({
			...transaction(),
			method: "wallet_sendCalls",
			params: batch,
			calls,
		});
		expect(pendingOf(store, "transaction").params).toBe(batch);
		expect(pendingOf(store, "transaction").calls).toEqual(calls);
		pendingOf(store).approve();
		await batched;

		// Other kinds carry none.
		const connected = store.requestConsent(connect());
		expect(store.current).not.toHaveProperty("calls");
		expect(store.current).not.toHaveProperty("params");
		pendingOf(store).approve();
		await connected;
	});

	it("maps a rejection to EIP-1193 4001 (WK-09)", async () => {
		const store = createRequestStore();
		const consent = store.requestConsent(connect());
		pendingOf(store).reject();
		await expect(consent).rejects.toMatchObject({
			code: RPC_ERRORS.USER_REJECTED,
		});
	});

	it("answers a request whose session ended with 4100, not 4001 (G5)", async () => {
		const store = createRequestStore();
		const consent = store.requestConsent(transaction());
		pendingOf(store, "transaction").sessionEnded();
		await expect(consent).rejects.toMatchObject({
			code: RPC_ERRORS.UNAUTHORIZED,
		});
		expect(store.current).toBeNull();
	});

	it("refuses a second request while one is pending, rather than queueing silently", async () => {
		const store = createRequestStore();
		const first = store.requestConsent(connect());
		await expect(store.requestConsent(transaction())).rejects.toMatchObject({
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
