import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import {
	GianoAccountOwnerError,
	MAX_BATCH_CALLS,
} from "@appliedblockchain/giano-wallet-core";
import {
	isNotConnectedError,
	NOT_AN_OWNER_REASON,
	NOT_CONNECTED_REASON,
	RPC_ERRORS,
} from "@appliedblockchain/giano-wallet-transport";
import { type Address, encodeFunctionData, type Hex } from "viem";
import { afterEach, describe, expect, it, type Mock, vi } from "vitest";
import { createConnectionGrants } from "../src/grants";
import {
	createHostRequestHandler,
	type HostInvites,
	PREPARE_LIMIT_REASON,
} from "../src/host";
import { createPrepareThrottle, PREPARE_LIMIT } from "../src/prepare-throttle";
import { createRequestStore } from "../src/requests";
import type { WalletRuntime, WalletRuntimes } from "../src/runtimes";
import { pendingOf } from "./helpers";

const ACCOUNT: Address = "0x1111111111111111111111111111111111111111";
const DAPP_CONTRACT: Address = "0x2222222222222222222222222222222222222222";
const ADD_OWNER: Hex = encodeFunctionData({
	abi: gianoSmartWalletAbi,
	functionName: "addOwnerAddress",
	args: ["0x3333333333333333333333333333333333333333"],
});

const execute = (target: Address, data: Hex = "0x"): Hex =>
	encodeFunctionData({
		abi: gianoSmartWalletAbi,
		functionName: "execute",
		args: [target, 0n, data],
	});

const executeBatch = (calls: { target: Address; data: Hex }[]): Hex =>
	encodeFunctionData({
		abi: gianoSmartWalletAbi,
		functionName: "executeBatch",
		args: [calls.map((call) => ({ ...call, value: 0n }))],
	});

/** A user operation whose callData only calls a dApp contract. */
const dappUserOp = () => ({
	sender: ACCOUNT,
	callData: execute(DAPP_CONTRACT),
});

type FakeOptions = {
	account?: boolean;
	restore?: boolean;
	connectResult?: unknown;
	/** Thrown by eth_requestAccounts instead of answering, as a failed sign-in would. */
	connectError?: Error;
	/** The wallet-api session this device holds; none by default. */
	session?: string | null;
	/** The chain's fee estimate (20 gwei by default); an Error fails every fee read. */
	networkFee?: bigint | Error;
	/** The latest block's gas limit (30,000,000 by default); an Error fails the block read. */
	blockGasLimit?: bigint | Error;
};

const GWEI = 1_000_000_000n;

/** A user operation's calls that only call a dApp contract, as eth_prepareUserOperation takes them. */
const DAPP_CALL = [[{ to: DAPP_CONTRACT, data: "0x" }]];

function fakeRuntime(
	chainId: number,
	{
		account = true,
		restore = true,
		connectResult = ["0xabc"],
		connectError,
		session = null,
		networkFee = 20n * GWEI,
		blockGasLimit = 30_000_000n,
	}: FakeOptions = {},
) {
	let accountAddress: Address | null = account ? ACCOUNT : null;
	const calls: { method: string; params?: unknown }[] = [];
	/** Every connect choice the host set on the injection, in order. */
	const connectChoices: (string | null)[] = [];
	const listeners = new Map<string, ((data: unknown) => void)[]>();
	/** Fires a provider event, as the real provider does on connect or sign-in. */
	const emit = (event: string, data: unknown) => {
		for (const listener of listeners.get(event) ?? []) listener(data);
	};
	const publicClient = {
		estimateFeesPerGas: vi.fn(async () => {
			if (networkFee instanceof Error) throw networkFee;
			return { maxFeePerGas: networkFee, maxPriorityFeePerGas: GWEI };
		}),
		getGasPrice: vi.fn(async () => {
			if (networkFee instanceof Error) throw networkFee;
			return networkFee;
		}),
		getBlock: vi.fn(async () => {
			if (blockGasLimit instanceof Error) throw blockGasLimit;
			return { gasLimit: blockGasLimit };
		}),
	};
	const runtime = {
		chainId,
		chainName: `Chain ${chainId}`,
		publicClient,
		injection: {
			getSessionToken: () => session,
			setConnectChoice: (choice: string | null) => {
				connectChoices.push(choice);
			},
			isWalletApiUrl: () => false,
		},
		provider: {
			getSmartAccount: () =>
				accountAddress ? { address: accountAddress } : null,
			on: vi.fn((event: string, listener: (data: unknown) => void) => {
				listeners.set(event, [...(listeners.get(event) ?? []), listener]);
			}),
			request: vi.fn(
				async ({ method, params }: { method: string; params?: unknown }) => {
					calls.push({ method, params });
					if (method === "giano_restoreAccount") {
						if (!restore) throw new Error("restore failed");
						accountAddress = ACCOUNT;
						return undefined;
					}
					if (method === "eth_chainId") return `0x${chainId.toString(16)}`;
					if (method === "eth_requestAccounts") {
						if (connectError) throw connectError;
						if (Array.isArray(connectResult) && connectResult.length > 0)
							emit("accountsChanged", connectResult);
						return connectResult;
					}
					return `result:${method}`;
				},
			),
		},
	} as unknown as WalletRuntime;
	/** Changes the account the provider reports, as a revoke or a restore would. */
	const setAccount = (address: Address | null) => {
		accountAddress = address;
	};
	return { runtime, calls, setAccount, emit, connectChoices, publicClient };
}

const DAPP = "https://app.test";

function harness(
	chainId = 31337,
	options: FakeOptions & {
		/** Whether the dApp origin already holds a connection grant (WK-34). */
		connected?: boolean;
		/** wallet-api for giano_inviteMember (openspec member-invites). */
		invites?: HostInvites;
		/** Set when the wallet accepts applications' passkey names (openspec app-passkey-names). */
		appPasskeyBrand?: string;
		/** True when the wallet has a screen for pending members (openspec pending-members-screen). */
		pendingMembers?: boolean;
	} = {},
) {
	const {
		connected = true,
		invites,
		appPasskeyBrand,
		pendingMembers,
		...runtimeOptions
	} = options;
	const { runtime, calls, setAccount, emit, connectChoices, publicClient } =
		fakeRuntime(chainId, runtimeOptions);
	const runtimes: WalletRuntimes = {
		servedChainIds: [chainId],
		runtimeFor: (id) => {
			if (id !== chainId) throw new Error(`does not serve ${id}`);
			return runtime;
		},
		descriptorFor: () => ({ chainId, name: `Chain ${chainId}` }) as never,
	};
	const requests = createRequestStore();
	const grants = createConnectionGrants(null);
	if (connected) grants.grant(DAPP);
	const sendEvent = vi.fn();
	const handler = createHostRequestHandler({
		runtimes,
		requests,
		grants,
		sendEvent,
		invites,
		appPasskeyBrand,
		pendingMembers,
	});
	const context = { dappOrigin: DAPP, chainId };
	return {
		handler,
		requests,
		calls,
		connectChoices,
		context,
		runtime,
		setAccount,
		grants,
		emit,
		sendEvent,
		publicClient,
	};
}

describe("the host request handler (WK-08…WK-12)", () => {
	it("refuses wallet_switchEthereumChain with the typed 4200 error (WK-11, MC-14)", async () => {
		const { handler, context } = harness();
		for (const method of [
			"wallet_switchEthereumChain",
			"wallet_addEthereumChain",
		]) {
			await expect(
				handler(method, [{ chainId: "0x1" }], context),
			).rejects.toMatchObject({ code: RPC_ERRORS.UNSUPPORTED_METHOD });
		}
	});

	it("forwards read methods straight to the provider, with no consent", async () => {
		const { handler, requests, context } = harness();
		const result = await handler("eth_chainId", [], context);
		expect(result).toBe("0x7a69");
		expect(requests.current).toBeNull();
	});

	it("gates eth_requestAccounts behind a connect consent naming the chain (MC-80)", async () => {
		const { handler, requests, context } = harness();
		const call = handler("eth_requestAccounts", [], context);
		expect(requests.current).toMatchObject({
			kind: "connect",
			chainId: 31337,
			chainName: "Chain 31337",
			dappOrigin: "https://app.test",
		});
		pendingOf(requests).approve();
		await expect(call).resolves.toEqual(["0xabc"]);
	});

	describe("how a connect signs in", () => {
		const FLAG = "giano:passkey-on-device";
		afterEach(() => localStorage.removeItem(FLAG));

		/** The connect choice each eth_requestAccounts call carried to the provider. */
		const choicesSent = (calls: { method: string; params?: unknown }[]) =>
			calls
				.filter((call) => call.method === "eth_requestAccounts")
				.map(
					(call) =>
						(call.params as [{ connectChoice: string | null }])[0]
							.connectChoice,
				);

		it("continues a session, and sends no choice", async () => {
			const { handler, requests, context, calls } = harness(31337, {
				session: "tok",
			});
			const call = handler("eth_requestAccounts", [], context);
			expect(requests.current?.connect).toEqual({
				primary: "session",
				alternative: "other-passkey",
			});
			pendingOf(requests).approve();
			await call;
			expect(choicesSent(calls)).toEqual([null]);
		});

		it("under a session, offers another passkey and sends other-passkey when chosen (QA-1 bug 6)", async () => {
			const { handler, requests, context, calls } = harness(31337, {
				session: "tok",
			});
			const call = handler("eth_requestAccounts", [], context);
			expect(requests.current?.approveAlternative).toBeDefined();
			requests.current?.approveAlternative?.();
			await call;
			expect(choicesSent(calls)).toEqual(["other-passkey"]);
		});

		it("under a session, a device holding a passkey sends existing, for when the stored token is no longer valid", async () => {
			localStorage.setItem(FLAG, "1");
			const { handler, requests, context, calls } = harness(31337, {
				session: "tok",
			});
			const call = handler("eth_requestAccounts", [], context);
			expect(requests.current?.connect).toEqual({
				primary: "session",
				alternative: "other-passkey",
			});
			pendingOf(requests).approve();
			await call;
			expect(choicesSent(calls)).toEqual(["existing"]);
		});

		it("on a device known to hold a passkey, signs in with whichever one the browser offers", async () => {
			localStorage.setItem(FLAG, "1");
			const { handler, requests, context, calls } = harness();
			const call = handler("eth_requestAccounts", [], context);
			expect(requests.current?.connect).toEqual({
				primary: "held-passkey",
				alternative: "new-wallet",
			});
			pendingOf(requests).approve();
			await call;
			expect(choicesSent(calls)).toEqual(["existing"]);
		});

		it("on such a device, the alternative creates a new wallet", async () => {
			localStorage.setItem(FLAG, "1");
			const { handler, requests, context, calls } = harness();
			const call = handler("eth_requestAccounts", [], context);
			pendingOf(requests).approveAlternative?.();
			await call;
			expect(choicesSent(calls)).toEqual(["new"]);
		});

		it("on a device that never signed in here, keeps the default and offers a held passkey as the alternative", async () => {
			const { handler, requests, context, calls } = harness();
			const call = handler("eth_requestAccounts", [], context);
			expect(requests.current?.connect).toEqual({
				primary: "default",
				alternative: "held-passkey",
			});
			pendingOf(requests).approveAlternative?.();
			await call;
			expect(choicesSent(calls)).toEqual(["existing"]);
		});

		it("on a device that never signed in here, the primary action creates a new wallet", async () => {
			const { handler, requests, context, calls } = harness();
			const call = handler("eth_requestAccounts", [], context);
			pendingOf(requests).approve();
			await call;
			expect(choicesSent(calls)).toEqual(["new"]);
		});

		it("sends the choice with the connect alone, never as state other requests could read", async () => {
			localStorage.setItem(FLAG, "1");
			const { handler, requests, context, connectChoices } = harness();
			const call = handler("eth_requestAccounts", [], context);
			pendingOf(requests).approve();
			await call;
			expect(connectChoices).toEqual([]);
		});

		it("never lets the application choose: its own params are replaced", async () => {
			const { handler, requests, context, calls } = harness();
			const call = handler(
				"eth_requestAccounts",
				[{ connectChoice: "existing" }],
				context,
			);
			pendingOf(requests).approve();
			await call;
			expect(choicesSent(calls)).toEqual(["new"]);
		});

		it("offers no connect choice on other consent screens", async () => {
			const { handler, requests, context, calls } = harness();
			const call = handler("personal_sign", ["0x68690a", "0xabc"], context);
			await Promise.resolve();
			expect(requests.current?.connect).toBeUndefined();
			pendingOf(requests).approve();
			await call;
			expect(choicesSent(calls)).toEqual([]);
		});
	});

	describe("the name an application gives for its user (openspec app-passkey-names)", () => {
		const FLAG = "giano:passkey-on-device";
		afterEach(() => localStorage.removeItem(FLAG));

		const BRAND = "Portafino";
		const NAMED = [{ passkeyUserName: "maria@example.com" }];
		const FULL = "Portafino · maria@example.com";

		/** Everything the provider got with its one connect: the request, and any second argument. */
		const connectCall = (runtime: WalletRuntime) =>
			vi
				.mocked(runtime.provider.request)
				.mock.calls.find(
					([args]) =>
						(args as { method: string }).method === "eth_requestAccounts",
				);

		it.each([
			// device state, decision, whether the screen shows the name, whether the provider gets it
			["default", "primary", true, true],
			["default", "alternative", true, false],
			["held-passkey", "primary", true, false],
			["held-passkey", "alternative", true, true],
			["session", "primary", false, false],
			["session", "alternative", false, false],
		] as const)(
			"%s, %s: shown %s, passed to the provider %s",
			async (state, decision, shown, passed) => {
				if (state === "held-passkey") localStorage.setItem(FLAG, "1");
				const { handler, requests, context, runtime } = harness(31337, {
					appPasskeyBrand: BRAND,
					session: state === "session" ? "tok" : null,
				});
				const call = handler("eth_requestAccounts", NAMED, context);
				expect(requests.current?.connect?.primary).toBe(state);
				expect(requests.current?.connect?.newPasskeyName).toBe(
					shown ? FULL : undefined,
				);
				if (decision === "primary") pendingOf(requests).approve();
				else pendingOf(requests).approveAlternative?.();
				await call;
				expect(connectCall(runtime)?.slice(1)).toEqual(
					passed ? [{ passkeyName: FULL }] : [],
				);
			},
		);

		it("is ignored when the wallet did not enable it", async () => {
			const { handler, requests, context, runtime } = harness();
			const call = handler("eth_requestAccounts", NAMED, context);
			expect(requests.current?.connect).not.toHaveProperty("newPasskeyName");
			pendingOf(requests).approve();
			await call;
			expect(connectCall(runtime)).toHaveLength(1);
		});

		it.each([
			["no params", undefined],
			["no name", [{}]],
			["121 characters", [{ passkeyUserName: "a".repeat(121) }]],
			["a zero-width space", [{ passkeyUserName: "Ma\u200Bria" }]],
			["not a string", [{ passkeyUserName: ["Maria"] }]],
			["an address", [{ passkeyUserName: ACCOUNT }]],
		])("continues the connect without a name: %s", async (_, params) => {
			const { handler, requests, context, runtime } = harness(31337, {
				appPasskeyBrand: BRAND,
			});
			const call = handler("eth_requestAccounts", params, context);
			expect(requests.current?.connect).not.toHaveProperty("newPasskeyName");
			pendingOf(requests).approve();
			await expect(call).resolves.toEqual(["0xabc"]);
			expect(connectCall(runtime)).toHaveLength(1);
		});

		it("never forwards the application's own params", async () => {
			const { handler, requests, context, runtime } = harness(31337, {
				appPasskeyBrand: BRAND,
			});
			const call = handler(
				"eth_requestAccounts",
				[{ ...NAMED[0], passkeyName: "Other Bank", connectChoice: "existing" }],
				context,
			);
			pendingOf(requests).approve();
			await call;
			expect(connectCall(runtime)).toEqual([
				{ method: "eth_requestAccounts", params: [{ connectChoice: "new" }] },
				{ passkeyName: FULL },
			]);
		});
	});

	it("answers 4001 on rejection without touching the provider (WK-09)", async () => {
		const { handler, requests, calls, context } = harness();
		const call = handler("eth_sendTransaction", [{}], context);
		await Promise.resolve();
		pendingOf(requests).reject();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.USER_REJECTED,
		});
		expect(calls.map((entry) => entry.method)).not.toContain(
			"eth_sendTransaction",
		);
	});

	it("silently restores a lost account before asking consent, with no extra prompt (WK-12)", async () => {
		const { handler, requests, calls, context } = harness(31337, {
			account: false,
		});
		const call = handler("personal_sign", ["0x68690a", "0xabc"], context);
		// wait for the async restore to run before consent appears
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(calls[0]).toMatchObject({ method: "giano_restoreAccount" });
		pendingOf(requests).approve();
		await expect(call).resolves.toBe("result:personal_sign");
	});

	it.each(["eth_signUserOperation", "signed_eth_call"])(
		"restores and asks consent for %s",
		async (method) => {
			const { handler, requests, calls, context } = harness(31337, {
				account: false,
			});
			const params =
				method === "signed_eth_call"
					? [{ to: DAPP_CONTRACT, data: "0x12" }]
					: [dappUserOp()];
			const call = handler(method, params, context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			expect(calls[0]).toMatchObject({ method: "giano_restoreAccount" });
			expect(requests.current).toMatchObject({ kind: "sign", method });
			pendingOf(requests).reject();
			await expect(call).rejects.toMatchObject({
				code: RPC_ERRORS.USER_REJECTED,
			});
			expect(calls.map((entry) => entry.method)).not.toContain(method);
		},
	);

	it.each(["eth_prepareUserOperation", "eth_sendSignedUserOperation"])(
		"restores the account for %s without asking for another signature",
		async (method) => {
			const { handler, requests, calls, context } = harness(31337, {
				account: false,
			});
			const params =
				method === "eth_prepareUserOperation"
					? [[{ to: DAPP_CONTRACT, data: "0x" }]]
					: [dappUserOp()];
			await expect(handler(method, params, context)).resolves.toBe(
				`result:${method}`,
			);
			expect(calls.map((entry) => entry.method)).toEqual([
				"giano_restoreAccount",
				method,
			]);
			expect(requests.current).toBeNull();
		},
	);

	describe("self-calls from the application", () => {
		it.each([
			[
				"eth_sendTransaction to the account",
				"eth_sendTransaction",
				[{ to: ACCOUNT, data: ADD_OWNER }],
			],
			[
				"eth_sendTransaction to the account in another letter case",
				"eth_sendTransaction",
				[{ to: `0x${ACCOUNT.slice(2).toUpperCase()}`, data: ADD_OWNER }],
			],
			[
				"eth_prepareUserOperation with a self-call",
				"eth_prepareUserOperation",
				[[{ to: ACCOUNT, data: ADD_OWNER }]],
			],
			[
				"eth_prepareUserOperation with a self-call viem would encode",
				"eth_prepareUserOperation",
				[
					[
						{
							to: ACCOUNT,
							abi: gianoSmartWalletAbi,
							functionName: "addOwnerAddress",
							args: [DAPP_CONTRACT],
						},
					],
				],
			],
			[
				"eth_prepareUserOperation with a self-call in options.calls",
				"eth_prepareUserOperation",
				[[], { calls: [{ to: ACCOUNT, data: ADD_OWNER }] }],
			],
			[
				"eth_prepareUserOperation with self-call callData in options",
				"eth_prepareUserOperation",
				[[], { callData: execute(ACCOUNT, ADD_OWNER) }],
			],
			[
				"eth_signUserOperation with execute to the account",
				"eth_signUserOperation",
				[{ sender: ACCOUNT, callData: execute(ACCOUNT, ADD_OWNER) }],
			],
			[
				"eth_signUserOperation with a self-call inside executeBatch",
				"eth_signUserOperation",
				[
					{
						sender: ACCOUNT,
						callData: executeBatch([
							{ target: DAPP_CONTRACT, data: "0x" },
							{ target: ACCOUNT, data: ADD_OWNER },
						]),
					},
				],
			],
			[
				"eth_sendSignedUserOperation with execute to the account",
				"eth_sendSignedUserOperation",
				[{ sender: ACCOUNT, callData: execute(ACCOUNT, ADD_OWNER) }],
			],
		])(
			"refuses %s with 4100, before consent or the provider",
			async (_name, method, params) => {
				const { handler, requests, calls, context } = harness();
				await expect(handler(method, params, context)).rejects.toMatchObject({
					code: RPC_ERRORS.UNAUTHORIZED,
					message: expect.stringContaining("giano_openWalletManagement"),
				});
				expect(requests.current).toBeNull();
				expect(calls.map((entry) => entry.method)).not.toContain(method);
			},
		);

		it("refuses a self-call after restoring a lost account", async () => {
			const { handler, requests, calls, context } = harness(31337, {
				account: false,
			});
			await expect(
				handler(
					"eth_sendTransaction",
					[{ to: ACCOUNT, data: ADD_OWNER }],
					context,
				),
			).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
			expect(calls.map((entry) => entry.method)).toEqual([
				"giano_restoreAccount",
			]);
			expect(requests.current).toBeNull();
		});

		it.each([
			["eth_signUserOperation", [{ sender: ACCOUNT, callData: ADD_OWNER }]],
			["eth_signUserOperation", [{ sender: ACCOUNT }]],
			[
				"eth_signUserOperation",
				[
					{
						sender: ACCOUNT,
						callData: encodeFunctionData({
							abi: gianoSmartWalletAbi,
							functionName: "executeWithoutChainIdValidation",
							args: [[ADD_OWNER]],
						}),
					},
				],
			],
			["eth_prepareUserOperation", [[], { callData: ADD_OWNER }]],
		])(
			"refuses %s whose callData is not execute or executeBatch",
			async (method, params) => {
				const { handler, requests, calls, context } = harness();
				await expect(handler(method, params, context)).rejects.toMatchObject({
					code: RPC_ERRORS.UNAUTHORIZED,
				});
				expect(requests.current).toBeNull();
				expect(calls.map((entry) => entry.method)).not.toContain(method);
			},
		);

		it.each([
			[
				"params as a Set",
				"eth_sendTransaction",
				new Set([{ to: ACCOUNT, data: ADD_OWNER }]),
			],
			[
				"params as an object",
				"eth_sendTransaction",
				{ 0: { to: ACCOUNT, data: ADD_OWNER } },
			],
			["no params", "eth_sendTransaction", undefined],
			[
				"`to` as a String object",
				"eth_sendTransaction",
				[{ to: new String(ACCOUNT), data: ADD_OWNER }],
			],
			[
				"`data` as a String object",
				"eth_sendTransaction",
				[{ to: ACCOUNT, data: new String(ADD_OWNER) }],
			],
			["a transaction that is not an object", "eth_sendTransaction", [ACCOUNT]],
			["no transaction", "eth_sendTransaction", []],
			["a null transaction", "eth_sendTransaction", [null]],
			["a null call", "eth_prepareUserOperation", [[null]]],
			["a null user operation", "eth_signUserOperation", [null]],
			["no user operation", "eth_sendSignedUserOperation", []],
			[
				"calls as a Set",
				"eth_prepareUserOperation",
				[new Set([{ to: ACCOUNT, data: ADD_OWNER }])],
			],
			[
				"options.calls as a Set",
				"eth_prepareUserOperation",
				[[], { calls: new Set([{ to: ACCOUNT, data: ADD_OWNER }]) }],
			],
			[
				"a call `to` as a String object",
				"eth_prepareUserOperation",
				[[{ to: new String(ACCOUNT), data: ADD_OWNER }]],
			],
			[
				"callData as a String object",
				"eth_signUserOperation",
				[
					{
						sender: ACCOUNT,
						callData: new String(execute(ACCOUNT, ADD_OWNER)),
					},
				],
			],
		])(
			"refuses %s with 4100, because it cannot be checked",
			async (_name, method, params) => {
				const { handler, requests, calls, context } = harness();
				await expect(handler(method, params, context)).rejects.toMatchObject({
					code: RPC_ERRORS.UNAUTHORIZED,
					message: expect.stringContaining("cannot be checked"),
				});
				expect(requests.current).toBeNull();
				expect(calls.map((entry) => entry.method)).not.toContain(method);
			},
		);

		it.each([
			"eth_sendTransaction",
			"eth_prepareUserOperation",
			"eth_signUserOperation",
			"eth_sendSignedUserOperation",
		])(
			"refuses %s with 4900 when the account cannot be restored, before consent",
			async (method) => {
				const { handler, requests, calls, context } = harness(31337, {
					account: false,
					restore: false,
				});
				const params =
					method === "eth_sendTransaction"
						? [{ to: ACCOUNT, data: ADD_OWNER }]
						: method === "eth_prepareUserOperation"
							? [[{ to: ACCOUNT, data: ADD_OWNER }]]
							: [{ sender: ACCOUNT, callData: execute(ACCOUNT, ADD_OWNER) }];
				await expect(handler(method, params, context)).rejects.toMatchObject({
					code: RPC_ERRORS.DISCONNECTED,
				});
				expect(requests.current).toBeNull();
				expect(calls.map((entry) => entry.method)).toEqual([
					"giano_restoreAccount",
				]);
			},
		);

		it("checks again after consent, against the account the request will run with", async () => {
			const OTHER: Address = "0x4444444444444444444444444444444444444444";
			const { handler, requests, calls, context, setAccount } = harness();
			// No sender, so the host fills in the checked account and the request reaches consent.
			const call = handler(
				"eth_signUserOperation",
				[{ callData: execute(OTHER, ADD_OWNER) }],
				context,
			);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			// While the user decides, the dApp gets the provider onto another account.
			setAccount(OTHER);
			pendingOf(requests).approve();
			await expect(call).rejects.toMatchObject({
				code: RPC_ERRORS.UNAUTHORIZED,
			});
			expect(calls.map((entry) => entry.method)).not.toContain(
				"eth_signUserOperation",
			);
		});

		it("signs a user operation only as the account it checked", async () => {
			const { handler, requests, calls, context } = harness();
			const operation = { callData: execute(DAPP_CONTRACT), nonce: "0x1" };
			const call = handler("eth_signUserOperation", [operation], context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			// The consent screen shows what the dApp sent.
			expect(requests.current?.params).toEqual([operation]);
			pendingOf(requests).approve();
			await expect(call).resolves.toBe("result:eth_signUserOperation");
			// The provider gets the sender, so it refuses if its account changes before it signs.
			const forwarded = calls.find(
				(entry) => entry.method === "eth_signUserOperation",
			);
			expect(forwarded?.params).toEqual([{ ...operation, sender: ACCOUNT }]);
		});

		it("shows the calls a user operation to sign makes, decoded from its callData", async () => {
			const OTHER: Address = "0x4444444444444444444444444444444444444444";
			const { handler, requests, calls, context } = harness();
			const callData = encodeFunctionData({
				abi: gianoSmartWalletAbi,
				functionName: "executeBatch",
				args: [
					[
						{ target: DAPP_CONTRACT, value: 0n, data: "0x1234" },
						{ target: OTHER, value: 5n, data: "0x" },
					],
				],
			});
			const call = handler(
				"eth_signUserOperation",
				[{ sender: ACCOUNT, callData }],
				context,
			);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			expect(requests.current).toMatchObject({ kind: "sign" });
			expect(requests.current?.calls).toEqual([
				{ to: DAPP_CONTRACT, value: "0x0", data: "0x1234" },
				{ to: OTHER, value: "0x5", data: "0x" },
			]);
			pendingOf(requests).reject();
			await expect(call).rejects.toMatchObject({
				code: RPC_ERRORS.USER_REJECTED,
			});
			expect(calls.map((entry) => entry.method)).not.toContain(
				"eth_signUserOperation",
			);
		});

		it("refuses a user operation to sign with more calls than a batch takes, before consent", async () => {
			const { handler, requests, calls, context } = harness();
			const callData = executeBatch(
				Array.from({ length: MAX_BATCH_CALLS + 1 }, () => ({
					target: DAPP_CONTRACT,
					data: "0x" as Hex,
				})),
			);
			await expect(
				handler(
					"eth_signUserOperation",
					[{ sender: ACCOUNT, callData }],
					context,
				),
			).rejects.toMatchObject({
				code: RPC_ERRORS.INVALID_PARAMS,
				message: expect.stringContaining(`at most ${MAX_BATCH_CALLS} calls`),
			});
			expect(requests.current).toBeNull();
			expect(calls.map((entry) => entry.method)).not.toContain(
				"eth_signUserOperation",
			);
		});

		it.each([
			["another account", "0x4444444444444444444444444444444444444444"],
			["null", null],
			["a String object", new String(ACCOUNT)],
		])(
			"refuses a user operation to sign whose sender is %s, before consent",
			async (_name, sender) => {
				const { handler, requests, calls, context } = harness();
				await expect(
					handler(
						"eth_signUserOperation",
						[{ sender, callData: execute(DAPP_CONTRACT) }],
						context,
					),
				).rejects.toMatchObject({
					code: RPC_ERRORS.UNAUTHORIZED,
					message: expect.stringContaining("sender"),
				});
				expect(requests.current).toBeNull();
				expect(calls.map((entry) => entry.method)).not.toContain(
					"eth_signUserOperation",
				);
			},
		);

		it("refuses after consent when the account is gone", async () => {
			const { handler, requests, calls, context, setAccount } = harness();
			const call = handler(
				"eth_sendTransaction",
				[{ to: DAPP_CONTRACT, data: "0x" }],
				context,
			);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			setAccount(null);
			pendingOf(requests).approve();
			await expect(call).rejects.toMatchObject({
				code: RPC_ERRORS.DISCONNECTED,
			});
			expect(calls.map((entry) => entry.method)).not.toContain(
				"eth_sendTransaction",
			);
		});

		it("forwards a deploy-only user operation (callData 0x)", async () => {
			const { handler, requests, context } = harness();
			await expect(
				handler(
					"eth_sendSignedUserOperation",
					[{ sender: ACCOUNT, callData: "0x" }],
					context,
				),
			).resolves.toBe("result:eth_sendSignedUserOperation");
			expect(requests.current).toBeNull();
		});

		it.each([
			[
				"eth_sendTransaction to another contract",
				"eth_sendTransaction",
				[{ to: DAPP_CONTRACT, data: "0x" }],
				"transaction",
			],
			[
				"a value-only eth_sendTransaction to the account",
				"eth_sendTransaction",
				[{ to: ACCOUNT, value: "0x0" }],
				"transaction",
			],
			[
				"eth_signUserOperation with a value-only execute to the account",
				"eth_signUserOperation",
				[{ sender: ACCOUNT, callData: execute(ACCOUNT) }],
				"sign",
			],
		])("still asks consent for %s", async (_name, method, params, kind) => {
			const { handler, requests, context } = harness();
			const call = handler(method, params, context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			expect(requests.current).toMatchObject({ kind, method });
			pendingOf(requests).approve();
			await expect(call).resolves.toBe(`result:${method}`);
		});
	});

	describe("wallet_sendCalls (EIP-5792 batches)", () => {
		const TOKEN: Address = "0x5555555555555555555555555555555555555555";
		const APPROVE: Hex = "0x095ea7b3";
		const FUND: Hex = "0xabcdef01";
		const batch = (overrides: Record<string, unknown> = {}) => [
			{
				version: "2.0.0",
				chainId: "0x7a69",
				from: ACCOUNT,
				atomicRequired: false,
				calls: [
					{ to: TOKEN, data: APPROVE },
					{ to: DAPP_CONTRACT, value: "0x05", data: FUND },
				],
				...overrides,
			},
		];
		/** The calls of {@link batch}, as the consent screen and the provider get them. */
		const CALLS = [
			{ to: TOKEN, value: "0x0", data: APPROVE },
			{ to: DAPP_CONTRACT, value: "0x5", data: FUND },
		];

		it("asks one transaction consent carrying every call, and leaves params as sent", async () => {
			const { handler, requests, context } = harness();
			const params = batch();
			const call = handler("wallet_sendCalls", params, context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			expect(requests.current).toMatchObject({
				kind: "transaction",
				method: "wallet_sendCalls",
				chainName: "Chain 31337",
			});
			expect(requests.current?.params).toBe(params);
			expect(requests.current?.calls).toEqual(CALLS);
			pendingOf(requests).approve();
			await expect(call).resolves.toBe("result:wallet_sendCalls");
		});

		it("forwards an approved batch with the calls it showed, bound to the checked account", async () => {
			const { handler, requests, calls, context } = harness();
			const call = handler(
				"wallet_sendCalls",
				batch({
					from: undefined,
					// Optional capabilities are ignored: they never reach the provider.
					capabilities: {
						paymasterService: { url: "https://pm.example", optional: true },
					},
				}),
				context,
			);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			const shown = requests.current?.calls;
			pendingOf(requests).approve();
			await call;
			const forwarded = calls.filter(
				(entry) => entry.method === "wallet_sendCalls",
			);
			expect(forwarded).toHaveLength(1);
			expect(forwarded[0].params).toEqual([
				{
					version: "2.0.0",
					chainId: "0x7a69",
					from: ACCOUNT,
					atomicRequired: true,
					calls: CALLS,
				},
			]);
			// The very calls the screen showed, not a second reading of the request.
			expect((forwarded[0].params as [{ calls: unknown }])[0].calls).toBe(
				shown,
			);
		});

		it("answers 4001 on rejection without touching the provider", async () => {
			const { handler, requests, calls, context } = harness();
			const call = handler("wallet_sendCalls", batch(), context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			pendingOf(requests).reject();
			await expect(call).rejects.toMatchObject({
				code: RPC_ERRORS.USER_REJECTED,
			});
			expect(calls.map((entry) => entry.method)).not.toContain(
				"wallet_sendCalls",
			);
		});

		it("refuses an origin with no grant with the marked 4100, with no consent and no restore", async () => {
			const { handler, requests, calls, context } = harness(31337, {
				connected: false,
				account: false,
			});
			const refusal = await handler("wallet_sendCalls", batch(), context).catch(
				(error: unknown) => error,
			);
			expect(refusal).toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
			expect(isNotConnectedError(refusal)).toBe(true);
			expect(requests.current).toBeNull();
			expect(calls).toEqual([]);
		});

		it("restores a lost account before consent, with no prompt of its own", async () => {
			const { handler, requests, calls, context } = harness(31337, {
				account: false,
			});
			const call = handler("wallet_sendCalls", batch(), context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			expect(calls.map((entry) => entry.method)).toEqual([
				"giano_restoreAccount",
			]);
			pendingOf(requests).approve();
			await expect(call).resolves.toBe("result:wallet_sendCalls");
		});

		it("answers a disconnect when the account cannot be restored", async () => {
			const { handler, requests, context } = harness(31337, {
				account: false,
				restore: false,
			});
			await expect(
				handler("wallet_sendCalls", batch(), context),
			).rejects.toMatchObject({ code: RPC_ERRORS.DISCONNECTED });
			expect(requests.current).toBeNull();
		});

		it.each([
			["another chain", { chainId: "0x1" }, 5710],
			["a version other than 2.0.0", { version: "1.0" }, -32602],
			[
				"a sender other than the connected account",
				{ from: "0x4444444444444444444444444444444444444444" },
				4100,
			],
			["no call", { calls: [] }, -32602],
			[
				"more calls than the limit",
				{ calls: Array(11).fill({ to: TOKEN, data: APPROVE }) },
				5740,
			],
			[
				"a call with no to (a contract creation)",
				{ calls: [{ to: TOKEN, data: APPROVE }, { data: "0x6080" }] },
				-32602,
			],
			["an id of the application's", { id: "batch-1" }, -32602],
			[
				"a required paymasterService capability",
				{ capabilities: { paymasterService: { url: "https://pm.example" } } },
				5700,
			],
			[
				"a required capability on one call",
				{
					calls: [
						{ to: TOKEN, data: APPROVE },
						{
							to: DAPP_CONTRACT,
							data: FUND,
							capabilities: { paymasterService: { url: "https://pm.example" } },
						},
					],
				},
				5700,
			],
			["calls that are not a list", { calls: "0x" }, -32602],
		])(
			"refuses %s before any consent screen",
			async (_name, overrides, code) => {
				const { handler, requests, calls, context } = harness();
				await expect(
					handler("wallet_sendCalls", batch(overrides), context),
				).rejects.toMatchObject({ code });
				expect(requests.current).toBeNull();
				expect(calls.map((entry) => entry.method)).not.toContain(
					"wallet_sendCalls",
				);
			},
		);

		it("lets a batch with an optional capability go on to consent", async () => {
			const { handler, requests, context } = harness();
			const call = handler(
				"wallet_sendCalls",
				batch({
					capabilities: {
						paymasterService: { url: "https://pm.example", optional: true },
					},
				}),
				context,
			);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			expect(requests.current?.calls).toEqual(CALLS);
			pendingOf(requests).reject();
			await expect(call).rejects.toMatchObject({
				code: RPC_ERRORS.USER_REJECTED,
			});
		});

		it("refuses a self-call hidden in a batch, before consent or the provider", async () => {
			const { handler, requests, calls, context } = harness();
			await expect(
				handler(
					"wallet_sendCalls",
					batch({
						calls: [
							{ to: TOKEN, data: APPROVE },
							{ to: ACCOUNT, data: ADD_OWNER },
						],
					}),
					context,
				),
			).rejects.toMatchObject({
				code: RPC_ERRORS.UNAUTHORIZED,
				message: expect.stringContaining("giano_openWalletManagement"),
			});
			expect(requests.current).toBeNull();
			expect(calls.map((entry) => entry.method)).not.toContain(
				"wallet_sendCalls",
			);
		});

		it("refuses a self-call after consent, when the account became a target of the batch", async () => {
			const OTHER: Address = "0x4444444444444444444444444444444444444444";
			const { handler, requests, calls, context, setAccount } = harness();
			// No `from`, so only the self-call check can catch the change of account.
			const call = handler(
				"wallet_sendCalls",
				batch({
					from: undefined,
					calls: [
						{ to: TOKEN, data: APPROVE },
						{ to: OTHER, data: ADD_OWNER },
					],
				}),
				context,
			);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			// While the user decides, the provider comes to hold the account the batch calls.
			setAccount(OTHER);
			pendingOf(requests).approve();
			await expect(call).rejects.toMatchObject({
				code: RPC_ERRORS.UNAUTHORIZED,
				message: expect.stringContaining("giano_openWalletManagement"),
			});
			expect(calls.map((entry) => entry.method)).not.toContain(
				"wallet_sendCalls",
			);
		});

		it("refuses after consent a batch whose sender is no longer the account", async () => {
			const OTHER: Address = "0x4444444444444444444444444444444444444444";
			const { handler, requests, calls, context, setAccount } = harness();
			const call = handler("wallet_sendCalls", batch(), context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			setAccount(OTHER);
			pendingOf(requests).approve();
			await expect(call).rejects.toMatchObject({ code: 4100 });
			expect(calls.map((entry) => entry.method)).not.toContain(
				"wallet_sendCalls",
			);
		});

		it("refuses after consent a batch with no sender when the account changed", async () => {
			const OTHER: Address = "0x4444444444444444444444444444444444444444";
			const { handler, requests, calls, context, setAccount } = harness();
			const call = handler(
				"wallet_sendCalls",
				batch({ from: undefined }),
				context,
			);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			// The calls were reviewed for ACCOUNT: they must not run from another account.
			setAccount(OTHER);
			pendingOf(requests).approve();
			await expect(call).rejects.toMatchObject({ code: 4100 });
			expect(calls.map((entry) => entry.method)).not.toContain(
				"wallet_sendCalls",
			);
		});

		it("refuses the batch when the origin is revoked during consent", async () => {
			const { handler, requests, calls, context, grants } = harness();
			const call = handler("wallet_sendCalls", batch(), context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			grants.revoke(DAPP);
			pendingOf(requests).approve();
			const refusal = await call.catch((error: unknown) => error);
			expect(isNotConnectedError(refusal)).toBe(true);
			expect(calls.map((entry) => entry.method)).not.toContain(
				"wallet_sendCalls",
			);
		});

		it("allows a value-only transfer to the account inside a batch", async () => {
			const { handler, requests, context } = harness();
			const call = handler(
				"wallet_sendCalls",
				batch({
					calls: [
						{ to: TOKEN, data: APPROVE },
						{ to: ACCOUNT, value: "0x1" },
					],
				}),
				context,
			);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			expect(requests.current?.calls).toEqual([
				{ to: TOKEN, value: "0x0", data: APPROVE },
				{ to: ACCOUNT, value: "0x1", data: "0x" },
			]);
			pendingOf(requests).approve();
			await expect(call).resolves.toBe("result:wallet_sendCalls");
		});
	});

	describe("the calls of an eth_sendTransaction consent", () => {
		it.each([
			[
				"a contract call",
				{ to: DAPP_CONTRACT, value: "0x0de0", data: "0xabcdef01" },
				{ to: DAPP_CONTRACT, value: "0xde0", data: "0xabcdef01" },
			],
			[
				"a plain transfer",
				{ to: DAPP_CONTRACT, value: "0x1" },
				{ to: DAPP_CONTRACT, value: "0x1", data: "0x" },
			],
			[
				"a bigint value",
				{ to: DAPP_CONTRACT, value: 255n },
				{ to: DAPP_CONTRACT, value: "0xff", data: "0x" },
			],
			[
				"a contract creation",
				{ data: "0x6080" },
				{ value: "0x0", data: "0x6080" },
			],
			["an empty request", {}, { value: "0x0", data: "0x" }],
		])(
			"is one normalised call for %s",
			async (_name, transaction, expected) => {
				const { handler, requests, calls, context } = harness();
				const params = [transaction];
				const call = handler("eth_sendTransaction", params, context);
				await vi.waitFor(() => expect(requests.current).not.toBeNull());
				expect(requests.current?.kind).toBe("transaction");
				expect(requests.current?.calls).toEqual([expected]);
				expect(requests.current?.params).toBe(params);
				pendingOf(requests).approve();
				await call;
				// Forwarded as the application sent it, as before.
				expect(
					calls.find((entry) => entry.method === "eth_sendTransaction")?.params,
				).toBe(params);
			},
		);

		it.each([["lots"], [null], [{}], [1.5], [-1], ["-1"]])(
			"refuses a value that is not a non-negative number (%j) before any consent screen",
			async (value) => {
				const { handler, requests, calls, context } = harness();
				await expect(
					handler(
						"eth_sendTransaction",
						[{ to: DAPP_CONTRACT, value }],
						context,
					),
				).rejects.toMatchObject({ code: -32602 });
				expect(requests.current).toBeNull();
				expect(
					calls.find((entry) => entry.method === "eth_sendTransaction"),
				).toBeUndefined();
			},
		);

		it("carries no calls on a sign or connect consent", async () => {
			const { handler, requests, context } = harness();
			const call = handler("personal_sign", ["0x68690a", ACCOUNT], context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			expect(requests.current?.calls).toBeUndefined();
			pendingOf(requests).reject();
			await call.catch(() => undefined);
		});
	});

	describe("connection grants (WK-34)", () => {
		const ACCOUNT_METHODS = [
			"eth_sendTransaction",
			"wallet_sendCalls",
			"personal_sign",
			"eth_sign",
			"eth_signTypedData_v4",
			"eth_signUserOperation",
			"signed_eth_call",
			"eth_prepareUserOperation",
			"eth_sendSignedUserOperation",
		];

		it("refuses giano_restoreAccount from an application, connected or not", async () => {
			for (const connected of [true, false]) {
				const { handler, calls, context } = harness(31337, {
					account: false,
					connected,
				});
				await expect(
					handler("giano_restoreAccount", [], context),
				).rejects.toMatchObject({ code: RPC_ERRORS.UNSUPPORTED_METHOD });
				expect(calls).toEqual([]);
			}
		});

		it("answers eth_accounts with [] to an origin with no grant, without touching the provider", async () => {
			const { handler, calls, context } = harness(31337, { connected: false });
			await expect(handler("eth_accounts", [], context)).resolves.toEqual([]);
			expect(calls).toEqual([]);
		});

		it("forwards eth_accounts to the provider for a connected origin", async () => {
			const { handler, context } = harness();
			await expect(handler("eth_accounts", [], context)).resolves.toBe(
				"result:eth_accounts",
			);
		});

		it.each(ACCOUNT_METHODS)(
			"refuses %s with 4100 for an origin with no grant: no restore, no consent, no provider call",
			async (method) => {
				const sendEvent = vi.fn();
				const { runtime, calls } = fakeRuntime(31337, { account: false });
				const requests = createRequestStore();
				const handler = createHostRequestHandler({
					runtimes: {
						servedChainIds: [31337],
						runtimeFor: () => runtime,
						descriptorFor: () => ({}) as never,
					},
					requests,
					grants: createConnectionGrants(null),
					sendEvent,
				});
				await expect(
					handler(method, [{}], { dappOrigin: DAPP, chainId: 31337 }),
				).rejects.toMatchObject({
					code: RPC_ERRORS.UNAUTHORIZED,
					data: { reason: NOT_CONNECTED_REASON },
				});
				expect(calls).toEqual([]);
				expect(requests.current).toBeNull();
				// The event relay is not even wired, so no accountsChanged can reach the origin.
				expect(runtime.provider.on).not.toHaveBeenCalled();
				expect(sendEvent).not.toHaveBeenCalled();
			},
		);

		it("marks only the no-grant 4100, so a refused self-call does not disconnect the dApp", async () => {
			const selfCall = [{ to: ACCOUNT, data: ADD_OWNER }];
			const refusal = (connected: boolean) =>
				harness(31337, { connected })
					.handler("eth_sendTransaction", selfCall, {
						dappOrigin: DAPP,
						chainId: 31337,
					})
					.catch((error: unknown) => error);
			const notConnected = await refusal(false);
			const refusedSelfCall = await refusal(true);
			expect(notConnected).toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
			expect(refusedSelfCall).toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
			expect(isNotConnectedError(notConnected)).toBe(true);
			expect(isNotConnectedError(refusedSelfCall)).toBe(false);
		});

		it("records the grant when the user approves eth_requestAccounts, for that origin only", async () => {
			const { handler, requests, grants, context } = harness(31337, {
				connected: false,
			});
			const call = handler("eth_requestAccounts", [], context);
			pendingOf(requests).approve();
			await expect(call).resolves.toEqual(["0xabc"]);
			expect(grants.has(DAPP)).toBe(true);

			await expect(
				handler("eth_prepareUserOperation", DAPP_CALL, context),
			).resolves.toBe("result:eth_prepareUserOperation");
			await expect(
				handler("eth_prepareUserOperation", DAPP_CALL, {
					...context,
					dappOrigin: "https://other.test",
				}),
			).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
		});

		it("records no grant when the user rejects the connect", async () => {
			const { handler, requests, grants, context } = harness(31337, {
				connected: false,
			});
			const call = handler("eth_requestAccounts", [], context);
			pendingOf(requests).reject();
			await expect(call).rejects.toMatchObject({
				code: RPC_ERRORS.USER_REJECTED,
			});
			expect(grants.has(DAPP)).toBe(false);
		});

		it("records no grant when the approved connect establishes no account", async () => {
			const { handler, requests, grants, context } = harness(31337, {
				connected: false,
				connectResult: [],
			});
			const call = handler("eth_requestAccounts", [], context);
			pendingOf(requests).approve();
			await expect(call).resolves.toEqual([]);
			expect(grants.has(DAPP)).toBe(false);
		});

		it("drops the grant on wallet_revokePermissions", async () => {
			const { handler, grants, context } = harness();
			await handler(
				"wallet_revokePermissions",
				[{ eth_accounts: {} }],
				context,
			);
			expect(grants.has(DAPP)).toBe(false);
			await expect(
				handler("eth_prepareUserOperation", DAPP_CALL, context),
			).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
		});

		it("answers -32603 and keeps refusing the origin when the storage refuses the revoke", async () => {
			const saved = new Map([[`giano:connection-grant:${DAPP}`, "x"]]);
			const storage = {
				getItem: (key: string) => saved.get(key) ?? null,
				setItem: (key: string, value: string) => {
					saved.set(key, value);
				},
				removeItem: () => {
					throw new Error("SecurityError");
				},
			};
			const { runtime } = fakeRuntime(31337);
			const handler = createHostRequestHandler({
				runtimes: {
					servedChainIds: [31337],
					runtimeFor: () => runtime,
					descriptorFor: () => ({}) as never,
				},
				requests: createRequestStore(),
				grants: createConnectionGrants(storage),
			});
			const context = { dappOrigin: DAPP, chainId: 31337 };
			await expect(
				handler("wallet_revokePermissions", [{ eth_accounts: {} }], context),
			).rejects.toMatchObject({ code: RPC_ERRORS.INTERNAL });
			await expect(
				handler("eth_prepareUserOperation", DAPP_CALL, context),
			).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
		});

		it.each([
			["eth_prepareUserOperation", DAPP_CALL],
			["personal_sign", ["0x68690a", ACCOUNT]],
		])(
			"refuses %s with the marked 4100 when another popup revokes the origin during the restore",
			async (method, params) => {
				const { handler, requests, context, runtime, grants, setAccount } =
					harness(31337, { account: false });
				const request = runtime.provider.request as unknown as Mock;
				request.mockImplementationOnce(async () => {
					// giano_restoreAccount: the revoke lands while it runs.
					grants.revoke(DAPP);
					setAccount(ACCOUNT);
					return undefined;
				});
				const error = await handler(method, params, context).catch(
					(caught: unknown) => caught,
				);
				expect(isNotConnectedError(error)).toBe(true);
				expect(request).toHaveBeenCalledTimes(1); // the restore only
				expect(requests.current).toBeNull(); // no consent shown
			},
		);

		it("refuses the request with the marked 4100 when another popup revokes the origin during consent", async () => {
			const { handler, requests, calls, context, grants } = harness();
			const call = handler("personal_sign", ["0x68690a", ACCOUNT], context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			grants.revoke(DAPP);
			pendingOf(requests).approve();
			const error = await call.catch((caught: unknown) => caught);
			expect(isNotConnectedError(error)).toBe(true);
			expect(calls.map((entry) => entry.method)).not.toContain("personal_sign");
		});

		it("answers -32603 and records no grant when the storage refuses the connect", async () => {
			const storage = {
				getItem: () => null,
				setItem: () => {
					throw new Error("QuotaExceededError");
				},
				removeItem: () => undefined,
			};
			const { runtime, emit } = fakeRuntime(31337);
			const requests = createRequestStore();
			const grants = createConnectionGrants(storage);
			const sendEvent = vi.fn();
			const handler = createHostRequestHandler({
				runtimes: {
					servedChainIds: [31337],
					runtimeFor: () => runtime,
					descriptorFor: () => ({}) as never,
				},
				requests,
				grants,
				sendEvent,
			});
			const context = { dappOrigin: DAPP, chainId: 31337 };
			const call = handler("eth_requestAccounts", [], context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			pendingOf(requests).approve();
			await expect(call).rejects.toMatchObject({ code: RPC_ERRORS.INTERNAL });
			expect(grants.has(DAPP)).toBe(false);
			emit("accountsChanged", ["0xabc"]);
			expect(sendEvent).not.toHaveBeenCalledWith(
				"accountsChanged",
				expect.anything(),
			);
		});

		it("does not relay accountsChanged to an origin with no grant that signs in from the management view", async () => {
			const { handler, requests, context, emit, sendEvent } = harness(31337, {
				connected: false,
			});
			const call = handler("giano_openWalletManagement", [], context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			// Sign in from the management view: the provider emits the address.
			emit("accountsChanged", ["0xabc"]);
			emit("chainChanged", "0x7a69");
			pendingOf(requests).approve();
			await expect(call).resolves.toBeNull();
			expect(sendEvent).not.toHaveBeenCalledWith(
				"accountsChanged",
				expect.anything(),
			);
			expect(sendEvent).toHaveBeenCalledWith("chainChanged", "0x7a69");
		});

		it("relays accountsChanged once the origin holds a grant, and stops after a revoke", async () => {
			const { handler, requests, context, emit, sendEvent } = harness(31337, {
				connected: false,
			});
			const call = handler("eth_requestAccounts", [], context);
			pendingOf(requests).approve();
			await expect(call).resolves.toEqual(["0xabc"]);
			// The connect emitted before the grant existed, so that event was dropped.
			expect(sendEvent).not.toHaveBeenCalled();

			emit("accountsChanged", ["0xdef"]);
			expect(sendEvent).toHaveBeenCalledWith("accountsChanged", ["0xdef"]);

			sendEvent.mockClear();
			await handler(
				"wallet_revokePermissions",
				[{ eth_accounts: {} }],
				context,
			);
			emit("accountsChanged", ["0xdef"]);
			expect(sendEvent).not.toHaveBeenCalled();
		});
	});

	describe("giano_openWalletManagement (WM-54, WM-55)", () => {
		it("refuses parameters from the application (WM-39)", async () => {
			const { handler, context } = harness();
			await expect(
				handler("giano_openWalletManagement", [{ preselect: "x" }], context),
			).rejects.toMatchObject({
				code: RPC_ERRORS.UNSUPPORTED_METHOD,
			});
		});

		it("surfaces a manage request and returns nothing to the dApp (WM-40)", async () => {
			const { handler, requests, context } = harness();
			const call = handler("giano_openWalletManagement", [], context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			expect(requests.current).toMatchObject({
				kind: "manage",
				params: undefined,
			});
			pendingOf(requests).approve(); // the user closed the management view
			await expect(call).resolves.toBeNull();
		});
	});

	describe("giano_reviewPendingMembers (openspec pending-members-screen)", () => {
		it("refuses parameters, an invite id included (WM-39)", async () => {
			const { handler, requests, context } = harness(31337, {
				pendingMembers: true,
			});
			await expect(
				handler("giano_reviewPendingMembers", [{ id: "invite-1" }], context),
			).rejects.toMatchObject({ code: RPC_ERRORS.UNSUPPORTED_METHOD });
			expect(requests.current).toBeNull();
		});

		it("opens its own screen for a signed-out user of an app that is not connected, and returns nothing (WM-40)", async () => {
			const { handler, requests, context } = harness(31337, {
				pendingMembers: true,
				connected: false,
			});
			const call = handler("giano_reviewPendingMembers", undefined, context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			expect(requests.current).toMatchObject({
				kind: "pending-members",
				params: undefined,
				dappOrigin: DAPP,
			});
			pendingOf(requests).approve(); // the user closed the screen
			await expect(call).resolves.toBeNull();
		});

		it("is unsupported in a wallet that has no such screen, and shows nothing", async () => {
			const { handler, requests, context } = harness();
			await expect(
				handler("giano_reviewPendingMembers", undefined, context),
			).rejects.toMatchObject({
				code: RPC_ERRORS.UNSUPPORTED_METHOD,
				message: expect.stringContaining("giano_openWalletManagement"),
			});
			expect(requests.current).toBeNull();
		});
	});
});

describe("giano_inviteMember (openspec member-invites)", () => {
	const TOKEN = "test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx";
	const invitesWith = (enabled: boolean) => ({
		policy: vi.fn(async () => ({ enabled })),
		open: vi.fn(async () => ({
			inviteToken: TOKEN,
			expiresAt: "2026-01-08T00:00:00Z",
		})),
		walletOrigin: () => "https://wallet.example",
	});

	it("asks the signed-in admin, then returns only the invite link and its expiry", async () => {
		const invites = invitesWith(true);
		const { handler, requests, context } = harness(31337, {
			session: "token",
			invites,
		});
		const call = handler(
			"giano_inviteMember",
			[{ label: "  Maria (maria@example.com) " }],
			context,
		);
		await vi.waitFor(() => expect(requests.current?.kind).toBe("invite"));
		expect(requests.current?.params).toEqual({
			label: "Maria (maria@example.com)",
		});
		expect(invites.open).not.toHaveBeenCalled();
		requests.current?.approve();
		await expect(call).resolves.toEqual({
			inviteUrl: `https://wallet.example/#invite=${TOKEN}`,
			expiresAt: "2026-01-08T00:00:00Z",
		});
		expect(invites.open).toHaveBeenCalledWith(
			expect.anything(),
			"Maria (maria@example.com)",
		);
	});

	it("refuses with 4200 before any screen when the tenant has invites off", async () => {
		const { handler, requests, context } = harness(31337, {
			session: "token",
			invites: invitesWith(false),
		});
		await expect(
			handler("giano_inviteMember", [{ label: "Maria" }], context),
		).rejects.toMatchObject({
			code: 4200,
			data: { reason: "invites-not-enabled" },
		});
		expect(requests.current).toBeNull();
	});

	it("answers 4001 when the admin rejects, and opens nothing", async () => {
		const invites = invitesWith(true);
		const { handler, requests, context } = harness(31337, {
			session: "token",
			invites,
		});
		const call = handler("giano_inviteMember", [{ label: "Maria" }], context);
		await vi.waitFor(() => expect(requests.current?.kind).toBe("invite"));
		requests.current?.reject();
		await expect(call).rejects.toMatchObject({ code: 4001 });
		expect(invites.open).not.toHaveBeenCalled();
	});

	it("refuses a bad label, an unconnected origin, and a signed-out wallet", async () => {
		const ok = harness(31337, { session: "token", invites: invitesWith(true) });
		for (const params of [
			[],
			[{}],
			[{ label: "" }],
			[{ label: "x".repeat(121) }],
			[{ label: "a\u0007" }],
			[{ label: "a\u0085" }], // C1, as wallet-api refuses
			[{ label: "Maria \u202Egnp.exe" }], // right-to-left override
			[{ label: "a\u2028b" }], // line separator
		]) {
			await expect(
				ok.handler("giano_inviteMember", params, ok.context),
			).rejects.toMatchObject({ code: -32602 });
		}
		const stranger = harness(31337, {
			session: "token",
			connected: false,
			invites: invitesWith(true),
		});
		await expect(
			stranger.handler(
				"giano_inviteMember",
				[{ label: "Maria" }],
				stranger.context,
			),
		).rejects.toMatchObject({ code: 4100 });
		const signedOut = harness(31337, {
			session: null,
			invites: invitesWith(true),
		});
		await expect(
			signedOut.handler(
				"giano_inviteMember",
				[{ label: "Maria" }],
				signedOut.context,
			),
		).rejects.toMatchObject({ code: 4100 });
	});

	it("refuses before any screen on an opaque origin, where no link can be given", async () => {
		const invites = { ...invitesWith(true), walletOrigin: () => "null" };
		const { handler, requests, context } = harness(31337, {
			session: "token",
			invites,
		});
		await expect(
			handler("giano_inviteMember", [{ label: "Maria" }], context),
		).rejects.toMatchObject({ code: 4200 });
		expect(requests.current).toBeNull();
		expect(invites.open).not.toHaveBeenCalled();
	});
});

describe("malformed requests (QA-1 bugs 1 and 2)", () => {
	it.each([
		["eth_sendTransaction", [{ to: "0x1234" }]],
		["eth_sendTransaction", [{ to: DAPP_CONTRACT, data: "hello" }]],
		["signed_eth_call", [{}]],
		["signed_eth_call", [{ to: DAPP_CONTRACT }]],
		["signed_eth_call", [{ to: "not-an-address", data: "0x12" }]],
	])("refuses %s %j with -32602 before any consent", async (method, params) => {
		const { handler, requests, context, calls } = harness();
		await expect(handler(method, params, context)).rejects.toMatchObject({
			code: RPC_ERRORS.INVALID_PARAMS,
		});
		expect(requests.current).toBeNull();
		expect(calls).toEqual([]);
	});

	it("lets a well-formed transaction through to consent", async () => {
		const { handler, requests, context } = harness();
		const call = handler(
			"eth_sendTransaction",
			[{ to: DAPP_CONTRACT, data: "0xabcd" }],
			context,
		);
		await vi.waitFor(() => expect(requests.current?.kind).toBe("transaction"));
		pendingOf(requests).approve();
		await expect(call).resolves.toBe("result:eth_sendTransaction");
	});
});

describe("a passkey that is not an owner on the session's chain (QA-1 bug 5)", () => {
	it("tells the user on the wallet's screen, then answers 4100 with a typed reason", async () => {
		const { handler, requests, context, grants } = harness(31337, {
			connected: false,
			connectError: new GianoAccountOwnerError(
				"This passkey is not an owner of the smart account 0x1111.",
			),
		});
		const call = handler("eth_requestAccounts", [], context);
		pendingOf(requests).approve();
		await vi.waitFor(() => expect(requests.current?.kind).toBe("refusal"));
		expect(requests.current).toMatchObject({
			chainName: "Chain 31337",
			params: { reason: NOT_AN_OWNER_REASON },
		});
		pendingOf(requests).approve();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.UNAUTHORIZED,
			data: { reason: NOT_AN_OWNER_REASON },
		});
		expect(grants.has(DAPP)).toBe(false);
	});

	it("announces the refusal to the application before the screen, so a closed window still ends as 4100", async () => {
		const { handler, requests, context } = harness(31337, {
			connected: false,
			connectError: new GianoAccountOwnerError(
				"This passkey is not an owner of the smart account 0x1111.",
			),
		});
		const announced: unknown[] = [];
		const call = handler("eth_requestAccounts", [], {
			...context,
			announceError: (error: unknown) => {
				// The refusal screen is not up yet when the application is told.
				expect(requests.current?.kind).not.toBe("refusal");
				announced.push(error);
			},
		});
		pendingOf(requests).approve();
		await vi.waitFor(() => expect(requests.current?.kind).toBe("refusal"));
		expect(announced).toMatchObject([
			{ code: RPC_ERRORS.UNAUTHORIZED, data: { reason: NOT_AN_OWNER_REASON } },
		]);
		pendingOf(requests).approve();
		await expect(call).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
	});
});

describe("the fee of a user operation to sign", () => {
	const PAYMASTER: Address = "0x5555555555555555555555555555555555555555";
	const FACTORY: Address = "0x6666666666666666666666666666666666666666";
	/** A user operation priced as the wallet would price it on the fake chain (20 gwei). */
	const pricedUserOp = (fields: Record<string, unknown> = {}) => ({
		...dappUserOp(),
		callGasLimit: 100_000n,
		verificationGasLimit: "0xdbba0", // 900,000
		preVerificationGas: 50_000,
		maxFeePerGas: 20n * GWEI,
		maxPriorityFeePerGas: GWEI,
		...fields,
	});
	const notForwarded = (calls: { method: string }[]) =>
		expect(calls.map((entry) => entry.method)).not.toContain(
			"eth_signUserOperation",
		);

	it("gives the consent screen the most the account can be charged", async () => {
		const { handler, requests, context } = harness();
		const operation = pricedUserOp();
		const call = handler("eth_signUserOperation", [operation], context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(requests.current?.operation).toEqual({
			maxCostWei: 1_050_000n * 20n * GWEI,
			payer: "account",
		});
		pendingOf(requests).approve();
		await expect(call).resolves.toBe("result:eth_signUserOperation");
	});

	it("names the paymaster that pays and the factory that deploys, and reads no fee for a sponsored operation", async () => {
		const { handler, requests, context, publicClient } = harness();
		const call = handler(
			"eth_signUserOperation",
			[
				pricedUserOp({
					paymaster: PAYMASTER,
					paymasterVerificationGasLimit: 100_000n,
					paymasterPostOpGasLimit: 50_000n,
					factory: FACTORY,
					// far above the chain's fee: the paymaster's to accept, not the account's
					maxFeePerGas: 5_000n * GWEI,
				}),
			],
			context,
		);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(requests.current?.operation).toEqual({
			maxCostWei: 1_200_000n * 5_000n * GWEI,
			payer: "paymaster",
			paymaster: PAYMASTER,
			factory: FACTORY,
		});
		expect(publicClient.estimateFeesPerGas).not.toHaveBeenCalled();
		expect(publicClient.getBlock).not.toHaveBeenCalled();
		pendingOf(requests).reject();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.USER_REJECTED,
		});
	});

	it("reads no fee for an operation that can cost nothing", async () => {
		const { handler, requests, context, publicClient } = harness();
		const call = handler("eth_signUserOperation", [dappUserOp()], context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(requests.current?.operation).toEqual({
			maxCostWei: 0n,
			payer: "account",
		});
		expect(publicClient.estimateFeesPerGas).not.toHaveBeenCalled();
		pendingOf(requests).reject();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.USER_REJECTED,
		});
	});

	it.each([
		["a negative gas limit", { preVerificationGas: -1n }],
		["a fee that is not a quantity", { maxFeePerGas: "a lot" }],
		["a fractional gas limit", { callGasLimit: 1.5 }],
		["a paymaster that is not an address", { paymaster: "0x1234" }],
		["a factory that is not an address", { factory: 7 }],
	])("refuses %s with -32602, before consent", async (_name, fields) => {
		const { handler, requests, calls, context } = harness();
		await expect(
			handler("eth_signUserOperation", [pricedUserOp(fields)], context),
		).rejects.toMatchObject({ code: RPC_ERRORS.INVALID_PARAMS });
		expect(requests.current).toBeNull();
		notForwarded(calls);
	});

	it("refuses an account-paid operation whose maxFeePerGas is far above the chain's, before consent", async () => {
		const { handler, requests, calls, context } = harness();
		// Sized to the account's balance: a tiny operation whose fee is the whole point.
		await expect(
			handler(
				"eth_signUserOperation",
				[pricedUserOp({ maxFeePerGas: 200n * GWEI + 1n })],
				context,
			),
		).rejects.toMatchObject({
			code: RPC_ERRORS.INVALID_PARAMS,
			message: expect.stringContaining("maxFeePerGas"),
		});
		expect(requests.current).toBeNull();
		notForwarded(calls);
	});

	it("accepts a fee of ten times the chain's, so an operation prepared minutes ago still signs", async () => {
		const { handler, requests, context } = harness();
		const call = handler(
			"eth_signUserOperation",
			[pricedUserOp({ maxFeePerGas: 200n * GWEI })],
			context,
		);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		pendingOf(requests).approve();
		await expect(call).resolves.toBe("result:eth_signUserOperation");
	});

	it("refuses an account-paid operation whose gas limits exceed the chain's blocks, before consent", async () => {
		const { handler, requests, calls, context } = harness();
		await expect(
			handler(
				"eth_signUserOperation",
				[pricedUserOp({ preVerificationGas: 60_000_000n })],
				context,
			),
		).rejects.toMatchObject({
			code: RPC_ERRORS.INVALID_PARAMS,
			message: expect.stringContaining("gas limits"),
		});
		expect(requests.current).toBeNull();
		notForwarded(calls);
	});

	it.each([
		["the fee", { networkFee: new Error("rpc down") }],
		["the block", { blockGasLimit: new Error("rpc down") }],
	])(
		"refuses an account-paid operation when %s cannot be read, instead of skipping the check",
		async (_name, options) => {
			const { handler, requests, calls, context } = harness(31337, options);
			await expect(
				handler("eth_signUserOperation", [pricedUserOp()], context),
			).rejects.toMatchObject({
				code: RPC_ERRORS.INTERNAL,
				message: expect.stringContaining("could not be checked"),
			});
			expect(requests.current).toBeNull();
			notForwarded(calls);
		},
	);

	it("prices a chain without EIP-1559 fees at its gas price", async () => {
		const { handler, requests, context, publicClient } = harness();
		publicClient.estimateFeesPerGas.mockRejectedValue(
			new Error("EIP-1559 fees not supported"),
		);
		const call = handler("eth_signUserOperation", [pricedUserOp()], context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(publicClient.getGasPrice).toHaveBeenCalled();
		pendingOf(requests).reject();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.USER_REJECTED,
		});
	});

	it("refuses when the origin is revoked while the chain is read", async () => {
		const { handler, requests, context, grants, publicClient } = harness();
		publicClient.getBlock.mockImplementationOnce(async () => {
			grants.revoke(DAPP);
			return { gasLimit: 30_000_000n };
		});
		await expect(
			handler("eth_signUserOperation", [pricedUserOp()], context),
		).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
		expect(requests.current).toBeNull();
	});
});

describe("eth_prepareUserOperation is limited per origin and account", () => {
	const prepare = (
		handler: ReturnType<typeof harness>["handler"],
		context: ReturnType<typeof harness>["context"],
	) => handler("eth_prepareUserOperation", DAPP_CALL, context);

	it("answers -32005 past the limit, without reaching the provider", async () => {
		const { handler, calls, context } = harness();
		for (let taken = 0; taken < PREPARE_LIMIT; taken++)
			await expect(prepare(handler, context)).resolves.toBe(
				"result:eth_prepareUserOperation",
			);
		await expect(prepare(handler, context)).rejects.toMatchObject({
			code: -32005,
			message: expect.stringContaining("try again in"),
			data: { reason: PREPARE_LIMIT_REASON, retryAfterMs: expect.any(Number) },
		});
		expect(
			calls.filter((entry) => entry.method === "eth_prepareUserOperation"),
		).toHaveLength(PREPARE_LIMIT);
	});

	it("leaves the other operation methods alone once the limit is reached", async () => {
		const { handler, requests, context } = harness();
		for (let taken = 0; taken < PREPARE_LIMIT; taken++)
			await prepare(handler, context);
		await expect(prepare(handler, context)).rejects.toMatchObject({
			code: -32005,
		});
		await expect(
			handler("eth_sendSignedUserOperation", [dappUserOp()], context),
		).resolves.toBe("result:eth_sendSignedUserOperation");
		const call = handler("eth_signUserOperation", [dappUserOp()], context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		pendingOf(requests).approve();
		await expect(call).resolves.toBe("result:eth_signUserOperation");
	});

	it("does not count a request it refuses: no grant, or a self-call", async () => {
		const { handler, context, grants } = harness();
		for (let refused = 0; refused < PREPARE_LIMIT + 1; refused++)
			await expect(
				handler(
					"eth_prepareUserOperation",
					[[{ to: ACCOUNT, data: ADD_OWNER }]],
					context,
				),
			).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
		grants.revoke(DAPP);
		for (let refused = 0; refused < PREPARE_LIMIT + 1; refused++)
			await expect(prepare(handler, context)).rejects.toMatchObject({
				code: RPC_ERRORS.UNAUTHORIZED,
			});
		grants.grant(DAPP);
		await expect(prepare(handler, context)).resolves.toBe(
			"result:eth_prepareUserOperation",
		);
	});

	it("shares the count between popups through the throttle's storage", async () => {
		const items = new Map<string, string>();
		const storage = {
			getItem: (key: string) => items.get(key) ?? null,
			setItem: (key: string, value: string) => void items.set(key, value),
		};
		const popup = () => {
			const { runtime } = fakeRuntime(31337);
			const grants = createConnectionGrants(null);
			grants.grant(DAPP);
			return createHostRequestHandler({
				runtimes: {
					servedChainIds: [31337],
					runtimeFor: () => runtime,
					descriptorFor: () => ({}) as never,
				},
				requests: createRequestStore(),
				grants,
				prepareThrottle: createPrepareThrottle(storage),
			});
		};
		const context = { dappOrigin: DAPP, chainId: 31337 };
		const first = popup();
		for (let taken = 0; taken < PREPARE_LIMIT; taken++)
			await first("eth_prepareUserOperation", DAPP_CALL, context);
		await expect(
			popup()("eth_prepareUserOperation", DAPP_CALL, context),
		).rejects.toMatchObject({ code: -32005 });
	});
});

describe("typed data that cannot be shown", () => {
	const typed = (overrides: Record<string, unknown> = {}) => ({
		domain: { name: "Test", version: "1", chainId: 31337 },
		types: { Mail: [{ name: "contents", type: "string" }] },
		primaryType: "Mail",
		message: { contents: "hello" },
		...overrides,
	});

	it.each([
		["a string that is not JSON", "{not json"],
		["no primary type", typed({ primaryType: undefined })],
		[
			"an undeclared primary type",
			JSON.stringify(typed({ primaryType: "Other" })),
		],
		[
			"a value its type cannot encode as shown",
			typed({ message: { contents: { a: 1 } } }),
		],
		["nothing", undefined],
	])("refuses %s with -32602, before consent", async (_name, typedData) => {
		const { handler, requests, calls, context } = harness();
		await expect(
			handler("eth_signTypedData_v4", [ACCOUNT, typedData], context),
		).rejects.toMatchObject({
			code: RPC_ERRORS.INVALID_PARAMS,
			message: expect.stringContaining("typed data"),
		});
		expect(requests.current).toBeNull();
		expect(calls.map((entry) => entry.method)).not.toContain(
			"eth_signTypedData_v4",
		);
	});

	it.each([
		["a JSON string", JSON.stringify(typed())],
		["an object", typed()],
		[
			"an object with BigInts",
			typed({
				domain: { name: "Test", version: "1", chainId: 1n },
				types: { Permit: [{ name: "value", type: "uint256" }] },
				primaryType: "Permit",
				message: { value: 123456789012345678901234567890n },
			}),
		],
	])("asks consent for typed data sent as %s", async (_name, typedData) => {
		const { handler, requests, context } = harness();
		const params = [ACCOUNT, typedData];
		const call = handler("eth_signTypedData_v4", params, context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(requests.current).toMatchObject({ kind: "sign", params });
		pendingOf(requests).approve();
		await expect(call).resolves.toBe("result:eth_signTypedData_v4");
	});
});
