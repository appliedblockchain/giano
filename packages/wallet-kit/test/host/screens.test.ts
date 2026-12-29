/**
 * The screens a wallet UI declares (openspec refactoring-breaking-changes, wallet-host-screens):
 * the host raises a pending request for a declared kind only. A method whose screen is missing is
 * refused with 4200; a notice whose screen is missing is skipped.
 */
import { GianoAccountOwnerError } from "@appliedblockchain/giano-wallet-core";
import {
	NOT_AN_OWNER_REASON,
	RPC_ERRORS,
} from "@appliedblockchain/giano-wallet-transport";
import { describe, expect, it, vi } from "vitest";
import type { WalletConfig } from "../../src/config";
import { createConnectionGrants } from "../../src/grants";
import {
	createHostRequestHandler,
	createWalletHost,
	type HostAccounts,
	type HostNewPasskeys,
	INVITES_NOT_ENABLED_REASON,
} from "../../src/host";
import {
	createRequestStore,
	SCREEN_KINDS,
	type ScreenKind,
} from "../../src/requests";
import { pendingOf } from "../helpers";
import { fakeRuntimes } from "../support/fake-runtime";
import {
	ACCOUNT,
	DAPP,
	DAPP_CONTRACT,
	harness,
	hostRuntime,
	screensWithout,
} from "../support/host-harness";

const WALLET = "0x00000000000000000000000000000000000000aa" as const;

describe("createWalletHost takes the screens the UI renders", () => {
	const config = {
		chains: [],
		walletApiUrl: "/api",
		allowedDappOrigins: [DAPP],
		rpId: "wallet.test",
		branding: { name: "Test Wallet" },
	} as WalletConfig;
	const create = (screens: unknown) =>
		createWalletHost({
			runtimes: fakeRuntimes({
				chainIds: [31337],
				runtimeFor: () => hostRuntime(31337).runtime,
			}),
			config,
			walletVersion: "1.2.3",
			screens: screens as ScreenKind[],
		});

	it("fails without them, with a message that lists the kinds", () => {
		expect(() => create(undefined)).toThrow(/`screens` is required/);
		for (const kind of SCREEN_KINDS) {
			expect(() => create(undefined)).toThrow(kind);
		}
		// One kind as a string is not a list of kinds.
		expect(() => create("connect")).toThrow(/`screens` is required/);
	});

	it("fails on a kind the kit does not have, naming it and the kinds it takes", () => {
		expect(() => create(["connect", "conect"])).toThrow(
			/unknown screen "conect"; `screens` takes connect, transaction, sign/,
		);
	});

	it("is created with any list of its kinds, the stock wallet's nine included", () => {
		expect(create([...SCREEN_KINDS]).requests.current).toBeNull();
		expect(create(["connect", "transaction", "sign"]).requests.current).toBe(
			null,
		);
	});

	it("has no option left for what a screen now says", () => {
		// The three former switches are screens: passing one does nothing, the screen decides.
		const host = createWalletHost({
			runtimes: fakeRuntimes({
				chainIds: [31337],
				runtimeFor: () => hostRuntime(31337).runtime,
			}),
			config,
			walletVersion: "1.2.3",
			screens: ["connect"],
			...({
				nameNewPasskeys: true,
				accountSelection: true,
				pendingMembers: true,
			} as object),
		});
		expect(host.requests.current).toBeNull();
	});
});

describe("a method whose screen is not declared is refused with 4200", () => {
	const SEND = [{ to: DAPP_CONTRACT, data: "0x" }];
	const invites = () => ({
		policy: vi.fn(async () => ({ enabled: true })),
		open: vi.fn(async () => ({ inviteToken: "t", expiresAt: "x" })),
		walletOrigin: () => "https://wallet.example",
	});

	it.each([
		["connect", "eth_requestAccounts", []],
		["transaction", "eth_sendTransaction", SEND],
		[
			"transaction",
			"wallet_sendCalls",
			[{ version: "2.0.0", chainId: "0x7a69", calls: SEND }],
		],
		["sign", "personal_sign", ["0x68690a", ACCOUNT]],
		["sign", "eth_signTypedData_v4", [ACCOUNT, "{}"]],
		["sign", "giano_signUserOperation", [{ sender: ACCOUNT, callData: "0x" }]],
		["manage", "giano_openWalletManagement", []],
		["invite", "giano_inviteMember", [{ label: "Maria" }]],
		["pending-members", "giano_reviewPendingMembers", undefined],
	] as const)(
		"without '%s', %s raises no request and reaches nothing",
		async (screen, method, params) => {
			const adapters = invites();
			const { handler, requests, calls, context, runtime } = harness(31337, {
				screens: screensWithout(screen),
				invites: adapters,
				session: "tok",
			});
			const seen: unknown[] = [];
			requests.subscribe((pending) => seen.push(pending));

			await expect(handler(method, params, context)).rejects.toMatchObject({
				code: RPC_ERRORS.UNSUPPORTED_METHOD,
			});

			// No pending request at any moment, and nothing of the wallet was touched for it.
			expect(seen).toEqual([null]);
			expect(calls).toEqual([]);
			expect(runtime.provider.request).not.toHaveBeenCalled();
			expect(adapters.policy).not.toHaveBeenCalled();
			expect(adapters.open).not.toHaveBeenCalled();
		},
	);

	it("refuses an invite with the reason an application already reads for a wallet without invites", async () => {
		const { handler, context } = harness(31337, {
			screens: screensWithout("invite"),
		});
		await expect(
			handler("giano_inviteMember", [{ label: "Maria" }], context),
		).rejects.toMatchObject({
			code: RPC_ERRORS.UNSUPPORTED_METHOD,
			data: { reason: INVITES_NOT_ENABLED_REASON },
		});
	});

	it("refuses it before the grant check, so the answer does not depend on who asks", async () => {
		const { handler, context } = harness(31337, {
			connected: false,
			screens: screensWithout("sign"),
		});
		await expect(
			handler("personal_sign", ["0x68690a", ACCOUNT], context),
		).rejects.toMatchObject({ code: RPC_ERRORS.UNSUPPORTED_METHOD });
	});

	it("refuses a former method name as the method it stands for", async () => {
		const { handler, requests, context } = harness(31337, {
			screens: screensWithout("sign"),
		});
		await expect(
			handler(
				"eth_signUserOperation",
				[{ sender: ACCOUNT, callData: "0x" }],
				context,
			),
		).rejects.toMatchObject({ code: RPC_ERRORS.UNSUPPORTED_METHOD });
		expect(requests.current).toBeNull();
	});

	it("keeps serving what needs no screen: reads, and methods with no consent", async () => {
		const { handler, context } = harness(31337, { screens: [] });
		await expect(handler("eth_chainId", [], context)).resolves.toBe("0x7a69");
		await expect(handler("eth_accounts", [], context)).resolves.toBe(
			"result:eth_accounts",
		);
		await expect(handler("eth_blockNumber", [], context)).resolves.toBe(
			"result:eth_blockNumber",
		);
	});

	it("serves every method when its screen is declared, the others missing", async () => {
		const { handler, requests, context } = harness(31337, {
			screens: ["sign"],
		});
		const call = handler("personal_sign", ["0x68690a", ACCOUNT], context);
		await vi.waitFor(() => expect(requests.current?.kind).toBe("sign"));
		pendingOf(requests, "sign").approve();
		await expect(call).resolves.toBe("result:personal_sign");
	});
});

describe("a notice whose screen is not declared is skipped", () => {
	/** A host whose connect registers a new passkey, in front of every adapter a notice reads. */
	function host(
		screens: readonly ScreenKind[],
		options: {
			session?: string | null;
			connectError?: Error;
			registers?: boolean;
		} = {},
	) {
		const { runtime, calls } = hostRuntime(31337, {
			account: false,
			connectResult: [WALLET],
			...(options.connectError ? { connectError: options.connectError } : {}),
			session: options.session ?? null,
		});
		const newPasskeys = {
			credential: vi.fn(async () => null),
			rename: vi.fn(async () => true),
		} satisfies HostNewPasskeys;
		const accounts = {
			current: vi.fn(async () => ({ address: WALLET, credential: null })),
		} satisfies HostAccounts;
		const sessionRefused = vi.fn(async () => false);
		const requests = createRequestStore();
		const grants = createConnectionGrants(null);
		const kinds: string[] = [];
		requests.subscribe((pending) => {
			if (pending) kinds.push(pending.kind);
		});
		const handler = createHostRequestHandler({
			runtimes: fakeRuntimes({
				chainIds: [31337],
				runtimeFor: () => runtime,
				takeRegistration: () =>
					options.registers === false
						? null
						: { credentialId: "cred-1", walletAddress: WALLET },
			}),
			requests,
			grants,
			screens,
			newPasskeys,
			accounts,
			sessionRefused,
		});
		const announced: unknown[] = [];
		const connect = (params?: unknown) =>
			handler("eth_requestAccounts", params, {
				dappOrigin: DAPP,
				chainId: 31337,
				announceError: (error) => announced.push(error),
			});
		return {
			connect,
			requests,
			grants,
			kinds,
			calls,
			newPasskeys,
			accounts,
			sessionRefused,
			announced,
		};
	}

	it("without 'created', a connect that created a wallet returns the accounts with no naming step", async () => {
		const { connect, requests, kinds, newPasskeys, grants } = host(
			screensWithout("created"),
		);
		const call = connect();
		await vi.waitFor(() => expect(requests.current?.kind).toBe("connect"));
		pendingOf(requests, "connect").approve();

		await expect(call).resolves.toEqual([WALLET]);
		expect(kinds).toEqual(["connect"]);
		// The host never read what the screen would have shown.
		expect(newPasskeys.credential).not.toHaveBeenCalled();
		expect(grants.has(DAPP)).toBe(true);
	});

	it("with 'created', the same connect ends on the naming step", async () => {
		const { connect, requests, kinds } = host([...SCREEN_KINDS]);
		const call = connect();
		await vi.waitFor(() => expect(requests.current?.kind).toBe("connect"));
		pendingOf(requests, "connect").approve();
		await vi.waitFor(() => expect(requests.current?.kind).toBe("created"));
		pendingOf(requests, "created").close();
		await expect(call).resolves.toEqual([WALLET]);
		expect(kinds).toEqual(["connect", "created"]);
	});

	it("without 'account-mismatch', account hints are ignored: no selection, no new-account action, no mismatch screen", async () => {
		const { connect, requests, kinds, accounts, sessionRefused, calls } = host(
			screensWithout("account-mismatch", "created"),
			{ session: "tok" },
		);
		// The application expects another account than the one that will connect.
		const call = connect([
			{
				loginHint: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				prompt: "select_account",
			},
		]);
		await vi.waitFor(() => expect(requests.current?.kind).toBe("connect"));
		const pending = pendingOf(requests, "connect");
		expect(pending.offer).toEqual({
			primary: "session",
			alternative: "other-passkey",
		});
		expect(pending.approveNewAccount).toBeUndefined();
		pending.approve();

		await expect(call).resolves.toEqual([WALLET]);
		expect(kinds).toEqual(["connect"]);
		// The account is not read for a screen the UI does not have; the stored session is checked
		// the plain way.
		expect(accounts.current).not.toHaveBeenCalled();
		expect(sessionRefused).toHaveBeenCalledOnce();
		expect(calls).toEqual([
			{ method: "eth_requestAccounts", params: [{ connectChoice: null }] },
		]);
	});

	it("without 'refusal', a refused connect is answered with its error directly", async () => {
		const { connect, requests, kinds, announced, grants } = host(
			screensWithout("refusal"),
			{
				connectError: new GianoAccountOwnerError(
					"This passkey is not an owner of the smart account 0x1111.",
				),
			},
		);
		const call = connect();
		await vi.waitFor(() => expect(requests.current?.kind).toBe("connect"));
		pendingOf(requests, "connect").approve();

		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.UNAUTHORIZED,
			data: { reason: NOT_AN_OWNER_REASON },
		});
		expect(kinds).toEqual(["connect"]);
		// Nothing to announce ahead of a screen: the error itself is the answer.
		expect(announced).toEqual([]);
		expect(grants.has(DAPP)).toBe(false);
	});

	it("with 'refusal', the same connect tells the user first", async () => {
		const { connect, requests, kinds, announced } = host([...SCREEN_KINDS], {
			connectError: new GianoAccountOwnerError(
				"This passkey is not an owner of the smart account 0x1111.",
			),
		});
		const call = connect();
		await vi.waitFor(() => expect(requests.current?.kind).toBe("connect"));
		pendingOf(requests, "connect").approve();
		await vi.waitFor(() => expect(requests.current?.kind).toBe("refusal"));
		expect(pendingOf(requests, "refusal").notice.reason).toBe(
			NOT_AN_OWNER_REASON,
		);
		pendingOf(requests, "refusal").close();
		await expect(call).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
		expect(kinds).toEqual(["connect", "refusal"]);
		expect(announced).toHaveLength(1);
	});
});
