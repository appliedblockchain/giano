/**
 * Which account a connect ends with (openspec account-selection-on-connect): what the connect screen
 * is told, what each action does, and the screen for an account the application did not expect.
 */
import { RPC_ERRORS } from "@appliedblockchain/giano-wallet-transport";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createConnectionGrants } from "../../src/grants";
import {
	createHostAccounts,
	createHostRequestHandler,
	createHostSessionRefused,
	type HostAccounts,
} from "../../src/host";
import {
	createRequestStore,
	SCREEN_KINDS,
	type ScreenKind,
	type SignedInAccount,
} from "../../src/requests";
import { pendingOf } from "../helpers";
import {
	chainIdentity,
	fakeRuntime,
	fakeRuntimes,
} from "../support/fake-runtime";

const ANA = "0xAAaAAAAAaaaaaAAaaAAAaaAaAaaaaaaaaAaAAAaa" as const;
const MARIA = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" as const;
const NEW = "0xcccccccccccccccccccccccccccccccccccccccc" as const;
const DAPP = "https://app.test";
const HELD_FLAG = "giano:passkey-on-device";

const accountOf = (address: `0x${string}`, name: string): SignedInAccount => ({
	address,
	credential: { credentialId: `cred-${name}`, name } as never,
});

type Options = {
	/** The account signed in on this device, or what reading it gives. */
	signedIn?: SignedInAccount | "signed-out" | "unreadable";
	/** The account each sign-in connects, in order. An Error fails that sign-in. */
	connects?: (`0x${string}` | Error)[];
	/** False for a wallet whose UI did not declare the 'account-mismatch' screen. */
	enabled?: boolean;
	/** True when the application is already connected to this wallet. */
	connected?: boolean;
	appPasskeyBrand?: string;
};

function harness({
	signedIn,
	connects = [ANA],
	enabled = true,
	connected = false,
	appPasskeyBrand,
}: Options = {}) {
	/** Each sign-in's choice and the name for its new passkey. */
	const signIns: { choice: unknown; passkeyName?: string }[] = [];
	const listeners = new Map<string, (data: unknown) => void>();
	let current = signedIn;
	const answers = [...connects];
	const runtime = fakeRuntime({
		...chainIdentity(31337),
		injection: {
			getSessionToken: () => (current ? "tok" : null),
			isWalletApiUrl: () => false,
		},
		provider: {
			getSmartAccount: () => null,
			on: (event: string, listener: (data: unknown) => void) => {
				listeners.set(event, listener);
			},
			request: vi.fn(
				async (
					{ params }: { params: [{ connectChoice: unknown }] },
					options?: { passkeyName?: string },
				) => {
					signIns.push({ choice: params[0].connectChoice, ...options });
					expect(Object.keys(params[0])).toEqual(["connectChoice"]);
					const answer = answers.shift();
					if (answer instanceof Error) throw answer;
					if (!answer) throw new Error("unexpected sign-in");
					current = accountOf(answer, "signed-in-now");
					listeners.get("accountsChanged")?.([answer]);
					return [answer];
				},
			),
		},
	});
	const accounts: HostAccounts = {
		current: vi.fn(async () =>
			current === "unreadable" ? null : (current ?? null),
		),
	};
	const requests = createRequestStore();
	const grants = createConnectionGrants(null);
	if (connected) grants.grant(DAPP);
	const sendEvent = vi.fn();
	const handler = createHostRequestHandler({
		runtimes: fakeRuntimes({
			chainIds: [31337],
			runtimeFor: () => runtime,
			descriptorFor: () => ({}) as never,
		}),
		requests,
		grants,
		sendEvent,
		appPasskeyBrand,
		// As createWalletHost wires it: the accounts are read only with the screen.
		...(enabled
			? { accounts }
			: {
					screens: SCREEN_KINDS.filter((kind) => kind !== "account-mismatch"),
					sessionRefused: async () => current === "signed-out",
				}),
	});
	const send = (method: string, params?: unknown) =>
		handler(method, params, { dappOrigin: DAPP, chainId: 31337 });
	const connect = (hints?: Record<string, unknown>) =>
		send("eth_requestAccounts", hints ? [hints] : undefined);
	/** Waits for a screen of this kind and returns it. */
	const screen = async <K extends ScreenKind>(kind: K) => {
		await vi.waitFor(() => expect(requests.current?.kind).toBe(kind));
		return pendingOf(requests, kind);
	};
	return {
		send,
		connect,
		screen,
		signIns,
		requests,
		grants,
		accounts,
		sendEvent,
	};
}

beforeEach(() => localStorage.removeItem(HELD_FLAG));
afterEach(() => localStorage.removeItem(HELD_FLAG));

describe("what the connect screen is told", () => {
	const ana = accountOf(ANA, "Ana's laptop");

	it.each([
		// [what the app sends, who is signed in, lead, differentAccount]
		["nothing", {}, ana, "primary", false],
		["the signed-in account", { loginHint: ANA }, ana, "primary", false],
		[
			"the signed-in account in another letter case",
			{ loginHint: ANA.toLowerCase() },
			ana,
			"primary",
			false,
		],
		["another account", { loginHint: MARIA }, ana, "alternative", true],
		["prompt=create", { prompt: "create" }, ana, "new-account", false],
		["prompt=select_account", { prompt: "select_account" }, ana, null, false],
		[
			"another account and select_account",
			{ loginHint: MARIA, prompt: "select_account" },
			ana,
			"alternative",
			true,
		],
		[
			"another account and create, where the hint does not count",
			{ loginHint: MARIA, prompt: "create" },
			ana,
			"new-account",
			false,
		],
	] as const)(
		"with a session and %s",
		async (_, hints, account, lead, differentAccount) => {
			const { connect, screen } = harness({ signedIn: account });
			const call = connect(hints);
			const pending = await screen("connect");
			expect(pending.offer).toMatchObject({
				primary: "session",
				alternative: "other-passkey",
				selection: { account, differentAccount, lead },
			});
			// Every action stays available, whatever the application sent.
			expect(pending.approveAlternative).toBeDefined();
			expect(pending.approveNewAccount).toBeDefined();
			pending.reject();
			await expect(call).rejects.toMatchObject({
				code: RPC_ERRORS.USER_REJECTED,
			});
		},
	);

	it.each([
		["nothing", {}, false, "default", "alternative"],
		["nothing", {}, true, "held-passkey", "primary"],
		["a hint", { loginHint: ANA }, false, "default", "alternative"],
		["a hint", { loginHint: ANA }, true, "held-passkey", "primary"],
		["create", { prompt: "create" }, false, "default", "primary"],
		["create", { prompt: "create" }, true, "held-passkey", "alternative"],
		[
			"select_account",
			{ prompt: "select_account" },
			true,
			"held-passkey",
			"primary",
		],
	] as const)(
		"without a session and %s (%j, a held passkey: %s)",
		async (_, hints, held, primary, lead) => {
			if (held) localStorage.setItem(HELD_FLAG, "1");
			const { connect, screen, accounts } = harness();
			const call = connect(hints);
			const pending = await screen("connect");
			expect(pending.offer).toMatchObject({
				primary,
				selection: { account: null, differentAccount: false, lead },
			});
			// Creating is already one of the two actions.
			expect(pending.approveNewAccount).toBeUndefined();
			expect(accounts.current).not.toHaveBeenCalled();
			pending.reject();
			await expect(call).rejects.toThrow();
		},
	);

	it.each([
		["a hint that is not an address", { loginHint: "maria@example.com" }],
		["a hint that is not a string", { loginHint: { address: MARIA } }],
		["an unknown prompt", { prompt: "none" }],
		["a prompt that is not a string", { prompt: ["create"] }],
	])("ignores %s", async (_, hints) => {
		const { connect, screen } = harness({ signedIn: ana });
		const call = connect(hints);
		const pending = await screen("connect");
		expect(pending.offer.selection).toEqual({
			account: ana,
			differentAccount: false,
			prompt: null,
			lead: "primary",
		});
		pending.approve();
		await expect(call).resolves.toEqual([ANA]);
	});

	it("does not offer to continue a session wallet-api refuses", async () => {
		const { connect, screen } = harness({ signedIn: "signed-out" });
		const call = connect();
		const pending = await screen("connect");
		expect(pending.offer).toMatchObject({
			primary: "default",
			selection: { account: null },
		});
		pending.reject();
		await expect(call).rejects.toThrow();
	});

	it("asks for a passkey when signing in after a refused session, whose account the provider may still hold", async () => {
		const { connect, screen, signIns } = harness({
			signedIn: "signed-out",
			connects: [MARIA],
		});
		const call = connect();
		// "Sign in with my passkey", on a device not known to hold one.
		(await screen("connect")).approveAlternative?.();
		await expect(call).resolves.toEqual([MARIA]);
		expect(signIns).toEqual([{ choice: "other-passkey" }]);
	});

	it("keeps the screen for the connect while it reads who is signed in", async () => {
		const { send, connect, screen, accounts } = harness({
			signedIn: ana,
			connected: true,
		});
		let answer: (account: SignedInAccount) => void = () => {};
		vi.mocked(accounts.current).mockReturnValueOnce(
			new Promise((resolve) => {
				answer = resolve;
			}),
		);
		const call = connect();
		await vi.waitFor(() => expect(accounts.current).toHaveBeenCalledOnce());
		await expect(
			send("personal_sign", ["0x68656c6c6f", ANA]),
		).rejects.toMatchObject({ code: RPC_ERRORS.INTERNAL });
		await expect(send("giano_openWalletManagement")).rejects.toMatchObject({
			code: RPC_ERRORS.INTERNAL,
		});
		await expect(connect()).rejects.toMatchObject({
			code: RPC_ERRORS.INTERNAL,
		});
		answer(ana);
		(await screen("connect")).approve();
		await expect(call).resolves.toEqual([ANA]);
	});

	it("still offers to continue a session whose account cannot be read", async () => {
		const { connect, screen } = harness({ signedIn: "unreadable" });
		const call = connect({ loginHint: MARIA });
		const pending = await screen("connect");
		expect(pending.offer).toMatchObject({
			primary: "session",
			selection: { account: null, differentAccount: false, lead: "primary" },
		});
		pending.reject();
		await expect(call).rejects.toThrow();
	});

	it("shows an app-provided passkey name with a session too, now that it offers creation", async () => {
		const { connect, screen, signIns } = harness({
			signedIn: ana,
			connects: [NEW],
			appPasskeyBrand: "Brand",
		});
		const call = connect({ passkeyUserName: "Maria", prompt: "create" });
		const pending = await screen("connect");
		expect(pending.offer.newPasskeyName).toBe("Brand · Maria");
		pending.approveNewAccount?.();
		await expect(call).resolves.toEqual([NEW]);
		expect(signIns).toEqual([{ choice: "new", passkeyName: "Brand · Maria" }]);
	});
});

describe("a wallet without account selection", () => {
	it("offers a new account when wallet-api refuses the stored session, as after an application's signOut()", async () => {
		const { connect, screen, signIns } = harness({
			enabled: false,
			signedIn: "signed-out",
			connects: [NEW],
		});
		const call = connect();
		const pending = await screen("connect");
		expect(pending.offer).toEqual({
			primary: "default",
			alternative: "held-passkey",
		});
		pending.approve();
		await expect(call).resolves.toEqual([NEW]);
		expect(signIns).toHaveLength(1);
	});

	it.each([
		["accepts", accountOf(ANA, "a")],
		["does not answer for", "unreadable"],
	] as const)(
		"offers to continue a session wallet-api %s",
		async (_, signedIn) => {
			const { connect, screen } = harness({ enabled: false, signedIn });
			const call = connect();
			const pending = await screen("connect");
			expect(pending.offer).toEqual({
				primary: "session",
				alternative: "other-passkey",
			});
			pending.reject();
			await expect(call).rejects.toThrow();
		},
	);
});

describe("what each action does with a session", () => {
	it.each([
		["approve", null],
		["approveAlternative", "other-passkey"],
		["approveNewAccount", "new"],
	] as const)("%s", async (action, choice) => {
		const { connect, screen, signIns } = harness({
			signedIn: accountOf(ANA, "a"),
		});
		const call = connect();
		(await screen("connect"))[action]?.();
		await expect(call).resolves.toEqual([ANA]);
		expect(signIns).toEqual([{ choice }]);
	});
});

describe("an account the application did not expect", () => {
	it("is shown before the application hears of it, and 'Try again' asks for another passkey", async () => {
		const { connect, screen, signIns, grants, requests } = harness({
			connects: [ANA, MARIA],
		});
		let settled = false;
		const call = connect({ loginHint: MARIA }).finally(() => {
			settled = true;
		});
		(await screen("connect")).approveAlternative?.();

		const mismatch = await screen("account-mismatch");
		expect(mismatch.notice).toEqual({
			expected: MARIA,
			account: accountOf(ANA, "signed-in-now"),
		});
		expect(settled).toBe(false);
		expect(grants.has(DAPP)).toBe(false);

		mismatch.approve();
		await expect(call).resolves.toEqual([MARIA]);
		expect(signIns).toEqual([
			{ choice: "existing" },
			{ choice: "other-passkey" },
		]);
		expect(grants.has(DAPP)).toBe(true);
		expect(requests.current).toBeNull();
	});

	it("is shown again when the second passkey is wrong too", async () => {
		const { connect, screen } = harness({ connects: [ANA, ANA, MARIA] });
		const call = connect({ loginHint: MARIA });
		(await screen("connect")).approve();
		(await screen("account-mismatch")).approve();
		(await screen("account-mismatch")).approve();
		await expect(call).resolves.toEqual([MARIA]);
	});

	it("can be connected anyway: the hint does not decide", async () => {
		const { connect, screen, grants } = harness({ connects: [ANA] });
		const call = connect({ loginHint: MARIA });
		(await screen("connect")).approve();
		(await screen("account-mismatch")).approveAlternative();
		await expect(call).resolves.toEqual([ANA]);
		expect(grants.has(DAPP)).toBe(true);
	});

	it("connects nothing when the user cancels, and never reaches the application as an event", async () => {
		// The application holds a grant already, so accountsChanged would be relayed to it.
		const { connect, screen, sendEvent, signIns } = harness({
			connected: true,
			connects: [ANA],
		});
		const call = connect({ loginHint: MARIA });
		(await screen("connect")).approve();
		(await screen("account-mismatch")).reject();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.USER_REJECTED,
		});
		expect(signIns).toHaveLength(1);
		expect(sendEvent).not.toHaveBeenCalled();
	});

	it("is not shown twice to a user who continues with the account they were warned about", async () => {
		const { connect, screen, requests } = harness({
			signedIn: accountOf(ANA, "a"),
			connects: [ANA],
		});
		const call = connect({ loginHint: MARIA });
		(await screen("connect")).approve();
		await expect(call).resolves.toEqual([ANA]);
		expect(requests.current).toBeNull();
	});

	it("is shown when continuing gives another account than the one on the screen", async () => {
		// Another tab signed in with a third account while the screen was open.
		const { connect, screen } = harness({
			signedIn: accountOf(ANA, "a"),
			connects: [NEW],
		});
		const call = connect({ loginHint: MARIA });
		(await screen("connect")).approve();
		(await screen("account-mismatch")).approveAlternative();
		await expect(call).resolves.toEqual([NEW]);
	});

	it("waits for another request's screen, and does not fail the connect", async () => {
		const { send, connect, screen, accounts } = harness({ connects: [ANA] });
		let answer: (account: SignedInAccount) => void = () => {};
		vi.mocked(accounts.current).mockReturnValueOnce(
			new Promise((resolve) => {
				answer = resolve;
			}),
		);
		const call = connect({ loginHint: MARIA });
		(await screen("connect")).approve();
		// Signed in; the screen is free while the host reads the account.
		await vi.waitFor(() => expect(accounts.current).toHaveBeenCalledOnce());
		const manage = send("giano_openWalletManagement");
		const view = await screen("manage");
		answer(accountOf(ANA, "a"));
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect((await screen("manage")).kind).toBe("manage");
		view.close();
		await expect(manage).resolves.toBeNull();

		(await screen("account-mismatch")).approveAlternative();
		await expect(call).resolves.toEqual([ANA]);
	});

	it("is not checked for an account the application asked to create", async () => {
		const { connect, screen, requests } = harness({ connects: [NEW] });
		const call = connect({ loginHint: MARIA, prompt: "create" });
		(await screen("connect")).approve();
		await expect(call).resolves.toEqual([NEW]);
		expect(requests.current).toBeNull();
	});

	it("answers 4001 when the second passkey prompt is cancelled, and connects nothing", async () => {
		const { connect, screen, grants } = harness({
			connects: [
				ANA,
				Object.assign(new Error("not allowed"), { name: "NotAllowedError" }),
			],
		});
		const call = connect({ loginHint: MARIA });
		(await screen("connect")).approve();
		(await screen("account-mismatch")).approve();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.USER_REJECTED,
		});
		expect(grants.has(DAPP)).toBe(false);
	});

	it("relays account changes again after the connect", async () => {
		const { connect, screen, sendEvent } = harness({
			connected: true,
			connects: [MARIA, ANA],
		});
		const checked = connect({ loginHint: MARIA });
		(await screen("connect")).approve();
		await checked;
		expect(sendEvent).not.toHaveBeenCalled();
		const unchecked = connect();
		(await screen("connect")).approve();
		await unchecked;
		expect(sendEvent).toHaveBeenCalledWith("accountsChanged", [ANA]);
	});
});

describe("a wallet whose UI did not declare the 'account-mismatch' screen", () => {
	it("connects as before, whatever the application sends", async () => {
		const { connect, screen } = harness({
			signedIn: accountOf(ANA, "a"),
			enabled: false,
		});
		const call = connect({ loginHint: MARIA, prompt: "create" });
		const pending = await screen("connect");
		expect(pending.offer).toEqual({
			primary: "session",
			alternative: "other-passkey",
		});
		expect(pending.approveNewAccount).toBeUndefined();
		pending.approve();
		await expect(call).resolves.toEqual([ANA]);
	});
});

describe("createHostAccounts", () => {
	afterEach(() => vi.unstubAllGlobals());

	const ended = vi.fn();
	const runtime = fakeRuntime({
		injection: { getSessionToken: () => "tok", onUnauthorized: ended },
	});
	const json = (body: unknown, status = 200) =>
		new Response(JSON.stringify(body), { status });
	const stub = (me: () => Promise<Response>, list: () => Promise<Response>) =>
		vi.stubGlobal(
			"fetch",
			vi.fn((url: string) => (url.endsWith("/v1/me") ? me() : list())),
		);
	const ME = { walletAddress: ANA, credentialId: "cred-1" };
	const never = () => new Promise<Response>(() => {});

	it("gives the session's address and its passkey", async () => {
		const row = { credentialId: "cred-1", name: "Laptop" };
		stub(
			async () => json(ME),
			async () => json({ credentials: [{ credentialId: "x" }, row] }),
		);
		await expect(
			createHostAccounts("https://api.test").current(runtime),
		).resolves.toEqual({ address: ANA, credential: row });
	});

	it.each([
		["fails", async () => json({}, 500)],
		["stalls", never],
	])("gives the address alone when the passkey list %s", async (_, list) => {
		stub(async () => json(ME), list);
		await expect(
			createHostAccounts("https://api.test", 20).current(runtime),
		).resolves.toEqual({ address: ANA, credential: null });
	});

	it("says signed out when wallet-api refuses the session, without ending it", async () => {
		stub(
			async () => json({}, 401),
			async () => json({}, 401),
		);
		await expect(
			createHostAccounts("https://api.test").current(runtime),
		).resolves.toBe("signed-out");
		expect(ended).not.toHaveBeenCalled();
	});

	it.each([
		["is down", async () => json({}, 503)],
		["stalls", never],
	])("gives nothing when wallet-api %s", async (_, me) => {
		stub(me, async () => json({ credentials: [] }));
		await expect(
			createHostAccounts("https://api.test", 20).current(runtime),
		).resolves.toBeNull();
	});

	it.each([
		["refuses the session", async () => json({}, 401), true],
		["accepts it", async () => json(ME), false],
		["is down", async () => json({}, 503), false],
		["stalls", never, false],
	])("createHostSessionRefused, when wallet-api %s", async (_, me, refused) => {
		stub(me, async () => json({ credentials: [] }));
		await expect(
			createHostSessionRefused("https://api.test", 20)(runtime),
		).resolves.toBe(refused);
		expect(ended).not.toHaveBeenCalled();
	});
});
