/**
 * The 'created' screen after a connect that created a wallet (openspec passkey-naming-ux D2).
 */
import { describe, expect, it, vi } from "vitest";
import { createConnectionGrants } from "../../src/grants";
import {
	createHostNewPasskeys,
	createHostRequestHandler,
	type HostNewPasskeys,
} from "../../src/host";
import { createRequestStore } from "../../src/requests";
import type { NewPasskeyRegistration } from "../../src/runtimes";
import { pendingOf } from "../helpers";
import {
	chainIdentity,
	fakeRuntime,
	fakeRuntimes,
} from "../support/fake-runtime";

const WALLET = "0x897c000000000000000000000000000000002b83" as const;
const DAPP = "https://app.test";
const CREDENTIAL = {
	credentialId: "cred-1",
	walletAddress: WALLET,
	name: null,
	storage: { provider: "Google Password Manager", synced: true },
	addedFrom: { device: "Mac", browser: "Chrome" },
} as never;

function harness(options: {
	/** Whether the connect registers a new passkey, as creating a wallet does. */
	registers?: boolean;
	/** A registration left over from an earlier, failed connect. */
	stale?: NewPasskeyRegistration;
	newPasskeys?: HostNewPasskeys | undefined;
	/** Holds the first connect after it registered, as account setup does after registration. */
	gate?: Promise<void>;
}) {
	let registration: NewPasskeyRegistration | null = options.stale ?? null;
	let connects = 0;
	const runtime = fakeRuntime({
		...chainIdentity(31337),
		injection: {
			getSessionToken: () => null,
			isWalletApiUrl: () => false,
		},
		provider: {
			getSmartAccount: () => null,
			on: vi.fn(),
			request: vi.fn(async ({ method }: { method: string }) => {
				if (method === "eth_requestAccounts") {
					const first = connects++ === 0;
					if (options.registers && first)
						registration = { credentialId: "cred-1", walletAddress: WALLET };
					if (first && options.gate) await options.gate;
					return [WALLET];
				}
				return undefined;
			}),
		},
	});
	const runtimes = fakeRuntimes({
		chainIds: [31337],
		runtimeFor: () => runtime,
		descriptorFor: () => ({}) as never,
		takeRegistration: () => {
			const taken = registration;
			registration = null;
			return taken;
		},
	});
	const requests = createRequestStore();
	const handler = createHostRequestHandler({
		runtimes,
		requests,
		grants: createConnectionGrants(null),
		...(options.newPasskeys ? { newPasskeys: options.newPasskeys } : {}),
	});
	const connect = () =>
		handler("eth_requestAccounts", [], { dappOrigin: DAPP, chainId: 31337 });
	return { connect, requests };
}

function newPasskeys(overrides: Partial<HostNewPasskeys> = {}) {
	return {
		credential: vi.fn(async () => CREDENTIAL),
		rename: vi.fn(async () => true),
		...overrides,
	} satisfies HostNewPasskeys;
}

/** Approves the connect screen, then waits for the next screen (or none). */
async function approveConnect(requests: ReturnType<typeof createRequestStore>) {
	await vi.waitFor(() => expect(requests.current?.kind).toBe("connect"));
	pendingOf(requests).approve();
}

describe("the 'created' screen", () => {
	it("is shown after a connect that created a wallet, before the application hears back", async () => {
		const api = newPasskeys();
		const { connect, requests } = harness({
			registers: true,
			newPasskeys: api,
		});
		let settled = false;
		const result = connect().then((accounts) => {
			settled = true;
			return accounts;
		});
		await approveConnect(requests);

		await vi.waitFor(() => expect(requests.current?.kind).toBe("created"));
		expect(settled).toBe(false);
		const notice = pendingOf(requests, "created").notice;
		expect(notice).toMatchObject({
			walletAddress: WALLET,
			credentialId: "cred-1",
			credential: CREDENTIAL,
		});
		await expect(notice.rename("Work laptop")).resolves.toBe(true);
		expect(api.rename).toHaveBeenCalledWith(
			expect.anything(),
			"cred-1",
			"Work laptop",
		);

		pendingOf(requests, "created").close();
		await expect(result).resolves.toEqual([WALLET]);
	});

	it("cannot be refused: closing is its only action, and the connect still returns the accounts", async () => {
		const { connect, requests } = harness({
			registers: true,
			newPasskeys: newPasskeys(),
		});
		const result = connect();
		await approveConnect(requests);
		await vi.waitFor(() => expect(requests.current?.kind).toBe("created"));

		const created = pendingOf(requests, "created");
		expect(created).not.toHaveProperty("approve");
		expect(created).not.toHaveProperty("reject");
		created.close();

		await expect(result).resolves.toEqual([WALLET]);
	});

	it("offers no way into the management view while the connect waits", async () => {
		const { connect, requests } = harness({
			registers: true,
			newPasskeys: newPasskeys(),
		});
		const result = connect();
		await approveConnect(requests);
		await vi.waitFor(() => expect(requests.current?.kind).toBe("created"));

		expect(Object.keys(pendingOf(requests, "created"))).not.toContain(
			"approveAlternative",
		);
		pendingOf(requests, "created").close();

		await expect(result).resolves.toEqual([WALLET]);
		expect(requests.current).toBeNull();
	});

	it("is shown without storage details when the registry cannot be read", async () => {
		const { connect, requests } = harness({
			registers: true,
			newPasskeys: newPasskeys({ credential: async () => null }),
		});
		const result = connect();
		await approveConnect(requests);

		await vi.waitFor(() => expect(requests.current?.kind).toBe("created"));
		expect(pendingOf(requests, "created").notice.credential).toBeNull();
		pendingOf(requests, "created").close();
		await result;
	});

	it("is not shown after a sign-in, nor for a registration an earlier connect left", async () => {
		const { connect, requests } = harness({
			registers: false,
			stale: { credentialId: "old", walletAddress: WALLET },
			newPasskeys: newPasskeys(),
		});
		const result = connect();
		await approveConnect(requests);

		await expect(result).resolves.toEqual([WALLET]);
		expect(requests.current).toBeNull();
	});

	it("is kept for its own connect when a second connect is approved meanwhile", async () => {
		let open: () => void = () => {};
		const gate = new Promise<void>((resolve) => {
			open = resolve;
		});
		const { connect, requests } = harness({
			registers: true,
			newPasskeys: newPasskeys(),
			gate,
		});
		const first = connect();
		await approveConnect(requests);
		// The first connect has registered its passkey and is still setting up the account.
		const second = connect();
		await approveConnect(requests);

		open();
		await vi.waitFor(() => expect(requests.current?.kind).toBe("created"));
		expect(pendingOf(requests, "created").notice.credentialId).toBe("cred-1");
		pendingOf(requests, "created").close();

		await expect(first).resolves.toEqual([WALLET]);
		await expect(second).resolves.toEqual([WALLET]);
		expect(requests.current).toBeNull();
	});

	it("is not shown when the host did not enable it", async () => {
		const { connect, requests } = harness({ registers: true });
		const result = connect();
		await approveConnect(requests);

		await expect(result).resolves.toEqual([WALLET]);
		expect(requests.current).toBeNull();
	});
});

describe("createHostNewPasskeys", () => {
	it("gives up on a stalled registry read, so the screen still shows", async () => {
		vi.stubGlobal(
			"fetch",
			vi.fn(() => new Promise<Response>(() => {})),
		);
		try {
			const api = createHostNewPasskeys("https://api.test", 20);
			const runtime = fakeRuntime({
				injection: {
					getSessionToken: () => "tok",
					onUnauthorized: vi.fn(),
				},
			});
			await expect(api.credential(runtime, "cred-1")).resolves.toBeNull();
		} finally {
			vi.unstubAllGlobals();
		}
	});
});
