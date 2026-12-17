/**
 * The 'created' screen after a connect that created a wallet (openspec passkey-naming-ux D2).
 */
import { describe, expect, it, vi } from "vitest";
import { createConnectionGrants } from "../src/grants";
import { createHostRequestHandler, type HostNewPasskeys } from "../src/host";
import { createRequestStore, type PasskeyCreatedNotice } from "../src/requests";
import type {
	NewPasskeyRegistration,
	WalletRuntime,
	WalletRuntimes,
} from "../src/runtimes";
import { pendingOf } from "./helpers";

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
}) {
	let registration: NewPasskeyRegistration | null = options.stale ?? null;
	const runtime = {
		chainId: 31337,
		chainName: "Chain 31337",
		injection: {
			getSessionToken: () => null,
			isWalletApiUrl: () => false,
		},
		provider: {
			getSmartAccount: () => null,
			on: vi.fn(),
			request: vi.fn(async ({ method }: { method: string }) => {
				if (method === "eth_requestAccounts") {
					if (options.registers)
						registration = { credentialId: "cred-1", walletAddress: WALLET };
					return [WALLET];
				}
				return undefined;
			}),
		},
	} as unknown as WalletRuntime;
	const runtimes: WalletRuntimes = {
		servedChainIds: [31337],
		runtimeFor: () => runtime,
		descriptorFor: () => ({}) as never,
		takeRegistration: () => {
			const taken = registration;
			registration = null;
			return taken;
		},
	};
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
		const notice = pendingOf(requests).params as PasskeyCreatedNotice;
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

		pendingOf(requests).approve();
		await expect(result).resolves.toEqual([WALLET]);
	});

	it("still returns the accounts when the user closes it with reject", async () => {
		const { connect, requests } = harness({
			registers: true,
			newPasskeys: newPasskeys(),
		});
		const result = connect();
		await approveConnect(requests);
		await vi.waitFor(() => expect(requests.current?.kind).toBe("created"));

		pendingOf(requests).reject();

		await expect(result).resolves.toEqual([WALLET]);
	});

	it("opens the management view on 'Add a backup', and returns once it is closed", async () => {
		const { connect, requests } = harness({
			registers: true,
			newPasskeys: newPasskeys(),
		});
		const result = connect();
		await approveConnect(requests);
		await vi.waitFor(() => expect(requests.current?.kind).toBe("created"));

		pendingOf(requests).approveAlternative?.();
		await vi.waitFor(() => expect(requests.current?.kind).toBe("manage"));
		pendingOf(requests).approve();

		await expect(result).resolves.toEqual([WALLET]);
	});

	it("is shown without storage details when the registry cannot be read", async () => {
		const { connect, requests } = harness({
			registers: true,
			newPasskeys: newPasskeys({ credential: async () => null }),
		});
		const result = connect();
		await approveConnect(requests);

		await vi.waitFor(() => expect(requests.current?.kind).toBe("created"));
		expect(
			(pendingOf(requests).params as PasskeyCreatedNotice).credential,
		).toBeNull();
		pendingOf(requests).approve();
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

	it("is not shown when the host did not enable it", async () => {
		const { connect, requests } = harness({ registers: true });
		const result = connect();
		await approveConnect(requests);

		await expect(result).resolves.toEqual([WALLET]);
		expect(requests.current).toBeNull();
	});
});
