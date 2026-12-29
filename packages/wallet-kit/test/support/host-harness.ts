import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import { type Address, encodeFunctionData, type Hex } from "viem";
import { type Mock, vi } from "vitest";
import { createConnectionGrants } from "../../src/grants";
import { createHostRequestHandler, type HostInvites } from "../../src/host";
import { createRequestStore } from "../../src/requests";
import { chainIdentity, fakeRuntime, fakeRuntimes } from "./fake-runtime";

export const ACCOUNT: Address = "0x1111111111111111111111111111111111111111";
export const DAPP_CONTRACT: Address =
	"0x2222222222222222222222222222222222222222";
export const ADD_OWNER: Hex = encodeFunctionData({
	abi: gianoSmartWalletAbi,
	functionName: "addOwnerAddress",
	args: ["0x3333333333333333333333333333333333333333"],
});

export const execute = (target: Address, data: Hex = "0x"): Hex =>
	encodeFunctionData({
		abi: gianoSmartWalletAbi,
		functionName: "execute",
		args: [target, 0n, data],
	});

export const executeBatch = (calls: { target: Address; data: Hex }[]): Hex =>
	encodeFunctionData({
		abi: gianoSmartWalletAbi,
		functionName: "executeBatch",
		args: [calls.map((call) => ({ ...call, value: 0n }))],
	});

/** A user operation whose callData only calls a dApp contract. */
export const dappUserOp = () => ({
	sender: ACCOUNT,
	callData: execute(DAPP_CONTRACT),
});

export type FakeOptions = {
	account?: boolean;
	restore?: boolean;
	connectResult?: unknown;
	/** Thrown by eth_requestAccounts instead of answering, as a failed sign-in would. */
	connectError?: Error;
	/** The wallet-api session this device holds; none by default. */
	session?: string | null;
};

/** A user operation's calls that only call a dApp contract, as eth_prepareUserOperation takes them. */
export const DAPP_CALL = [[{ to: DAPP_CONTRACT, data: "0x" }]];

export function hostRuntime(
	chainId: number,
	{
		account = true,
		restore = true,
		connectResult = ["0xabc"],
		connectError,
		session = null,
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
	const runtime = fakeRuntime({
		...chainIdentity(chainId),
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
	});
	/** Changes the account the provider reports, as a revoke or a restore would. */
	const setAccount = (address: Address | null) => {
		accountAddress = address;
	};
	return { runtime, calls, setAccount, emit, connectChoices };
}

export const DAPP = "https://app.test";

export function harness(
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
	const { runtime, calls, setAccount, emit, connectChoices } = hostRuntime(
		chainId,
		runtimeOptions,
	);
	const runtimes = fakeRuntimes({
		chainIds: [chainId],
		runtimeFor: (id) => {
			if (id !== chainId) throw new Error(`does not serve ${id}`);
			return runtime;
		},
		descriptorFor: () => ({ chainId, name: `Chain ${chainId}` }) as never,
	});
	const requests = createRequestStore();
	const grants = createConnectionGrants(null);
	if (connected) grants.grant(DAPP);
	const sendEvent: Mock = vi.fn();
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
	};
}
