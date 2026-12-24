import {
	type DepositPasskeyParameters,
	type MemberInvite,
	type MemberInviteState,
	ownerFingerprint,
	publicKeyOwnerBytes,
	type RegistryCredential,
	type UnsavedAddition,
	type WalletManagementApi,
} from "@appliedblockchain/giano-wallet-core";
import { type Hex, pad } from "viem";
import { expect, vi } from "vitest";
import {
	createManagementController,
	type ManagementFlow,
} from "../../src/management/controller";
import type { SponsorshipPreflight, WalletRuntime } from "../../src/runtimes";
import { chainIdentity, fakeRuntime, fakeRuntimes } from "./fake-runtime";

export const WALLET = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" as const;

export const keyA = {
	x: pad("0x0a", { size: 32 }) as Hex,
	y: pad("0x1a", { size: 32 }) as Hex,
};
export const keyB = {
	x: pad("0x0b", { size: 32 }) as Hex,
	y: pad("0x1b", { size: 32 }) as Hex,
};
export const bytesA = publicKeyOwnerBytes(keyA.x, keyA.y);
export const bytesB = publicKeyOwnerBytes(keyB.x, keyB.y);

export const credentialA: RegistryCredential = {
	credentialId: "cred-a",
	walletAddress: WALLET,
	name: "My passkey",
	publicKeyX: keyA.x,
	publicKeyY: keyA.y,
	transports: ["internal"],
	createdAt: "2026-01-01T00:00:00Z",
	removedAt: null,
};

export type ChainState = {
	deployed: boolean;
	/** null entries are removal holes — indices are never reused (WM-02). */
	owners: (Hex | null)[];
	unreachable?: boolean;
	/**
	 * The signed-in passkey was added as an owner: the provider holds no account until it is
	 * restored, and it cannot restore one on a chain where the account is not deployed.
	 */
	addedOwner?: boolean;
};

export type Harness = ReturnType<typeof harness>;

export function harness({
	chains = { 31337: { deployed: true, owners: [bytesA, bytesB] } } as Record<
		number,
		ChainState
	>,
	credentials = [credentialA] as RegistryCredential[],
	preflight = { state: "sponsored" } as SponsorshipPreflight,
	/** Per chain, over `preflight`. */
	preflights = {} as Record<number, SponsorshipPreflight>,
	session = "token" as string | null,
	invitesEnabled = false,
	invites = [] as MemberInvite[],
	/** Null gives the controller none, so it falls back to the page's origin. */
	walletOrigin = "https://wallet.example" as string | null,
	inviteStates = ["open"] as MemberInviteState[],
	/** What /v1/me says of the fingerprint check, and what the invite's status tells the member. */
	fingerprintCheck = { tenant: {}, member: true } as {
		tenant: { fingerprintCheck?: boolean };
		member: boolean;
	},
	/** Runs wallet-core's real deposit, so its passkey ceremony reaches navigator.credentials. */
	realDeposit = false,
} = {}) {
	/** Ordered record of everything consequential, for ordering assertions. */
	const events: string[] = [];
	let sessionToken = session;
	const sessionEndedListeners = new Set<(reason: string) => void>();
	/** Plays wallet-api refusing the session, as the injection reports it (G5). */
	const endSession = (reason: string) => {
		sessionToken = null;
		for (const listener of sessionEndedListeners) listener(reason);
	};
	let logoutAllConfirmed = true;
	let logoutAllRefused = false;

	const runtimeCache = new Map<number, WalletRuntime>();
	const runtimeFor = (chainId: number): WalletRuntime => {
		const cached = runtimeCache.get(chainId);
		if (cached) return cached;
		const chain = chains[chainId];
		// The account the provider holds is the wallet's own: ensureAccount checks the address.
		let smartAccount: { address: string } | null = chain.addedOwner
			? null
			: { address: WALLET };
		const runtime = fakeRuntime({
			...chainIdentity(chainId),
			factoryAddress: "0x1111111111111111111111111111111111111111",
			injection: {
				getSessionToken: () => sessionToken,
				encodeUserId: vi.fn(async () => new Uint8Array(37)),
				logout: vi.fn(async () => {
					events.push("logout");
					sessionToken = null;
				}),
				signInWithExistingPasskey: vi.fn(async () => ({
					walletAddress: WALLET,
				})),
				logoutAll: vi.fn(async () => {
					events.push("logout-all");
					// as the injection plays it: wallet-api's 401 ends the session as refused first
					if (logoutAllRefused) endSession("unauthorized");
					endSession("logout-all");
					return logoutAllConfirmed && !logoutAllRefused;
				}),
				onUnauthorized: vi.fn(() => endSession("unauthorized")),
				onSessionEnded: (listener: (reason: string) => void) => {
					sessionEndedListeners.add(listener);
					return () => sessionEndedListeners.delete(listener);
				},
			},
			provider: {
				getSmartAccount: () => smartAccount,
				on: vi.fn(),
				request: vi.fn(
					async ({
						method,
						params,
					}: {
						method: string;
						params?: unknown[];
					}) => {
						if (method === "giano_restoreAccount") {
							if (!chain.deployed)
								throw new Error(
									"A passkey added as an owner can connect only to a deployed account.",
								);
							smartAccount = { address: WALLET };
							return [WALLET];
						}
						if (method === "giano_clearAccount") {
							events.push(`clear:${chainId}`);
							smartAccount = null;
							return null;
						}
						if (method === "eth_sendTransaction") {
							events.push(
								`send:${chainId}:${(params as [{ data: Hex }])[0].data}`,
							);
							return "0xhash";
						}
						if (method === "giano_waitForUserOperationReceipt") {
							events.push(`receipt:${chainId}`);
							return { success: true };
						}
						return undefined;
					},
				),
			},
			publicClient: {
				getCode: async () => {
					if (chain.unreachable) throw new Error("chain unreachable");
					return chain.deployed ? "0x6001" : undefined;
				},
				readContract: async ({
					functionName,
					args,
				}: {
					functionName: string;
					args?: [bigint];
				}) => {
					if (chain.unreachable) throw new Error("chain unreachable");
					if (functionName === "nextOwnerIndex")
						return BigInt(chain.owners.length);
					if (!args) throw new Error(`${functionName} called without args`);
					return chain.owners[Number(args[0])] ?? "0x";
				},
			},
			isAccountDeployed: async () => chain.deployed,
			checkSponsorship: vi.fn(async () => {
				events.push(`preflight:${chainId}`);
				return preflights[chainId] ?? preflight;
			}),
			externalUserId: "user",
		});
		runtimeCache.set(chainId, runtime);
		return runtime;
	};

	const runtimes = fakeRuntimes({
		chainIds: Object.keys(chains).map(Number),
		runtimeFor,
	});

	const inviteStatus = vi.fn(async () =>
		inviteStates.length > 1 ? inviteStates.shift() : inviteStates[0],
	);
	const api = {
		me: vi.fn(async () => ({
			externalUserId: "user",
			walletAddress: WALLET,
			credentialId: "cred-a",
			tenant: {
				memberInvites: {
					enabled: invitesEnabled,
					ttlSeconds: 604800,
					...fingerprintCheck.tenant,
				},
			},
		})),
		listInvites: vi.fn(async () => invites),
		openInvite: vi.fn(async () => {
			events.push("invite:open");
			return {
				id: "invite-1",
				inviteToken: "test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx",
				expiresAt: "2026-01-08T00:00:00Z",
			};
		}),
		inviteStatus,
		readInvite: vi.fn(async (..._token: unknown[]) => ({
			state: await inviteStatus(),
			// Read at each call, so a test can change it while the member waits.
			fingerprintCheck: fingerprintCheck.member,
		})),
		listCredentials: vi.fn(async () => credentials),
		renameCredential: vi.fn(async () => ({ ok: true, name: "renamed" })),
		markCredentialRemoved: vi.fn(async () => {
			events.push("registry:mark-removed");
			return { ok: true, removedCurrentSession: false };
		}),
		openPendingAddition: vi.fn(async () => {
			events.push("slot:open");
			return {
				id: "slot-1",
				claimCode: "AB3D9KFM",
				expiresAt: "2026-01-01T00:05:00Z",
			};
		}),
		listUnsavedAdditions: vi.fn(async () => [] as UnsavedAddition[]),
		// An invite reads back as listed; any other slot as a fresh device slot.
		getPendingAddition: vi.fn(async (id: string) => {
			const invite = invites.find((row) => row.id === id);
			return invite
				? {
						id,
						status: invite.status,
						expiresAt: invite.expiresAt,
						publicKey: invite.publicKey,
					}
				: {
						id: "slot-1",
						status: "open",
						expiresAt: "2026-01-01T00:05:00Z",
						publicKey: null,
					};
		}),
		declinePendingAddition: vi.fn(async () => {
			events.push("slot:decline");
			return { ok: true };
		}),
		completePendingAddition: vi.fn(async () => {
			events.push("registry:bind");
			return { ok: true, credentialId: "cred-b" };
		}),
		claimPendingAddition: vi.fn(),
		fillPendingAddition: vi.fn(),
		recordOwnerEvent: vi.fn(async () => {
			events.push("registry:owner-event");
			return { ok: true };
		}),
	} as unknown as WalletManagementApi;

	const depositPasskey = vi.fn(
		async (_parameters: DepositPasskeyParameters) => {
			events.push("ceremony:create-passkey");
			return {
				publicKey: keyB,
				fingerprint: ownerFingerprint(bytesB),
				walletAddress: WALLET,
				label: _parameters.inviteToken ? "Maria (maria@example.com)" : null,
			};
		},
	);

	const controller = createManagementController({
		runtimes,
		config: { walletApiUrl: "/api", branding: { name: "Test Wallet" } },
		pollIntervalMs: 5,
		walletOrigin: walletOrigin ?? undefined,
		internals: {
			api,
			depositPasskey: realDeposit ? undefined : depositPasskey,
		},
	});

	return {
		controller,
		api,
		events,
		depositPasskey,
		runtimeFor,
		chains,
		endSession,
		failLogoutAll: () => {
			logoutAllConfirmed = false;
		},
		/** wallet-api had already ended the session the sign-out everywhere carried. */
		refuseLogoutAll: () => {
			logoutAllRefused = true;
		},
		/** Plays a passkey sign-in issuing a fresh session. */
		issueSession: () => {
			sessionToken = "token-2";
		},
		watchers: () => sessionEndedListeners.size,
	};
}

export async function settle(predicate: () => boolean) {
	await vi.waitFor(() => expect(predicate()).toBe(true), { timeout: 2000 });
}

export const flowIs = (h: Harness, type: string, step?: string) => () =>
	h.controller.state.flow?.type === type &&
	(step === undefined ||
		(h.controller.state.flow as { step?: string }).step === step);

/** Adds a passkey on this device through to the flow's last step. */
export const approveSameDeviceAdd = async (h: Harness) => {
	await h.controller.load();
	h.controller.startAddThisDevice();
	await settle(flowIs(h, "add", "confirm-fingerprint"));
	(
		h.controller.state.flow as Extract<
			ManagementFlow,
			{ step: "confirm-fingerprint" }
		>
	).approve();
	await settle(flowIs(h, "add", "done"));
	return h.controller.state.flow as Extract<
		ManagementFlow,
		{ type: "add"; step: "done" }
	>;
};

/** The add flow's last step, as the controller holds it now. */
export const doneFlow = (h: Harness) =>
	h.controller.state.flow as Extract<
		ManagementFlow,
		{ type: "add"; step: "done" }
	>;
