import {
	type DepositPasskeyParameters,
	encodeAddOwnerPublicKey,
	encodeRemoveOwnerAtIndex,
	type MemberInvite,
	type MemberInviteState,
	ownerFingerprint,
	publicKeyOwnerBytes,
	type RegistryCredential,
	SessionEndedError,
	type UnsavedAddition,
	type WalletManagementApi,
} from "@appliedblockchain/giano-wallet-core";
import { getAddress, type Hex, pad } from "viem";
import { describe, expect, it, vi } from "vitest";
import { ensureAccount } from "../src/management/apply-owner-change";
import {
	CLAIM_EXPIRED_GRACE_MS,
	createManagementController,
	INVITE_APPROVAL_WARNING,
	INVITE_APPROVAL_WARNING_NO_FINGERPRINT,
	type ManagementFlow,
	type OwnerRow,
} from "../src/management/controller";
import type {
	SponsorshipPreflight,
	WalletRuntime,
	WalletRuntimes,
} from "../src/runtimes";

const WALLET = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" as const;

const keyA = {
	x: pad("0x0a", { size: 32 }) as Hex,
	y: pad("0x1a", { size: 32 }) as Hex,
};
const keyB = {
	x: pad("0x0b", { size: 32 }) as Hex,
	y: pad("0x1b", { size: 32 }) as Hex,
};
const bytesA = publicKeyOwnerBytes(keyA.x, keyA.y);
const bytesB = publicKeyOwnerBytes(keyB.x, keyB.y);

const credentialA: RegistryCredential = {
	credentialId: "cred-a",
	walletAddress: WALLET,
	name: "My passkey",
	publicKeyX: keyA.x,
	publicKeyY: keyA.y,
	transports: ["internal"],
	createdAt: "2026-01-01T00:00:00Z",
	removedAt: null,
};

type ChainState = {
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

type Harness = ReturnType<typeof harness>;

function harness({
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
	walletOrigin = "https://wallet.example",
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
		const runtime = {
			chainId,
			chainName: `Chain ${chainId}`,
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
						if (method === "waitForUserOperationReceipt") {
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
		} as unknown as WalletRuntime;
		runtimeCache.set(chainId, runtime);
		return runtime;
	};

	const runtimes: WalletRuntimes = {
		servedChainIds: Object.keys(chains).map(Number),
		runtimeFor,
		descriptorFor: (chainId) =>
			({ chainId, name: `Chain ${chainId}` }) as never,
	};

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
		walletOrigin,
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

async function settle(predicate: () => boolean) {
	await vi.waitFor(() => expect(predicate()).toBe(true), { timeout: 2000 });
}

const flowIs = (h: Harness, type: string, step?: string) => () =>
	h.controller.flow?.type === type &&
	(step === undefined ||
		(h.controller.flow as { step?: string }).step === step);

describe("loading the set (WK-17, WM-01…WM-06)", () => {
	it("reads the owner set from the chain and joins the registry by owner bytes", async () => {
		const h = harness();
		await h.controller.load();
		const { state } = h.controller;
		expect(state.view).toBe("set");
		expect(state.walletAddress).toBe(WALLET);
		expect(state.owners).toHaveLength(2);
		expect(state.owners[0]).toMatchObject({
			name: "My passkey",
			credentialId: "cred-a",
			isCurrent: true,
			fingerprint: ownerFingerprint(bytesA),
		});
		// an on-chain owner the registry has no row for is still shown (WM-04, inverse case)
		expect(state.owners[1]).toMatchObject({
			name: null,
			credentialId: null,
			isCurrent: false,
		});
		expect(state.deployed).toBe(true);
	});

	it("carries where each passkey is stored onto its owner row, and null where the registry has no row (PS-1)", async () => {
		const storage = {
			provider: "Google Password Manager",
			synced: true,
			deviceType: "multiDevice" as const,
			aaguid: "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4",
		};
		const addedFrom = { device: "Mac", browser: "Chrome" };
		const h = harness({
			credentials: [{ ...credentialA, storage, addedFrom }],
		});
		await h.controller.load();
		expect(h.controller.state.owners[0].storage).toEqual(storage);
		expect(h.controller.state.owners[0].addedFrom).toEqual(addedFrom);
		expect(h.controller.state.owners[1].addedFrom).toBeNull();
		// the on-chain owner with no registry row has nothing to say about storage
		expect(h.controller.state.owners[1].storage).toBeNull();
	});

	it("leaves storage null for a registry row from a wallet-api that does not report it", async () => {
		const h = harness();
		await h.controller.load();
		expect(h.controller.state.owners[0].storage).toBeNull();
	});

	it("shows registry rows the chain does not back as strays, never omitted (WM-04)", async () => {
		const h = harness({
			chains: { 31337: { deployed: true, owners: [bytesB] } },
		});
		await h.controller.load();
		expect(h.controller.state.owners).toHaveLength(1);
		expect(h.controller.state.strays).toHaveLength(1);
		expect(h.controller.state.strays[0]).toMatchObject({
			credentialId: "cred-a",
			name: "My passkey",
		});
	});

	it("surfaces divergence between served chains as a problem (WM-06)", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, bytesB] },
				31338: { deployed: true, owners: [bytesA] },
			},
		});
		await h.controller.load();
		expect(h.controller.state.divergent).toBe(true);
	});

	it("reports an unreadable chain as its own state, never an empty list (WM-05)", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA], unreachable: true },
			},
		});
		await h.controller.load();
		expect(h.controller.state.view).toBe("unreadable");
		expect(h.controller.state.owners).toHaveLength(0);
		expect(h.controller.state.chains[0]).toMatchObject({
			deployed: null,
			error: expect.stringContaining("unreachable"),
		});
	});

	it("is signed-out without a session token (WM-57)", async () => {
		const h = harness({ session: null });
		await h.controller.load();
		expect(h.controller.state.view).toBe("signed-out");
	});
});

describe("adding a passkey (WM-14, WM-15, WM-20)", () => {
	it("pre-flights sponsorship BEFORE any passkey ceremony; a refusal costs no prompt (WM-68, WK-13)", async () => {
		const h = harness({
			preflight: {
				state: "refused",
				reason: "wallet-management-not-sponsored",
				message: "off",
				ruleResults: [],
			},
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "refused"));
		expect(h.controller.flow).toMatchObject({
			type: "refused",
			reason: "wallet-management-not-sponsored",
		});
		expect(h.depositPasskey).not.toHaveBeenCalled();
		expect(h.events.filter((event) => event.startsWith("send:"))).toHaveLength(
			0,
		);
	});

	it("goes on to the ceremony when the first chain refuses but a later one sponsors", async () => {
		const notOnThisChain: SponsorshipPreflight = {
			state: "refused",
			reason: "sponsorship-disabled",
			message: "this tenant is not registered on the paymaster",
			ruleResults: [{ rule: "paymaster-tenant", passed: false }],
		};
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: true, owners: [bytesA] },
			},
			preflights: { 31337: notOnThisChain },
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(() => h.depositPasskey.mock.calls.length > 0);
		expect(h.depositPasskey.mock.calls[0][0].userName).toBe("Test Wallet");
		expect(h.events).toContain("preflight:31338");
		expect(h.controller.flow?.type).not.toBe("refused");
	});

	it("refuses before the ceremony only when every chain refuses, reporting the tenant's own reason", async () => {
		const notOnThisChain: SponsorshipPreflight = {
			state: "refused",
			reason: "sponsorship-disabled",
			message: "this tenant is not registered on the paymaster",
			ruleResults: [{ rule: "paymaster-tenant", passed: false }],
		};
		const notSponsored: SponsorshipPreflight = {
			state: "refused",
			reason: "wallet-management-not-sponsored",
			message: "off",
			ruleResults: [],
		};
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: true, owners: [bytesA] },
			},
			preflights: { 31337: notOnThisChain, 31338: notSponsored },
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "refused"));
		expect(h.controller.flow).toMatchObject({
			type: "refused",
			reason: "wallet-management-not-sponsored",
		});
		expect(h.depositPasskey).not.toHaveBeenCalled();
	});

	it("counts no chain where the account is not deployed, since the change would not apply there (WM-46, WM-68)", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: false, owners: [] },
			},
			preflights: {
				31337: {
					state: "refused",
					reason: "sponsorship-disabled",
					message: "off on this chain",
					ruleResults: [],
				},
				31338: { state: "sponsored" },
			},
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "refused"));
		expect(h.controller.flow).toMatchObject({ reason: "sponsorship-disabled" });
		expect(h.events).not.toContain("preflight:31338");
		expect(h.depositPasskey).not.toHaveBeenCalled();
	});

	it("ends the session when any chain says it ended, even after another chain was unavailable", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: true, owners: [bytesA] },
			},
			preflights: {
				31337: { state: "unavailable", message: "timeout" },
				31338: { state: "session-ended" },
			},
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(() => h.controller.state.view === "signed-out");
		expect(h.controller.state.notice).toBe("session-ended");
		expect(h.depositPasskey).not.toHaveBeenCalled();
	});

	it("shows a refusal over another chain that was unavailable, rather than asking for a retry", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: true, owners: [bytesA] },
			},
			preflights: {
				31337: { state: "unavailable", message: "timeout" },
				31338: {
					state: "refused",
					reason: "wallet-management-not-sponsored",
					message: "off",
					ruleResults: [],
				},
			},
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "refused"));
		expect(h.controller.flow).toMatchObject({
			reason: "wallet-management-not-sponsored",
		});
		expect(h.depositPasskey).not.toHaveBeenCalled();
	});

	it("writes the chain before the registry binds, and binds only the chains that confirmed (WM-15, WK-18)", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: false, owners: [] }, // skipped: not deployed (WM-46)
			},
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));

		const confirm = h.controller.flow as Extract<
			ManagementFlow,
			{ step: "confirm-fingerprint" }
		>;
		confirm.setName("Backup");
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ step: "confirm-fingerprint" }
			>
		).approve();
		await settle(flowIs(h, "add", "done"));

		// ordering: ceremony → send → receipt → THEN the registry bind
		const bind = h.events.indexOf("registry:bind");
		expect(bind).toBeGreaterThan(h.events.indexOf("receipt:31337"));
		expect(h.api.completePendingAddition).toHaveBeenCalledWith("slot-1", {
			chainIds: [31337],
			name: "Backup",
		});

		const done = h.controller.flow as Extract<
			ManagementFlow,
			{ step: "done"; type: "add" }
		>;
		expect(done.ok).toBe(true);
		expect(done.appliedChainIds).toEqual([31337]);
		expect(done.chains.map((row) => row.state)).toEqual([
			"confirmed",
			"skipped",
		]);
	});

	it("skips an undeployed chain for a passkey added as an owner, rather than failing it (WM-46)", async () => {
		// The passkey cannot restore an account on a chain where the account is not deployed, so
		// the deployment check must come before the restore.
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA], addedOwner: true },
				31338: { deployed: false, owners: [], addedOwner: true },
			},
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ step: "confirm-fingerprint" }
			>
		).approve();
		await settle(flowIs(h, "add", "done"));

		const done = h.controller.flow as Extract<
			ManagementFlow,
			{ step: "done"; type: "add" }
		>;
		expect(done.chains.map((row) => row.state)).toEqual([
			"confirmed",
			"skipped",
		]);
		expect(done.ok).toBe(true);
	});

	it("never binds when nothing confirmed on-chain", async () => {
		const h = harness();
		const runtime = h.runtimeFor(31337);
		(runtime.provider.request as ReturnType<typeof vi.fn>).mockRejectedValue(
			new Error("bundler down"),
		);
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ step: "confirm-fingerprint" }
			>
		).approve();
		await settle(flowIs(h, "add", "done"));
		expect(h.api.completePendingAddition).not.toHaveBeenCalled();
		expect(
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ step: "done"; type: "add" }
				>
			).ok,
		).toBe(false);
	});

	it("recomputes the cross-device fingerprint from the key AS RECEIVED, never from a backend claim (WM-20, WK-18)", async () => {
		const h = harness();
		// the backend's slot carries the key AND a lying fingerprint field the controller must ignore
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "filled",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: keyB,
			fingerprint: "FAK-EEE",
		});
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		const confirm = h.controller.flow as Extract<
			ManagementFlow,
			{ step: "confirm-fingerprint" }
		>;
		expect(confirm.fingerprint).toBe(
			ownerFingerprint(publicKeyOwnerBytes(keyB.x, keyB.y)),
		);
		expect(confirm.fingerprint).not.toBe("FAK-EEE");
	});

	it("shows device A which device and browser the new passkey came from (PS-1)", async () => {
		const h = harness();
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "filled",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: keyB,
			addedFrom: { device: "iPhone", browser: "Safari" },
		});
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		expect(
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ step: "confirm-fingerprint" }
				>
			).addedFrom,
		).toEqual({ device: "iPhone", browser: "Safari" });
	});

	it("reads the device a same-device passkey was created on from its slot", async () => {
		const h = harness();
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "filled",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: keyB,
			addedFrom: { device: "Mac", browser: "Chrome" },
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		expect(
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ step: "confirm-fingerprint" }
				>
			).addedFrom,
		).toEqual({ device: "Mac", browser: "Chrome" });
	});

	it("declines a mismatch: the slot is declined, counted, and nothing is added (WM-21, WM-52)", async () => {
		const h = harness();
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "filled",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: keyB,
		});
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ step: "confirm-fingerprint" }
			>
		).decline();
		await settle(flowIs(h, "add", "declined"));
		expect(h.api.declinePendingAddition).toHaveBeenCalledWith(
			"slot-1",
			"fingerprint-mismatch",
		);
		expect(h.events.filter((event) => event.startsWith("send:"))).toHaveLength(
			0,
		);
	});

	it("cancels a second-device addition without counting it as a mismatch (QA-1)", async () => {
		const h = harness();
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "filled",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: keyB,
		});
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		const confirm = h.controller.flow as Extract<
			ManagementFlow,
			{ step: "confirm-fingerprint" }
		>;
		expect(confirm.cancel).toBeTypeOf("function");
		confirm.cancel?.();
		await settle(() => h.controller.flow === null);
		expect(h.api.declinePendingAddition).toHaveBeenCalledWith(
			"slot-1",
			"cancelled",
		);
		expect(h.events.filter((event) => event.startsWith("send:"))).toHaveLength(
			0,
		);
	});

	it("surfaces an expired slot distinctly from a network failure (WM-23)", async () => {
		const h = harness();
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "expired",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: null,
		});
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "expired"));
	});
});

describe("removal (WM-27…WM-32, WK-18, WK-19)", () => {
	it("re-reads the removal index from EACH chain immediately before use (WM-29)", async () => {
		// the same owner sits at different indices on the two chains (a removal hole on B)
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, bytesB] }, // bytesB at index 1
				31338: { deployed: true, owners: [null, bytesA, bytesB] }, // bytesB at index 2
			},
		});
		await h.controller.load();
		const target = h.controller.state.owners.find(
			(owner) => owner.ownerBytes === bytesB,
		);
		if (!target) throw new Error("no owner matches");
		h.controller.startRemove(target);
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "remove"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "remove", "done"));

		const sends = h.events.filter((event) => event.startsWith("send:"));
		expect(sends).toEqual([
			`send:31337:${encodeRemoveOwnerAtIndex(1, bytesB)}`,
			`send:31338:${encodeRemoveOwnerAtIndex(2, bytesB)}`,
		]);
	});

	it("refuses to open a removal flow for the last remaining owner (WM-28, WK-19)", async () => {
		const h = harness({
			chains: { 31337: { deployed: true, owners: [bytesA] } },
		});
		await h.controller.load();
		h.controller.startRemove(h.controller.state.owners[0]);
		expect(h.controller.flow).toBeNull();
		expect(h.controller.state.error).toMatch(/last remaining credential/);
		expect(h.controller.state.error).not.toMatch(/wallet/);
		// The kit wrote it for the user: no code.
		expect(h.controller.state.errorCode).toBeUndefined();
		expect(h.events.filter((event) => event.startsWith("send:"))).toHaveLength(
			0,
		);
	});

	it("refuses legibly on a chain where the owner is the last one, instead of submitting a revert", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, bytesB] },
				31338: { deployed: true, owners: [bytesB] }, // last owner THERE
			},
		});
		await h.controller.load();
		const target = h.controller.state.owners.find(
			(owner) => owner.ownerBytes === bytesB,
		);
		if (!target) throw new Error("no owner matches");
		h.controller.startRemove(target);
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "remove"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "remove", "done"));
		const done = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "remove"; step: "done" }
		>;
		expect(done.chains.find((row) => row.chainId === 31338)).toMatchObject({
			state: "failed",
			detail: expect.stringMatching(/last owner/),
		});
		expect(
			h.events.filter((event) => event.startsWith("send:31338")),
		).toHaveLength(0);
	});

	it("marks the registry only after the chain confirmed, and ends the session when the current credential was removed (WM-30)", async () => {
		const h = harness();
		(
			h.api.markCredentialRemoved as ReturnType<typeof vi.fn>
		).mockImplementation(async () => {
			h.events.push("registry:mark-removed");
			return { ok: true, removedCurrentSession: true };
		});
		await h.controller.load();
		const target = h.controller.state.owners.find(
			(owner) => owner.credentialId === "cred-a",
		);
		if (!target) throw new Error("no owner matches");
		h.controller.startRemove(target);
		const confirm = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "remove"; step: "confirm" }
		>;
		expect(confirm.endsThisSession).toBe(true);
		confirm.approve();
		await settle(flowIs(h, "remove", "done"));

		expect(h.events.indexOf("registry:mark-removed")).toBeGreaterThan(
			h.events.indexOf("receipt:31337"),
		);
		expect(
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ type: "remove"; step: "done" }
				>
			).endedSession,
		).toBe(true);
		expect(h.events).toContain("logout");
		h.controller.dismissFlow();
		expect(h.controller.state.view).toBe("signed-out");
	});

	it("pre-flights each chain before its passkey prompt (WM-68)", async () => {
		const h = harness();
		await h.controller.load();
		const target = h.controller.state.owners.find(
			(owner) => owner.ownerBytes === bytesB,
		);
		if (!target) throw new Error("no owner matches");
		h.controller.startRemove(target);
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "remove"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "remove", "done"));
		expect(h.events.indexOf("preflight:31337")).toBeLessThan(
			h.events.indexOf(`send:31337:${encodeRemoveOwnerAtIndex(1, bytesB)}`),
		);
	});
});

describe("adding an externally-owned account (WM-24…WM-26)", () => {
	const checksummed = "0x52908400098527886E0F7030069857D2E4169EE7";

	async function toInput(h: Harness) {
		await h.controller.load();
		h.controller.startAddAddress();
		await settle(flowIs(h, "address", "input"));
	}

	it("reaches the address input when the first chain refuses but a later one sponsors", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, bytesB] },
				31338: { deployed: true, owners: [bytesA, bytesB] },
			},
			preflights: {
				31337: {
					state: "refused",
					reason: "sponsorship-disabled",
					message: "this tenant is not registered on the paymaster",
					ruleResults: [{ rule: "paymaster-tenant", passed: false }],
				},
			},
		});
		await toInput(h);
		expect(h.events).toContain("preflight:31338");
	});

	it("validates the address: checksum, format, and not the wallet itself (WM-25)", async () => {
		const h = harness();
		await toInput(h);
		let input = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "address"; step: "input" }
		>;
		input.setAddress("not-an-address");
		(h.controller.flow as typeof input).continue();
		expect((h.controller.flow as typeof input).error).toBe("invalid-address");

		input = h.controller.flow as typeof input;
		input.setAddress(checksummed.toLowerCase());
		(h.controller.flow as typeof input).continue();
		expect((h.controller.flow as typeof input).error).toBe("not-checksummed");

		input = h.controller.flow as typeof input;
		input.setAddress(getAddress(WALLET));
		(h.controller.flow as typeof input).continue();
		expect((h.controller.flow as typeof input).error).toBe("own-wallet");
	});

	it("gates approval on the explicit acknowledgement of what is granted (WM-26)", async () => {
		const h = harness();
		await toInput(h);
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "address"; step: "input" }
			>
		).setAddress(checksummed);
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "address"; step: "input" }
			>
		).continue();
		const confirm = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "address"; step: "confirm" }
		>;
		expect(confirm.address).toBe(checksummed);
		expect(confirm.grantNotice).toMatch(/full and equal control/);

		confirm.approve(); // not acknowledged: a no-op
		expect((h.controller.flow as { step: string }).step).toBe("confirm");

		confirm.acknowledge(true);
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "address"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "address", "done"));
		expect(h.api.recordOwnerEvent).toHaveBeenCalledWith(
			expect.objectContaining({
				action: "owner-added",
				ownerKind: "address",
				owner: checksummed,
			}),
		);
	});
});

describe("the claim flow (WM-19, WM-23)", () => {
	it("deposits against the code with no session and surfaces the fingerprint to compare", async () => {
		const h = harness({ session: null });
		h.controller.startClaimOnThisDevice();
		const input = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "claim"; step: "input" }
		>;
		input.setCode("AB3D9KFM");
		(h.controller.flow as typeof input).submit();
		await settle(flowIs(h, "claim", "deposited"));
		expect(
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ type: "claim"; step: "deposited" }
				>
			).fingerprint,
		).toBe(ownerFingerprint(bytesB));
	});

	it("names the new passkey after the brand alone, shows the wallet it joins, and marks the device as holding a passkey", async () => {
		localStorage.removeItem("giano:passkey-on-device");
		const h = harness({ session: null });
		h.controller.startClaimOnThisDevice();
		const input = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "claim"; step: "input" }
		>;
		input.setCode("AB3D9KFM");
		(h.controller.flow as typeof input).submit();
		await settle(flowIs(h, "claim", "deposited"));

		const { userName } = h.depositPasskey.mock.calls[0][0];
		expect(userName).toBe("Test Wallet");
		expect(
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ type: "claim"; step: "deposited" }
				>
			).walletAddress,
		).toBe(WALLET);
		expect(localStorage.getItem("giano:passkey-on-device")).toBe("1");
		localStorage.removeItem("giano:passkey-on-device");
	});

	it("fills in the code a pairing link carried, and waits for the user to continue (PS-2)", () => {
		const h = harness({ session: null });
		h.controller.startClaimOnThisDevice("AB3D9KFM");
		const input = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "claim"; step: "input" }
		>;
		expect(input.step).toBe("input");
		expect(input.code).toBe("AB3D9KFM");
		// No passkey is created until the user continues.
		expect(h.depositPasskey).not.toHaveBeenCalled();
	});

	it.each([
		["pending-declined", "declined"],
		["pending-expired", "expired"],
		["pending-consumed", "approved"],
	])(
		"after the deposit, waits for the other device's decision: %s → %s (QA-1 bug 9)",
		async (code, step) => {
			localStorage.removeItem("giano:passkey-on-device");
			const h = harness({ session: null });
			const claim = h.api.claimPendingAddition as ReturnType<typeof vi.fn>;
			// Still waiting once, then the decision.
			claim
				.mockRejectedValueOnce(
					Object.assign(new Error("filled"), {
						code: "pending-already-filled",
						status: 409,
					}),
				)
				.mockRejectedValue(
					Object.assign(new Error(code), { code, status: 409 }),
				);
			h.controller.startClaimOnThisDevice("AB3D9KFM");
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ type: "claim"; step: "input" }
				>
			).submit();
			await settle(flowIs(h, "claim", step));
			expect(h.controller.flow).toMatchObject({
				type: "claim",
				step,
				walletAddress: WALLET,
			});
			expect(claim).toHaveBeenCalledWith("AB3D9KFM");
			expect(claim.mock.calls.length).toBeGreaterThanOrEqual(2);
			h.controller.destroy();
		},
	);

	it("keeps checking after the code expired, and turns to approved when the other device still binds it", async () => {
		localStorage.removeItem("giano:passkey-on-device");
		const h = harness({ session: null });
		const claim = h.api.claimPendingAddition as ReturnType<typeof vi.fn>;
		const expired = Object.assign(new Error("expired"), {
			code: "pending-expired",
			status: 409,
		});
		// The slot reads as expired, then the authorising device's late bind consumes it.
		claim
			.mockRejectedValueOnce(expired)
			.mockRejectedValueOnce(expired)
			.mockRejectedValue(
				Object.assign(new Error("consumed"), {
					code: "pending-consumed",
					status: 409,
				}),
			);
		const steps: string[] = [];
		h.controller.subscribe(() => {
			const step = (h.controller.flow as { step?: string } | null)?.step;
			if (step && steps.at(-1) !== step) steps.push(step);
		});
		h.controller.startClaimOnThisDevice("AB3D9KFM");
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "input" }
			>
		).submit();
		await settle(flowIs(h, "claim", "approved"));
		expect(steps).toContain("expired");
		expect(steps.indexOf("expired")).toBeLessThan(steps.indexOf("approved"));
		expect(localStorage.getItem("giano:passkey-on-device")).toBe("1");
		localStorage.removeItem("giano:passkey-on-device");
		h.controller.destroy();
	});

	it("stops checking once the grace period after expiry has passed", async () => {
		const h = harness({ session: null });
		const claim = h.api.claimPendingAddition as ReturnType<typeof vi.fn>;
		claim.mockRejectedValue(
			Object.assign(new Error("expired"), {
				code: "pending-expired",
				status: 409,
			}),
		);
		const start = Date.now();
		const now = vi.spyOn(Date, "now").mockReturnValue(start);
		try {
			h.controller.startClaimOnThisDevice("AB3D9KFM");
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ type: "claim"; step: "input" }
				>
			).submit();
			await settle(flowIs(h, "claim", "expired"));
			// Still checking within the grace period.
			const before = claim.mock.calls.length;
			await settle(() => claim.mock.calls.length > before);
			now.mockReturnValue(start + CLAIM_EXPIRED_GRACE_MS);
			// The next answer past the deadline stops the poll (the backoff caps at 75 ms here).
			await new Promise((resolve) => setTimeout(resolve, 300));
			const after = claim.mock.calls.length;
			await new Promise((resolve) => setTimeout(resolve, 300));
			expect(claim.mock.calls.length).toBe(after);
			expect(h.controller.flow).toMatchObject({
				type: "claim",
				step: "expired",
			});
		} finally {
			now.mockRestore();
			h.controller.destroy();
		}
	});

	it("a dismissed claim's late answer leaves a newer claim's polling alone", async () => {
		const h = harness({ session: null });
		const claim = h.api.claimPendingAddition as ReturnType<typeof vi.fn>;
		const filled = () =>
			Object.assign(new Error("filled"), {
				code: "pending-already-filled",
				status: 409,
			});
		let answerFirst: (error: Error) => void = () => undefined;
		claim
			.mockImplementationOnce(
				() =>
					new Promise((_resolve, reject) => {
						answerFirst = reject;
					}),
			)
			.mockRejectedValue(filled());
		const submit = (code: string) => {
			h.controller.startClaimOnThisDevice(code);
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ type: "claim"; step: "input" }
				>
			).submit();
		};
		submit("AB3D9KFM");
		await settle(() => claim.mock.calls.length === 1);
		h.controller.dismissFlow();
		submit("ZX7Q2WPL");
		await settle(() => claim.mock.calls.some(([code]) => code === "ZX7Q2WPL"));
		// The first flow's answer arrives now: it must not stop the second flow's timer.
		answerFirst(filled());
		const before = claim.mock.calls.length;
		await settle(() => claim.mock.calls.length > before + 1);
		expect(claim.mock.calls.at(-1)?.[0]).toBe("ZX7Q2WPL");
		h.controller.destroy();
	});

	it("stops waiting when the flow is dismissed", async () => {
		const h = harness({ session: null });
		const claim = h.api.claimPendingAddition as ReturnType<typeof vi.fn>;
		claim.mockRejectedValue(
			Object.assign(new Error("filled"), {
				code: "pending-already-filled",
				status: 409,
			}),
		);
		h.controller.startClaimOnThisDevice("AB3D9KFM");
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "input" }
			>
		).submit();
		await settle(() => claim.mock.calls.length > 0);
		h.controller.dismissFlow();
		const calls = claim.mock.calls.length;
		await new Promise((resolve) => setTimeout(resolve, 100));
		expect(claim.mock.calls.length).toBe(calls);
	});

	it("reports a dismissed passkey prompt as cancelled, through ox's wrapping error (QA-1 bug 8)", async () => {
		const h = harness({ session: null });
		const notAllowed = Object.assign(new Error("The operation was aborted"), {
			name: "NotAllowedError",
		});
		h.depositPasskey.mockRejectedValueOnce(
			Object.assign(new Error("Failed to create credential."), {
				name: "Registration.CreateFailedError",
				cause: notAllowed,
			}),
		);
		h.controller.startClaimOnThisDevice("AB3D9KFM");
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "input" }
			>
		).submit();
		await settle(flowIs(h, "claim", "error"));
		const error = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "claim"; step: "error" }
		>;
		expect(error.code).toBe("cancelled");
		// The code is kept, to try again.
		error.retry();
		expect(h.controller.flow).toMatchObject({
			step: "input",
			code: "AB3D9KFM",
		});
	});

	it("keeps an unknown code to edit it, rather than to resubmit or retype it", async () => {
		const h = harness({ session: null });
		h.depositPasskey.mockRejectedValueOnce(
			Object.assign(new Error("unknown"), { code: "pending-unknown" }),
		);
		h.controller.startClaimOnThisDevice("AB3D9KFX");
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "input" }
			>
		).submit();
		await settle(flowIs(h, "claim", "error"));
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "error" }
			>
		).retry();
		expect(h.controller.flow).toMatchObject({
			step: "input",
			code: "AB3D9KFX",
		});
		expect(h.depositPasskey).toHaveBeenCalledTimes(1);
	});

	it("keys the error on the machine-readable code, distinct from a network failure", async () => {
		const h = harness({ session: null });
		h.depositPasskey.mockRejectedValue(
			Object.assign(new Error("expired"), { code: "pending-expired" }),
		);
		h.controller.startClaimOnThisDevice();
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "input" }
			>
		).submit();
		await settle(flowIs(h, "claim", "error"));
		expect(h.controller.flow).toMatchObject({
			type: "claim",
			step: "error",
			code: "pending-expired",
		});
	});
});

describe("renaming and lifecycle", () => {
	it("renames through the registry and reloads", async () => {
		const h = harness();
		await h.controller.load();
		await h.controller.rename("cred-a", "New name");
		expect(h.api.renameCredential).toHaveBeenCalledWith("cred-a", "New name");
	});

	it("a dismissed flow is not resurrected by a late continuation, and its orphaned slot is declined", async () => {
		const h = harness();
		let release!: () => void;
		(h.api.openPendingAddition as ReturnType<typeof vi.fn>).mockImplementation(
			() =>
				new Promise(
					(resolve) =>
						(release = () =>
							resolve({
								id: "slot-1",
								claimCode: "AB3D9KFM",
								expiresAt: "2026-01-01T00:05:00Z",
							})),
				),
		);
		await h.controller.load();
		h.controller.startAddThisDevice();
		// wait until the flow is actually blocked on the slot opening, then dismiss
		await vi.waitFor(() =>
			expect(h.api.openPendingAddition).toHaveBeenCalled(),
		);
		h.controller.dismissFlow();
		expect(h.controller.flow).toBeNull();

		release();
		await new Promise((resolve) => setTimeout(resolve, 20));
		expect(h.controller.flow).toBeNull();
		expect(h.depositPasskey).not.toHaveBeenCalled();
		await vi.waitFor(() =>
			expect(h.api.declinePendingAddition).toHaveBeenCalledWith(
				"slot-1",
				"cancelled",
			),
		);
	});

	it("gives device A the pairing link for the new device, on the wallet origin (PS-2)", async () => {
		const h = harness();
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "claim-code"));
		const step = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "add"; step: "claim-code" }
		>;
		expect(step.pairingUrl).toBe(
			`${globalThis.location.origin}/#claim=${step.claimCode}`,
		);
		h.controller.dismissFlow();
	});

	it("declines an abandoned pending addition on dismiss (WM-52)", async () => {
		const h = harness();
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "claim-code"));
		h.controller.dismissFlow();
		await vi.waitFor(() =>
			expect(h.api.declinePendingAddition).toHaveBeenCalledWith(
				"slot-1",
				"cancelled",
			),
		);
		expect(h.controller.flow).toBeNull();
	});
});

describe("the session ends (G5)", () => {
	it("a session wallet-api refused moves the user to sign-in with a reason, not an error", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		await h.controller.load();
		expect(h.controller.state.view).toBe("set");

		h.endSession("unauthorized");
		expect(h.controller.state).toMatchObject({
			view: "signed-out",
			notice: "session-ended",
			error: null,
			walletAddress: null,
		});
	});

	it("an action refused with SessionEndedError shows the notice, never the error text", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		await h.controller.load();
		vi.mocked(h.api.renameCredential).mockImplementationOnce(async () => {
			h.endSession("unauthorized");
			throw new SessionEndedError();
		});
		await h.controller.rename("cred-a", "laptop");
		expect(h.controller.state).toMatchObject({
			view: "signed-out",
			notice: "session-ended",
			error: null,
		});
	});

	it("keeps a claim when an expired stored session ends: a claim needs no session", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		// A pairing link opened on a device whose stored session had expired.
		h.controller.startClaimOnThisDevice("AB3D9KFM");
		h.endSession("unauthorized");
		expect(h.controller.flow).toMatchObject({
			type: "claim",
			step: "input",
			code: "AB3D9KFM",
		});
		expect(h.controller.state.notice).toBe("session-ended");
	});

	it("keeps the code to try again after a network failure, not after a refused code", async () => {
		const h = harness({ session: null });
		h.depositPasskey.mockRejectedValueOnce(new Error("fetch failed"));
		h.controller.startClaimOnThisDevice("AB3D9KFM");
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "input" }
			>
		).submit();
		await settle(flowIs(h, "claim", "error"));
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "error" }
			>
		).retry();
		expect(h.controller.flow).toMatchObject({
			step: "input",
			code: "AB3D9KFM",
		});

		h.controller.dismissFlow();
		h.depositPasskey.mockRejectedValueOnce(
			Object.assign(new Error("expired"), { code: "pending-expired" }),
		);
		h.controller.startClaimOnThisDevice("AB3D9KFM");
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "input" }
			>
		).submit();
		await settle(flowIs(h, "claim", "error"));
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "error" }
			>
		).retry();
		expect(h.controller.flow).toMatchObject({ step: "input", code: "" });
	});

	it("ignores an argument to startClaimOnThisDevice that is not a code", async () => {
		const h = harness({ session: null });
		h.controller.startClaimOnThisDevice({ type: "click" } as unknown as string);
		expect(h.controller.flow).toMatchObject({ step: "input", code: "" });
	});

	it("drops an open flow when the session ends", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(() => h.controller.flow !== null);
		h.endSession("unauthorized");
		expect(h.controller.flow).toBeNull();
		expect(h.controller.state.view).toBe("signed-out");
	});

	it("signing out of this device or everywhere says nothing about a refused session", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		await h.controller.load();
		await h.controller.logout();
		expect(h.controller.state).toMatchObject({
			view: "signed-out",
			notice: null,
		});
	});

	it("sign out everywhere confirms it, or says other devices may still be signed in", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		await h.controller.load();
		await h.controller.logoutAll();
		expect(h.events).toContain("logout-all");
		expect(h.controller.state).toMatchObject({
			view: "signed-out",
			notice: "signed-out-everywhere",
		});

		const offline = harness();
		offline.controller.subscribe(() => undefined);
		await offline.controller.load();
		offline.failLogoutAll();
		await offline.controller.logoutAll();
		expect(offline.controller.state.notice).toBe(
			"signed-out-everywhere-unconfirmed",
		);
	});

	it("sign out everywhere with a session wallet-api had already ended says the session ended, not that it is offline", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		await h.controller.load();
		h.refuseLogoutAll();
		await h.controller.logoutAll();
		expect(h.controller.state).toMatchObject({
			view: "signed-out",
			notice: "session-ended",
		});
	});

	it("a sign-in clears the notice", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		await h.controller.load();
		h.endSession("unauthorized");
		expect(h.controller.state.notice).toBe("session-ended");
		h.issueSession();
		await h.controller.signIn();
		expect(h.controller.state.notice).toBeNull();
	});

	it("signs in with whichever passkey the device holds, never the stored user's list", async () => {
		const h = harness({ session: null });
		const runtime = h.runtimeFor(31337);
		h.issueSession();
		await h.controller.signIn();
		expect(runtime.injection.signInWithExistingPasskey).toHaveBeenCalledOnce();
		expect(
			(runtime.provider.request as ReturnType<typeof vi.fn>).mock.calls.some(
				([request]) =>
					(request as { method: string }).method === "eth_requestAccounts",
			),
		).toBe(false);
		// The deprecated name does the same.
		await h.controller.signInWithExistingPasskey();
		expect(runtime.injection.signInWithExistingPasskey).toHaveBeenCalledTimes(
			2,
		);
	});

	it("destroy stops watching the session", () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		expect(h.watchers()).toBe(1);
		h.controller.destroy();
		expect(h.watchers()).toBe(0);
	});
});
describe("the account the provider holds (Rui's #351 review)", () => {
	/** A runtime whose provider holds `held`, and restores `restores` from the session. */
	function fakeRuntime(held: string | null, restores: string | null) {
		let account: { address: string } | null = held ? { address: held } : null;
		const calls: string[] = [];
		const runtime = {
			provider: {
				getSmartAccount: () => account,
				request: vi.fn(async ({ method }: { method: string }) => {
					calls.push(method);
					if (method === "giano_clearAccount") account = null;
					if (method === "giano_restoreAccount")
						account = restores ? { address: restores } : null;
					return null;
				}),
			},
		} as unknown as WalletRuntime;
		return { runtime, calls };
	}

	it("keeps a cached account of the same wallet", async () => {
		const { runtime, calls } = fakeRuntime(WALLET, WALLET);
		expect(await ensureAccount(runtime, WALLET)).toBe(true);
		expect(calls).toEqual([]);
	});

	it("drops a cached account of another wallet and restores the session's", async () => {
		const other = "0x00000000000000000000000000000000000000bb";
		const { runtime, calls } = fakeRuntime(other, WALLET);
		expect(await ensureAccount(runtime, WALLET)).toBe(true);
		expect(calls).toEqual(["giano_clearAccount", "giano_restoreAccount"]);
	});

	it("refuses when the session restores another wallet than the one asked for", async () => {
		const other = "0x00000000000000000000000000000000000000bb";
		const { runtime } = fakeRuntime(null, other);
		expect(await ensureAccount(runtime, WALLET)).toBe(false);
	});

	it("clears every runtime's account on logout and after a sign-in", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: true, owners: [bytesA] },
			},
		});
		await h.controller.load();
		await h.controller.logout();
		expect(h.events).toEqual(
			expect.arrayContaining(["logout", "clear:31337", "clear:31338"]),
		);
		h.events.length = 0;
		h.issueSession();
		await h.controller.signIn();
		expect(h.events).toEqual(
			expect.arrayContaining(["clear:31337", "clear:31338"]),
		);
	});

	it("creates a new wallet through a connect that asks for one", async () => {
		const h = harness({ session: null });
		const runtime = h.runtimeFor(31337) as unknown as {
			provider: { request: ReturnType<typeof vi.fn> };
		};
		await h.controller.createWallet();
		expect(runtime.provider.request).toHaveBeenCalledWith({
			method: "eth_requestAccounts",
			params: [{ connectChoice: "new" }],
		});
	});
});

describe("the leftovers from the first review", () => {
	const approveSameDeviceAdd = async (h: Harness) => {
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ step: "confirm-fingerprint" }
			>
		).approve();
		await settle(flowIs(h, "add", "done"));
		return h.controller.flow as Extract<
			ManagementFlow,
			{ type: "add"; step: "done" }
		>;
	};

	it("fails, rather than skips, a chain that could not be read, so the change is not reported complete", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: true, owners: [bytesA] },
			},
		});
		(h.runtimeFor(31338) as { isAccountDeployed: unknown }).isAccountDeployed =
			async () => null;
		const done = await approveSameDeviceAdd(h);
		expect(done.chains.map((row) => row.state)).toEqual([
			"confirmed",
			"failed",
		]);
		expect(done.ok).toBe(false);
	});

	it("says the passkey is not saved when wallet-api fails to record it, and saves it on retry", async () => {
		const h = harness();
		(
			h.api.completePendingAddition as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(new Error("pending-expired"));
		const done = await approveSameDeviceAdd(h);
		expect(done.appliedChainIds).toEqual([31337]);
		expect(done.saveFailed).toBe(true);
		expect(done.ok).toBe(false);

		done.retrySave?.();
		await settle(
			() =>
				(h.controller.flow as { saveFailed?: boolean } | null)?.saveFailed !==
				true,
		);
		const retried = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "add"; step: "done" }
		>;
		expect(retried.ok).toBe(true);
		expect(h.api.completePendingAddition).toHaveBeenCalledTimes(2);
	});

	it("lists a wallet's own passkey as its owner while the wallet is deployed nowhere yet", async () => {
		const h = harness({
			chains: {
				31337: { deployed: false, owners: [] },
				31338: { deployed: false, owners: [] },
			},
		});
		await h.controller.load();
		expect(h.controller.state.view).toBe("set");
		expect(h.controller.state.deployed).toBe(false);
		expect(h.controller.state.owners.map((row) => row.credentialId)).toEqual([
			"cred-a",
		]);
		expect(h.controller.state.strays).toEqual([]);
	});

	it("is unreadable, not 'NOT an owner', when the chain that may hold the wallet cannot be read", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA], unreachable: true },
				31338: { deployed: false, owners: [] },
			},
		});
		await h.controller.load();
		expect(h.controller.state.view).toBe("unreadable");
		expect(h.controller.state.strays).toEqual([]);
	});

	it("ends this device's session when removing the passkey in use, even if wallet-api cannot confirm it", async () => {
		const h = harness({
			chains: { 31337: { deployed: true, owners: [bytesA, bytesB] } },
		});
		(
			h.api.markCredentialRemoved as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(new Error("wallet-api unavailable"));
		await h.controller.load();
		const current = h.controller.state.owners.find((row) => row.isCurrent);
		if (!current) throw new Error("no current owner");
		h.controller.startRemove(current);
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "remove"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "remove", "done"));
		expect(
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ type: "remove"; step: "done" }
				>
			).endedSession,
		).toBe(true);
		expect(h.events).toContain("logout");
	});

	it("stops before any passkey prompt when sponsorship cannot be checked", async () => {
		const h = harness({
			preflight: { state: "unavailable", message: "503" } as never,
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "error"));
		expect(
			(h.controller.flow as Extract<ManagementFlow, { step: "error" }>).message,
		).toMatch(/could not be checked/);
		// The raw answer ends the message, so a wallet with its own text needs the code.
		expect(h.controller.flow).toMatchObject({
			code: "sponsorship-unavailable",
		});
		expect(h.depositPasskey).not.toHaveBeenCalled();
		expect(h.api.openPendingAddition).not.toHaveBeenCalled();
	});

	it("refuses an address that is already an owner before any passkey prompt", async () => {
		const owner = getAddress("0x70997970c51812dc3a010c7d01b50e0d17dc79c8");
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, pad(owner, { size: 32 })] },
			},
		});
		await h.controller.load();
		h.controller.startAddAddress();
		await settle(flowIs(h, "address", "input"));
		const input = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "address"; step: "input" }
		>;
		input.setAddress(owner);
		(h.controller.flow as typeof input).continue();
		expect(
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ type: "address"; step: "input" }
				>
			).error,
		).toBe("already-owner");
	});

	it("stops polling and says so when the slot was declined elsewhere", async () => {
		const h = harness();
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "declined",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: null,
		});
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "error"));
		expect(
			(h.controller.flow as Extract<ManagementFlow, { step: "error" }>).message,
		).toMatch(/declined/);
	});

	it("shows an error mentioning a session without signing the user out", async () => {
		const h = harness();
		(h.api.listCredentials as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
			new Error("could not reach the session store"),
		);
		await h.controller.load();
		expect(h.controller.state.view).not.toBe("signed-out");
		expect(h.controller.state.error).toMatch(/session store/);
	});

	it("carries a code next to a raw error of the management state (D6)", async () => {
		/** What wallet-core's injection throws when wallet-api refuses a sign-in. */
		const signInError = (status: number, code?: string) =>
			Object.assign(
				new Error(
					`wallet-api /v1/webauthn/authentication/verify failed: ${code ?? status}`,
				),
				{ code, status },
			);
		const cases: [Error, string][] = [
			[signInError(403, "credential-removed"), "credential-removed"],
			[signInError(500, "internal"), "unavailable"],
			// A proxy's answer that is not JSON has no code.
			[signInError(502), "unavailable"],
			[signInError(429, "rate-limited"), "rate-limited"],
			[new TypeError("Failed to fetch"), "network"],
			[new DOMException("not allowed", "NotAllowedError"), "cancelled"],
		];
		for (const [error, code] of cases) {
			const h = harness({ session: null });
			vi.mocked(
				h.runtimeFor(31337).injection.signInWithExistingPasskey,
			).mockRejectedValueOnce(error);
			await h.controller.signIn();
			expect(h.controller.state.error).toBe(error.message);
			expect(h.controller.state.errorCode).toBe(code);
			// The next action clears both.
			await h.controller.logout();
			expect(h.controller.state.error).toBeNull();
			expect(h.controller.state.errorCode).toBeUndefined();
		}
	});

	it("carries a code when opening an addition fails, and none when the kit wrote the message (D6)", async () => {
		const h = harness();
		await h.controller.load();
		vi.mocked(h.api.openPendingAddition).mockRejectedValueOnce(
			Object.assign(new Error("/v1/wallet/pending-additions failed with 500"), {
				code: "500",
				status: 500,
			}),
		);
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "error"));
		expect(h.controller.flow).toMatchObject({
			message: "/v1/wallet/pending-additions failed with 500",
			code: "unavailable",
		});

		h.controller.dismissFlow();
		vi.mocked(h.api.getPendingAddition).mockResolvedValue({
			id: "slot-1",
			status: "consumed",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: null,
		} as never);
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "error"));
		expect(h.controller.flow).toMatchObject({
			message: expect.stringMatching(/already used/),
		});
		expect(h.controller.flow).not.toHaveProperty("code");
	});

	it("reports whether a rename was saved", async () => {
		const h = harness();
		await h.controller.load();
		expect(await h.controller.rename("cred-a", "Laptop")).toBe(true);
		(h.api.renameCredential as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
			new Error("500"),
		);
		expect(await h.controller.rename("cred-a", "Phone")).toBe(false);
	});
});

describe("the second review of the leftovers", () => {
	const approveSameDeviceAdd = async (h: Harness) => {
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ step: "confirm-fingerprint" }
			>
		).approve();
		await settle(flowIs(h, "add", "done"));
		return h.controller.flow as Extract<
			ManagementFlow,
			{ type: "add"; step: "done" }
		>;
	};
	const doneFlow = (h: Harness) =>
		h.controller.flow as Extract<ManagementFlow, { type: "add"; step: "done" }>;

	it("counts a retry refused as already used as saved: an earlier attempt saved the passkey", async () => {
		const h = harness();
		const complete = h.api.completePendingAddition as ReturnType<typeof vi.fn>;
		complete.mockRejectedValueOnce(new Error("the answer was lost"));
		complete.mockRejectedValueOnce(
			Object.assign(new Error("this pending addition was already used"), {
				code: "pending-consumed",
				status: 409,
			}),
		);
		const done = await approveSameDeviceAdd(h);
		expect(done.saveFailed).toBe(true);

		done.retrySave?.();
		await settle(() => doneFlow(h).saveFailed !== true);
		expect(doneFlow(h).ok).toBe(true);
	});

	it("runs one retry at a time, so a second click cannot replace the result of the first", async () => {
		const h = harness();
		const complete = h.api.completePendingAddition as ReturnType<typeof vi.fn>;
		complete.mockRejectedValueOnce(new Error("503"));
		let finish: () => void = () => undefined;
		complete.mockImplementationOnce(
			() =>
				new Promise((resolve) => {
					finish = () => resolve({ ok: true, credentialId: "cred-b" });
				}),
		);
		const done = await approveSameDeviceAdd(h);

		done.retrySave?.();
		expect(doneFlow(h).retrying).toBe(true);
		doneFlow(h).retrySave?.();
		done.retrySave?.();
		expect(complete).toHaveBeenCalledTimes(2);

		finish();
		await settle(() => doneFlow(h).saveFailed !== true);
		expect(doneFlow(h).ok).toBe(true);
		expect(complete).toHaveBeenCalledTimes(2);
	});

	it("adds an address that is an owner on some chains only, skipping the chains that list it", async () => {
		const owner = getAddress("0x70997970c51812dc3a010c7d01b50e0d17dc79c8");
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, pad(owner, { size: 32 })] },
				31338: { deployed: true, owners: [bytesA] },
			},
		});
		await h.controller.load();
		h.controller.startAddAddress();
		await settle(flowIs(h, "address", "input"));
		const input = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "address"; step: "input" }
		>;
		input.setAddress(owner);
		(h.controller.flow as typeof input).continue();
		const confirm = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "address"; step: "confirm" }
		>;
		expect(confirm.step).toBe("confirm");
		confirm.acknowledge(true);
		(h.controller.flow as typeof confirm).approve();
		await settle(flowIs(h, "address", "done"));

		const done = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "address"; step: "done" }
		>;
		expect(done.chains.map((row) => row.state)).toEqual([
			"skipped",
			"confirmed",
		]);
		expect(done.appliedChainIds).toEqual([31338]);
		expect(h.events.filter((event) => event.startsWith("send:"))).toHaveLength(
			1,
		);
		expect(h.events.some((event) => event.startsWith("send:31338:"))).toBe(
			true,
		);
	});

	it("keeps the user signed in when a sign-in replaced the session while the list loaded", async () => {
		const h = harness();
		(h.api.listCredentials as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
			Object.assign(new Error("sent with a session since replaced"), {
				code: "session-replaced",
				status: 401,
			}),
		);
		await h.controller.load();
		expect(h.controller.state.view).not.toBe("signed-out");
		expect(h.controller.state.error).toBeNull();
	});

	it("still signs the user out on wallet-api's refusal of the session while loading", async () => {
		const h = harness();
		(h.api.listCredentials as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
			Object.assign(new Error("unauthorized"), {
				code: "401",
				status: 401,
			}),
		);
		await h.controller.load();
		expect(h.controller.state.view).toBe("signed-out");
	});

	it("signs the user out when the pre-flight meets a session that ended, with nobody watching", async () => {
		const h = harness({ preflight: { state: "session-ended" } });
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(() => h.controller.state.view === "signed-out");
		expect(h.controller.flow).toBeNull();
		expect(h.controller.state.notice).toBe("session-ended");
		expect(h.api.openPendingAddition).not.toHaveBeenCalled();
	});

	it("says to sign in again, not to retry, when this device cannot load the wallet's account", async () => {
		const h = harness({
			chains: {
				31337: {
					deployed: true,
					owners: [bytesA, bytesB],
					addedOwner: true,
				},
			},
		});
		await h.controller.load();
		// The account is deployed, but this device cannot restore it.
		vi.mocked(h.runtimeFor(31337).provider.request).mockRejectedValue(
			new Error("restore failed"),
		);
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "error"));
		const message = (
			h.controller.flow as Extract<ManagementFlow, { step: "error" }>
		).message;
		expect(message).toMatch(/could not load your account/);
		expect(message).toMatch(/sign in again/);
		expect(message).not.toMatch(/could not be checked/);
		expect(h.runtimeFor(31337).checkSponsorship).not.toHaveBeenCalled();
	});

	it("says the wallet is not deployed, not to sign in again, when it is deployed on no served chain (WM-46)", async () => {
		const h = harness({
			chains: {
				31337: { deployed: false, owners: [] },
				31338: { deployed: false, owners: [] },
			},
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "error"));
		const message = (
			h.controller.flow as Extract<ManagementFlow, { step: "error" }>
		).message;
		expect(message).toMatch(/not deployed on any network/);
		expect(message).not.toMatch(/sign in again/);
		expect(h.events).not.toContain("preflight:31337");
		expect(h.events).not.toContain("preflight:31338");
		expect(h.depositPasskey).not.toHaveBeenCalled();
		expect(h.api.openPendingAddition).not.toHaveBeenCalled();
	});
});

describe("saving a passkey whose save failed, from the owner list", () => {
	const unsavedB: UnsavedAddition = {
		id: "slot-b",
		publicKey: keyB,
		addedFrom: { device: "iPhone", browser: "Safari" },
	};

	it("marks an on-chain owner the wallet holds an unsaved key for, and saves it on the chains that list it", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, bytesB] },
				31338: { deployed: true, owners: [bytesA] },
			},
		});
		const list = h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>;
		list.mockResolvedValueOnce([unsavedB]);
		await h.controller.load();
		const row = h.controller.state.owners.find(
			(owner) => owner.ownerBytes.toLowerCase() === bytesB.toLowerCase(),
		);
		expect(row).toMatchObject({
			unsaved: true,
			credentialId: null,
			addedFrom: { device: "iPhone", browser: "Safari" },
		});
		expect(
			h.controller.state.owners.find(
				(owner) => owner.ownerBytes.toLowerCase() === bytesA.toLowerCase(),
			)?.unsaved,
		).toBe(false);

		// Asked only about the on-chain passkey owner with no registry row.
		expect(list).toHaveBeenCalledWith([keyB]);

		expect(await h.controller.saveUnsaved(row as OwnerRow)).toBe(true);
		expect(h.api.completePendingAddition).toHaveBeenCalledWith("slot-b", {
			chainIds: [31337],
			name: undefined,
		});
		// Reloaded: the list is asked again.
		expect(list).toHaveBeenCalledTimes(2);
	});

	it("does not ask wallet-api when every passkey owner is registered", async () => {
		const h = harness({
			chains: { 31337: { deployed: true, owners: [bytesA] } },
		});
		await h.controller.load();
		expect(h.api.listUnsavedAdditions).not.toHaveBeenCalled();
		expect(h.controller.state.unsavedUnknown).toBe(false);
	});

	it("keeps the name typed before the save failed, and saves under it from the list", async () => {
		const h = harness();
		(
			h.api.completePendingAddition as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(new Error("503"));
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		const confirm = h.controller.flow as Extract<
			ManagementFlow,
			{ step: "confirm-fingerprint" }
		>;
		confirm.setName("Work laptop");
		(h.controller.flow as typeof confirm).approve();
		await settle(flowIs(h, "add", "done"));
		expect(
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ type: "add"; step: "done" }
				>
			).saveFailed,
		).toBe(true);

		// Later: the list offers the passkey, under the name typed.
		(h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>).mockResolvedValue([
			{ ...unsavedB, id: "slot-1" },
		]);
		h.controller.dismissFlow();
		await settle(() =>
			h.controller.state.owners.some((owner) => owner.unsaved),
		);
		const row = h.controller.state.owners.find((owner) => owner.unsaved);
		expect(row?.name).toBe("Work laptop");

		expect(await h.controller.saveUnsaved(row as OwnerRow)).toBe(true);
		expect(h.api.completePendingAddition).toHaveBeenLastCalledWith("slot-1", {
			chainIds: [31337],
			name: "Work laptop",
		});
	});

	it("saves under the name given in the list, or none for null", async () => {
		const h = harness();
		(h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>).mockResolvedValue([
			unsavedB,
		]);
		await h.controller.load();
		const row = h.controller.state.owners.find((owner) => owner.unsaved);
		await h.controller.saveUnsaved(row as OwnerRow, " Phone ");
		expect(h.api.completePendingAddition).toHaveBeenLastCalledWith("slot-b", {
			chainIds: [31337],
			name: "Phone",
		});
		await h.controller.saveUnsaved(row as OwnerRow, null);
		expect(h.api.completePendingAddition).toHaveBeenLastCalledWith("slot-b", {
			chainIds: [31337],
			name: undefined,
		});
	});

	it("leaves no error behind when the session ended during a save", async () => {
		const h = harness();
		(h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>).mockResolvedValue([
			unsavedB,
		]);
		(
			h.api.completePendingAddition as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(new SessionEndedError());
		await h.controller.load();
		const row = h.controller.state.owners.find((owner) => owner.unsaved);
		expect(await h.controller.saveUnsaved(row as OwnerRow)).toBe(false);
		expect(h.controller.state.error).toBeNull();
	});

	it("counts a save refused as already used as saved", async () => {
		const h = harness();
		(h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>).mockResolvedValue([
			unsavedB,
		]);
		(
			h.api.completePendingAddition as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(
			Object.assign(new Error("already used"), { code: "pending-consumed" }),
		);
		await h.controller.load();
		const row = h.controller.state.owners.find((owner) => owner.unsaved);
		expect(await h.controller.saveUnsaved(row as OwnerRow)).toBe(true);
	});

	it("keeps offering the save when it fails", async () => {
		const h = harness();
		(h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>).mockResolvedValue([
			unsavedB,
		]);
		(
			h.api.completePendingAddition as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(new Error("503"));
		await h.controller.load();
		const row = h.controller.state.owners.find((owner) => owner.unsaved);
		expect(await h.controller.saveUnsaved(row as OwnerRow)).toBe(false);
		// The row says so; no second error in the banner.
		expect(h.controller.state.error).toBeNull();
		expect(
			h.controller.state.owners.find((owner) => owner.unsaved),
		).toBeDefined();
	});

	it("still lists the owners when the unsaved passkeys cannot be read, and says it could not check", async () => {
		const h = harness();
		(
			h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(new Error("404"));
		await h.controller.load();
		expect(h.controller.state.view).toBe("set");
		expect(h.controller.state.error).toBeNull();
		expect(h.controller.state.unsavedUnknown).toBe(true);
		expect(h.controller.state.owners.every((owner) => !owner.unsaved)).toBe(
			true,
		);
	});

	it("marks nothing unsaved for a key the registry already holds", async () => {
		const h = harness();
		(h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>).mockResolvedValue([
			{ ...unsavedB, publicKey: keyA },
		]);
		await h.controller.load();
		expect(h.controller.state.owners.every((owner) => !owner.unsaved)).toBe(
			true,
		);
	});
});

describe("member invites (openspec member-invites)", () => {
	const filledInvite: MemberInvite = {
		id: "invite-1",
		kind: "invite",
		label: "Maria (maria@example.com)",
		status: "filled",
		createdAt: "2026-01-01T00:00:00Z",
		expiresAt: "2026-01-08T00:00:00Z",
		filledAt: "2026-01-02T00:00:00Z",
		publicKey: keyB,
		addedFrom: { device: "Mac", browser: "Firefox" },
		provider: "iCloud Keychain",
	};

	it("lists the waiting invites with their fingerprint, only when the tenant allows invites", async () => {
		const off = harness({ invites: [filledInvite] });
		await off.controller.load();
		expect(off.controller.state.pendingInvites).toEqual([]);
		expect(off.api.listInvites).not.toHaveBeenCalled();

		const on = harness({ invitesEnabled: true, invites: [filledInvite] });
		await on.controller.load();
		expect(on.controller.state.memberInvites).toEqual({
			enabled: true,
			ttlSeconds: 604800,
		});
		expect(on.controller.state.pendingInvites).toEqual([
			expect.objectContaining({
				id: "invite-1",
				status: "filled",
				fingerprint: ownerFingerprint(bytesB),
				provider: "iCloud Keychain",
			}),
		]);
	});

	it("says whether the invites could be read, so an unread list is not shown as an empty one", async () => {
		const off = harness();
		expect(off.controller.state.pendingInvitesKnown).toBe(false);
		await off.controller.load();
		expect(off.controller.state.pendingInvitesKnown).toBe(true);

		const on = harness({ invitesEnabled: true, invites: [filledInvite] });
		const list = on.api.listInvites as ReturnType<typeof vi.fn>;
		list.mockRejectedValueOnce(new Error("503"));
		await on.controller.load();
		expect(on.controller.state.pendingInvites).toEqual([]);
		expect(on.controller.state.pendingInvitesKnown).toBe(false);

		await on.controller.load();
		expect(on.controller.state.pendingInvites).toHaveLength(1);
		expect(on.controller.state.pendingInvitesKnown).toBe(true);

		// A later read that fails keeps the rows, and says that they may be old.
		list.mockRejectedValueOnce(new Error("503"));
		await on.controller.load();
		expect(on.controller.state.pendingInvites).toHaveLength(1);
		expect(on.controller.state.pendingInvitesKnown).toBe(false);
	});

	it.each(["me", "listCredentials"] as const)(
		"says that the invites may be old when a reload fails before reading them (%s)",
		async (call) => {
			const h = harness({ invitesEnabled: true, invites: [filledInvite] });
			await h.controller.load();
			expect(h.controller.state.pendingInvitesKnown).toBe(true);

			(h.api[call] as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
				new Error("503"),
			);
			await h.controller.load();
			expect(h.controller.state.error).toBe("503");
			expect(h.controller.state.pendingInvites).toHaveLength(1);
			expect(h.controller.state.pendingInvitesKnown).toBe(false);

			await h.controller.load();
			expect(h.controller.state.pendingInvitesKnown).toBe(true);
		},
	);

	it("returns the invite link on the wallet origin", async () => {
		const h = harness({ invitesEnabled: true });
		await h.controller.load();
		const created = await h.controller.createInvite(
			"Maria (maria@example.com)",
		);
		expect(h.api.openInvite).toHaveBeenCalledWith("Maria (maria@example.com)");
		expect(created.inviteUrl).toBe(
			"https://wallet.example/#invite=test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx",
		);
	});

	it("approves with the warning and the fingerprint, writing the chain before the registry binds", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
		});
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		const confirm = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "invite"; step: "confirm" }
		>;
		expect(confirm.fingerprint).toBe(ownerFingerprint(bytesB));
		expect(confirm.warning).toMatch(/full control/);
		confirm.approve();
		await settle(flowIs(h, "invite", "done"));
		expect(h.events.indexOf("registry:bind")).toBeGreaterThan(
			h.events.indexOf("receipt:31337"),
		);
		expect(h.api.completePendingAddition).toHaveBeenCalledWith("invite-1", {
			chainIds: [31337],
			name: undefined,
		});
		expect(h.depositPasskey).not.toHaveBeenCalled();
		expect((h.controller.flow as { ok: boolean }).ok).toBe(true);
	});

	it.each([
		[{}, true], // a wallet-api from before the option
		[{ fingerprintCheck: true }, true],
		[{ fingerprintCheck: false }, false],
	])(
		"asks the admin to compare the fingerprint unless the tenant skips it: %j",
		async (tenant, checked) => {
			const h = harness({
				invitesEnabled: true,
				invites: [filledInvite],
				fingerprintCheck: { tenant, member: true },
			});
			await h.controller.load();
			h.controller.startApproveInvite("invite-1");
			await settle(flowIs(h, "invite", "confirm"));
			const confirm = h.controller.flow as Extract<
				ManagementFlow,
				{ type: "invite"; step: "confirm" }
			>;
			expect(confirm.fingerprintCheck).toBe(checked);
			// Full control is said either way; the fingerprint only when it is shown.
			expect(confirm.warning).toMatch(/full control/);
			expect(/fingerprint/.test(confirm.warning)).toBe(checked);
		},
	);

	it("still needs the admin's passkey on-chain when the tenant skips the fingerprint check", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
			fingerprintCheck: { tenant: { fingerprintCheck: false }, member: false },
		});
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "invite"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "invite", "done"));
		expect(h.events.indexOf("receipt:31337")).toBeGreaterThan(-1);
		expect(h.events.indexOf("registry:bind")).toBeGreaterThan(
			h.events.indexOf("receipt:31337"),
		);
	});

	it.each([
		[true, false],
		[false, true],
	])(
		"opens the review with the setting of now, as the member's screen has it: %s at load, then %s",
		async (atLoad, now) => {
			const fingerprintCheck = {
				tenant: { fingerprintCheck: atLoad },
				member: atLoad,
			};
			const h = harness({
				invitesEnabled: true,
				invites: [filledInvite],
				fingerprintCheck,
			});
			await h.controller.load();
			fingerprintCheck.tenant.fingerprintCheck = now;
			h.controller.startApproveInvite("invite-1");
			// Nothing to compare, or to approve, until the setting is known.
			expect(h.controller.flow).toEqual({ type: "invite", step: "preparing" });
			await settle(flowIs(h, "invite", "confirm"));
			expect(h.controller.flow).toMatchObject({
				fingerprintCheck: now,
				warning: now
					? INVITE_APPROVAL_WARNING
					: INVITE_APPROVAL_WARNING_NO_FINGERPRINT,
			});
		},
	);

	it("asks for the comparison when the setting cannot be read as the review opens", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			fingerprintCheck: { tenant: { fingerprintCheck: false }, member: false },
		});
		await h.controller.load();
		(h.api.me as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
			new Error("offline"),
		);
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		expect(h.controller.flow).toMatchObject({
			fingerprint: ownerFingerprint(bytesB),
			fingerprintCheck: true,
			warning: INVITE_APPROVAL_WARNING,
		});
	});

	it("does not open the review after the admin left while the setting was read", async () => {
		const h = harness({ invitesEnabled: true, invites: [filledInvite] });
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		h.controller.dismissFlow();
		await new Promise((resolve) => setTimeout(resolve, 20));
		expect(h.controller.flow).toBeNull();
	});

	it("asks for the comparison before signing when the check was turned on after the review opened", async () => {
		const fingerprintCheck = {
			tenant: { fingerprintCheck: false },
			member: false,
		};
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
			fingerprintCheck,
		});
		type Confirm = Extract<ManagementFlow, { type: "invite"; step: "confirm" }>;
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		const stale = h.controller.flow as Confirm;
		expect(stale.fingerprintCheck).toBe(false);
		// The review stays open while a platform admin turns the check on.
		fingerprintCheck.tenant.fingerprintCheck = true;
		stale.approve();
		await settle(flowIs(h, "invite", "confirm"));
		const review = h.controller.flow as Confirm;
		expect(review).toMatchObject({
			fingerprint: ownerFingerprint(bytesB),
			fingerprintCheck: true,
			warning: INVITE_APPROVAL_WARNING,
		});
		// A late press on the first review does not approve the second.
		stale.approve();
		expect(h.controller.flow).toBe(review);
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);

		review.approve();
		await settle(flowIs(h, "invite", "done"));
		expect(h.api.completePendingAddition).toHaveBeenCalledTimes(1);
	});

	it("adds nothing when the check was skipped and the setting cannot be read again", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
			fingerprintCheck: { tenant: { fingerprintCheck: false }, member: false },
		});
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		(h.api.me as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
			new Error("offline"),
		);
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "invite"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "invite", "error"));
		expect(h.controller.flow).toMatchObject({
			message: expect.stringMatching(/nothing was added/),
		});
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);
		expect(h.api.completePendingAddition).not.toHaveBeenCalled();
	});

	it("tells the member's screen whether to show the fingerprint, and follows a change while they wait", async () => {
		clearDevice();
		const fingerprintCheck = { tenant: {}, member: false };
		const h = harness({
			session: null,
			inviteStates: ["open", "waiting"],
			fingerprintCheck,
		});
		h.controller.joinFromInvite(TOKEN);
		await settle(flowIs(h, "join", "ready"));
		(h.controller.flow as Extract<ManagementFlow, { step: "ready" }>).start();
		await settle(flowIs(h, "join", "waiting"));
		expect(h.controller.flow).toMatchObject({ fingerprintCheck: false });

		// A platform admin turns the check on: the admin is now asked to compare, so the member needs it.
		fingerprintCheck.member = true;
		await settle(
			() =>
				(h.controller.flow as { fingerprintCheck?: boolean })
					.fingerprintCheck === true,
		);
		expect(h.controller.flow).toMatchObject({
			step: "waiting",
			fingerprint: ownerFingerprint(bytesB),
		});
		h.controller.dismissFlow();

		// Opened again on this device, the link says the same.
		fingerprintCheck.member = false;
		const back = harness({
			session: null,
			inviteStates: ["waiting"],
			fingerprintCheck,
		});
		back.controller.joinFromInvite(TOKEN);
		await settle(flowIs(back, "join", "waiting"));
		expect(back.controller.flow).toMatchObject({ fingerprintCheck: false });
		back.controller.dismissFlow();
	});

	it("keeps the fingerprint comparison when adding a device, whatever the invites skip", async () => {
		const h = harness({
			invitesEnabled: true,
			chains: { 31337: { deployed: true, owners: [bytesA] } },
			fingerprintCheck: { tenant: { fingerprintCheck: false }, member: false },
		});
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "filled",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: keyB,
		});
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		expect(h.controller.flow).toMatchObject({
			fingerprint: ownerFingerprint(bytesB),
		});
	});

	it("approves when the first chain refuses but another sponsors, as the add flows do", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: true, owners: [bytesA] },
			},
			preflights: {
				31337: {
					state: "refused",
					reason: "sponsorship-disabled",
					message: "this tenant is not registered on the paymaster",
					ruleResults: [{ rule: "paymaster-tenant", passed: false }],
				},
			},
		});
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "invite"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "invite", "done"));
		expect(h.events).toContain("receipt:31338");
		expect(h.api.completePendingAddition).toHaveBeenCalledWith("invite-1", {
			chainIds: [31338],
			name: undefined,
		});
	});

	it("declines a waiting invite, and cancels an open one", async () => {
		const h = harness({ invitesEnabled: true, invites: [filledInvite] });
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "invite"; step: "confirm" }
			>
		).decline();
		await settle(flowIs(h, "invite", "declined"));
		expect(h.api.declinePendingAddition).toHaveBeenCalledWith(
			"invite-1",
			"fingerprint-mismatch",
		);
		h.controller.dismissFlow();
		expect(await h.controller.cancelInvite("invite-2")).toBe(true);
		expect(h.api.declinePendingAddition).toHaveBeenLastCalledWith(
			"invite-2",
			"cancelled",
		);
	});

	it("joins from a token with no session, waits for the admin, and marks the device once approved", async () => {
		localStorage.removeItem("giano:passkey-on-device");
		// The admin approves only when the test says so, so the waiting step can be seen.
		const states: MemberInviteState[] = ["open", "waiting"];
		const h = harness({ session: null, inviteStates: states });
		h.controller.joinFromInvite("test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx");
		await settle(flowIs(h, "join", "ready"));
		expect(h.depositPasskey).not.toHaveBeenCalled();
		(h.controller.flow as Extract<ManagementFlow, { step: "ready" }>).start();
		await settle(flowIs(h, "join", "waiting"));
		expect(h.depositPasskey.mock.calls[0][0]).toMatchObject({
			inviteToken: "test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx",
		});
		// The passkey is named after the label the admin gave, never after the wallet's address.
		const userName = h.depositPasskey.mock.calls[0][0].userName as (
			wallet: Hex | undefined,
			label: string | null,
		) => string;
		expect(userName(WALLET, "Maria (maria@example.com)")).toBe(
			"Test Wallet · Maria (maria@example.com)",
		);
		expect(userName(WALLET, null)).toBe("Test Wallet");
		expect(h.controller.flow).toMatchObject({
			fingerprint: ownerFingerprint(bytesB),
			label: "Maria (maria@example.com)",
		});
		states.splice(0, states.length, "approved");
		await settle(flowIs(h, "join", "approved"));
		expect(h.controller.flow).toMatchObject({ onThisDevice: true });
		expect(localStorage.getItem("giano:passkey-on-device")).toBe("1");
		localStorage.removeItem("giano:passkey-on-device");
	});

	const TOKEN = "test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx";
	const clearDevice = () => {
		localStorage.removeItem("giano:passkey-on-device");
		localStorage.removeItem("giano:invite-joins");
		localStorage.removeItem("giano:passkey-joining-until");
	};

	it("tells a device that did not set up the passkey that the link was already used", async () => {
		clearDevice();
		const h = harness({ session: null, inviteStates: ["waiting"] });
		h.controller.joinFromInvite(TOKEN);
		await settle(flowIs(h, "join", "error"));
		expect(h.controller.flow).toMatchObject({
			code: "invite-already-used",
			message: expect.stringMatching(
				/tell your account's admin not to approve it/,
			),
		});
		expect(h.api.inviteStatus).toHaveBeenCalledTimes(1); // no polling
	});

	it("lets the device that set up the passkey come back to it days later, and marks it once approved", async () => {
		clearDevice();
		const first = harness({ session: null, inviteStates: ["open", "waiting"] });
		first.controller.joinFromInvite(TOKEN);
		await settle(flowIs(first, "join", "ready"));
		(
			first.controller.flow as Extract<ManagementFlow, { step: "ready" }>
		).start();
		await settle(flowIs(first, "join", "waiting"));
		// Marked as joining at once: an approval days later still finds the device marked.
		expect(localStorage.getItem("giano:passkey-on-device")).toBe("1");
		first.controller.dismissFlow();

		// The member reopens the link: waiting, with the fingerprint of the passkey set up here.
		const back = harness({ session: null, inviteStates: ["waiting"] });
		back.controller.joinFromInvite(TOKEN);
		await settle(flowIs(back, "join", "waiting"));
		expect(back.controller.flow).toMatchObject({
			fingerprint: ownerFingerprint(bytesB),
		});
		back.controller.dismissFlow();

		// Approved while away: reopening says so and marks this device.
		localStorage.removeItem("giano:passkey-on-device");
		const later = harness({ session: null, inviteStates: ["approved"] });
		later.controller.joinFromInvite(TOKEN);
		await settle(flowIs(later, "join", "approved"));
		expect(later.controller.flow).toMatchObject({ onThisDevice: true });
		expect(localStorage.getItem("giano:passkey-on-device")).toBe("1");
		clearDevice();
	});

	it("never marks a device that only watched an invite be approved", async () => {
		clearDevice();
		const h = harness({ session: null, inviteStates: ["approved"] });
		h.controller.joinFromInvite(TOKEN);
		await settle(flowIs(h, "join", "approved"));
		expect(h.controller.flow).toMatchObject({ onThisDevice: false });
		expect(localStorage.getItem("giano:passkey-on-device")).toBeNull();
	});

	it("stops waiting when the invite is unknown, instead of polling for ever", async () => {
		clearDevice();
		const h = harness({ session: null, inviteStates: ["open"] });
		h.controller.joinFromInvite(TOKEN);
		await settle(flowIs(h, "join", "ready"));
		(h.controller.flow as Extract<ManagementFlow, { step: "ready" }>).start();
		await settle(flowIs(h, "join", "waiting"));
		(h.api.inviteStatus as ReturnType<typeof vi.fn>).mockRejectedValue(
			Object.assign(new Error("no such invite"), {
				code: "pending-unknown",
				status: 404,
			}),
		);
		await settle(flowIs(h, "join", "error"));
		const calls = (h.api.inviteStatus as ReturnType<typeof vi.fn>).mock.calls
			.length;
		await new Promise((resolve) => setTimeout(resolve, 100));
		expect(
			(h.api.inviteStatus as ReturnType<typeof vi.fn>).mock.calls.length,
		).toBe(calls);
		clearDevice();
	});

	it("approves once however many times Approve is pressed", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
		});
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		const confirm = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "invite"; step: "confirm" }
		>;
		confirm.approve();
		expect(h.controller.flow).toMatchObject({ step: "preparing" });
		confirm.approve();
		await settle(flowIs(h, "invite", "done"));
		expect(h.events.filter((event) => event.startsWith("send:"))).toHaveLength(
			1,
		);
		expect(h.api.completePendingAddition).toHaveBeenCalledTimes(1);
	});

	it("writes nothing on-chain when Back follows Approve", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
		});
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		const confirm = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "invite"; step: "confirm" }
		>;
		confirm.approve();
		confirm.back();
		await new Promise((resolve) => setTimeout(resolve, 50));
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);
		expect(h.api.completePendingAddition).not.toHaveBeenCalled();
	});

	it("ignores Decline once Approve was pressed: Decline works only from the confirm screen", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
		});
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		const confirm = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "invite"; step: "confirm" }
		>;
		confirm.approve();
		confirm.decline();
		await settle(flowIs(h, "invite", "done"));
		expect(h.api.declinePendingAddition).not.toHaveBeenCalled();
		expect(h.api.completePendingAddition).toHaveBeenCalledTimes(1);
	});

	it("shows who the invite is for when the member opens the link again", async () => {
		clearDevice();
		try {
			const first = harness({
				session: null,
				inviteStates: ["open", "waiting"],
			});
			first.controller.joinFromInvite(TOKEN);
			await settle(flowIs(first, "join", "ready"));
			(
				first.controller.flow as Extract<ManagementFlow, { step: "ready" }>
			).start();
			await settle(flowIs(first, "join", "waiting"));
			first.controller.dismissFlow();
			const back = harness({ session: null, inviteStates: ["waiting"] });
			back.controller.joinFromInvite(TOKEN);
			await settle(flowIs(back, "join", "waiting"));
			expect(back.controller.flow).toMatchObject({
				label: "Maria (maria@example.com)",
				fingerprint: ownerFingerprint(bytesB),
			});
		} finally {
			clearDevice();
		}
	});

	it("offers a retry only where one can help", async () => {
		const cases: [Error, boolean][] = [
			[
				Object.assign(new Error("expired"), {
					code: "pending-expired",
					status: 410,
				}),
				false,
			],
			[
				Object.assign(new Error("declined"), {
					code: "pending-declined",
					status: 409,
				}),
				false,
			],
			[
				Object.assign(new Error("used"), {
					code: "pending-already-filled",
					status: 409,
				}),
				false,
			],
			[Object.assign(new Error("busy"), { code: "429", status: 429 }), true],
			[new TypeError("Failed to fetch"), true],
		];
		for (const [error, retry] of cases) {
			const h = harness({ session: null });
			(h.api.inviteStatus as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
				error,
			);
			h.controller.joinFromInvite(TOKEN);
			await settle(flowIs(h, "join", "error"));
			const step = h.controller.flow as Extract<
				ManagementFlow,
				{ type: "join"; step: "error" }
			>;
			expect(step.retry !== undefined, step.code).toBe(retry);
		}
	});

	it("offers no retry for a final answer about the link", async () => {
		const h = harness({ session: null });
		h.controller.joinFromInvite("too-short.");
		expect(
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ type: "join"; step: "error" }
				>
			).retry,
		).toBeUndefined();
	});

	it("signs nothing for an invite cancelled, declined or expired since it was listed", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
		});
		await h.controller.load();
		(
			h.api.getPendingAddition as ReturnType<typeof vi.fn>
		).mockResolvedValueOnce({
			id: "invite-1",
			status: "declined",
			expiresAt: filledInvite.expiresAt,
			publicKey: keyB,
		});
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "invite"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "invite", "error"));
		expect(
			(h.controller.flow as Extract<ManagementFlow, { step: "error" }>).message,
		).toMatch(/changed since it was listed/);
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);
	});

	it("says a decline that failed did not happen, since the invite can still be approved", async () => {
		const h = harness({ invitesEnabled: true, invites: [filledInvite] });
		await h.controller.load();
		(
			h.api.declinePendingAddition as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(new Error("network"));
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "invite"; step: "confirm" }
			>
		).decline();
		await settle(flowIs(h, "invite", "error"));
		expect(
			(h.controller.flow as Extract<ManagementFlow, { step: "error" }>).message,
		).toMatch(/could not be declined/);
	});

	it("keeps the invite list shown when a refresh fails", async () => {
		const h = harness({ invitesEnabled: true, invites: [filledInvite] });
		await h.controller.load();
		expect(h.controller.state.pendingInvites).toHaveLength(1);
		(h.api.listInvites as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
			new Error("503"),
		);
		await h.controller.load();
		expect(h.controller.state.pendingInvites).toHaveLength(1);
	});

	it("says a broken link is not valid, without asking wallet-api", async () => {
		const h = harness({ session: null });
		h.controller.joinFromInvite("too-short.");
		expect(h.controller.flow).toMatchObject({
			step: "error",
			code: "invite-invalid",
		});
		expect(h.api.inviteStatus).not.toHaveBeenCalled();
	});

	it("names a join failure so a wallet can tell a final answer from one worth retrying", async () => {
		const cases: [unknown, string][] = [
			[
				Object.assign(new Error("declined"), {
					code: "pending-declined",
					status: 409,
				}),
				"pending-declined",
			],
			[
				Object.assign(new Error("slow down"), { code: "429", status: 429 }),
				"rate-limited",
			],
			[
				Object.assign(new Error("boom"), { code: "502", status: 502 }),
				"unavailable",
			],
			[new TypeError("Failed to fetch"), "network"],
		];
		for (const [error, code] of cases) {
			const h = harness({ session: null });
			(h.api.inviteStatus as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
				error,
			);
			h.controller.joinFromInvite(TOKEN);
			await settle(flowIs(h, "join", "error"));
			expect(h.controller.flow).toMatchObject({ code });
		}
		// A cancelled passkey prompt.
		const h = harness({ session: null, inviteStates: ["open"] });
		h.depositPasskey.mockRejectedValueOnce(
			Object.assign(new Error("cancelled"), { name: "NotAllowedError" }),
		);
		h.controller.joinFromInvite(TOKEN);
		await settle(flowIs(h, "join", "ready"));
		(h.controller.flow as Extract<ManagementFlow, { step: "ready" }>).start();
		await settle(flowIs(h, "join", "error"));
		expect(h.controller.flow).toMatchObject({ code: "cancelled" });
	});

	it("opens no invite on an opaque origin, where there is no link to give", async () => {
		const h = harness({ invitesEnabled: true, walletOrigin: "null" });
		await h.controller.load();
		await expect(h.controller.createInvite("Maria")).rejects.toThrow(
			/own origin/,
		);
		expect(h.api.openInvite).not.toHaveBeenCalled();
	});

	it("says an invite expired or was declined without creating a passkey", async () => {
		for (const state of ["expired", "declined"] as const) {
			const h = harness({ session: null, inviteStates: [state] });
			h.controller.joinFromInvite(
				"test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx",
			);
			await settle(flowIs(h, "join", state));
			expect(h.depositPasskey).not.toHaveBeenCalled();
		}
	});
});

describe("repairing owners missing on some networks (QA-1 bug 5)", () => {
	const keyC = {
		x: pad("0x0c", { size: 32 }) as Hex,
		y: pad("0x1c", { size: 32 }) as Hex,
	};
	const bytesC = publicKeyOwnerBytes(keyC.x, keyC.y);
	const divergentChains = () => ({
		31337: { deployed: true, owners: [bytesA, bytesB, bytesC] },
		31338: { deployed: true, owners: [bytesA] },
		31339: { deployed: false, owners: [] },
	});

	it("lists which owners are missing on which deployed network, never on an undeployed one", async () => {
		const h = harness({ chains: divergentChains() });
		await h.controller.load();
		const { state } = h.controller;
		expect(state.divergent).toBe(true);
		const b = state.ownerPresence.find((row) => row.ownerBytes === bytesB);
		expect(b?.listedOn.map((chain) => chain.chainId)).toEqual([31337]);
		expect(b?.missingOn.map((chain) => chain.chainId)).toEqual([31338]);
		const a = state.ownerPresence.find((row) => row.ownerBytes === bytesA);
		expect(a?.missingOn).toEqual([]);
		expect(a?.isCurrent).toBe(true);
		expect(
			state.repair?.steps.map((step) => [
				step.owner.fingerprint,
				step.addOn.map((chain) => chain.chainId),
			]),
		).toEqual([
			[ownerFingerprint(bytesB), [31338]],
			[ownerFingerprint(bytesC), [31338]],
		]);
	});

	it("has no plan when the sets agree", async () => {
		const h = harness();
		await h.controller.load();
		expect(h.controller.state.repair).toBeNull();
		h.controller.startRepairOwners();
		expect(h.controller.flow).toBeNull();
	});

	it("adds each missing owner only where it is missing, after the user acknowledges the plan", async () => {
		const h = harness({ chains: divergentChains() });
		await h.controller.load();
		h.controller.startRepairOwners();
		await settle(flowIs(h, "repair", "confirm"));
		const confirm = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "repair"; step: "confirm" }
		>;
		expect(confirm.plan.steps).toHaveLength(2);
		expect(confirm.notice).toContain("do not add it back");
		// unacknowledged: nothing happens
		confirm.approve();
		expect(h.events.some((event) => event.startsWith("send:"))).toBe(false);
		confirm.acknowledge(true);
		(
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "repair"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "repair", "done"));
		const sends = h.events.filter((event) => event.startsWith("send:"));
		expect(sends).toEqual([
			`send:31338:${encodeAddOwnerPublicKey(keyB.x, keyB.y)}`,
			`send:31338:${encodeAddOwnerPublicKey(keyC.x, keyC.y)}`,
		]);
		const done = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "repair"; step: "done" }
		>;
		expect(done.ok).toBe(true);
		expect(done.results.map((result) => result.appliedChainIds)).toEqual([
			[31338],
			[31338],
		]);
		// the undeployed network is not part of the change, so nothing is restored or sent there
		expect(
			done.results[0].chains.find((row) => row.chainId === 31339)?.detail,
		).toBe("not part of this change");
		expect(h.api.recordOwnerEvent).toHaveBeenCalledWith(
			expect.objectContaining({
				action: "owner-added",
				ownerKind: "passkey",
				owner: bytesB,
				chainIds: [31338],
			}),
		);
		// no registry bind: registry rows are not per network
		expect(h.api.completePendingAddition).not.toHaveBeenCalled();
	});

	it("never adds back a passkey the registry shows removed", async () => {
		const credentialB: RegistryCredential = {
			...credentialA,
			credentialId: "cred-b",
			name: "Old phone",
			publicKeyX: keyB.x,
			publicKeyY: keyB.y,
			removedAt: "2026-02-01T00:00:00Z",
		};
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, bytesB] },
				31338: { deployed: true, owners: [bytesA] },
			},
			credentials: [credentialA, credentialB],
		});
		await h.controller.load();
		expect(h.controller.state.repair?.steps).toEqual([]);
		expect(
			h.controller.state.repair?.removed.map((row) => row.credentialId),
		).toEqual(["cred-b"]);
		h.controller.startRepairOwners();
		expect(h.controller.flow).toBeNull();
	});

	it("reads the registry again before each addition: a passkey removed while the plan was shown is not added back", async () => {
		const h = harness({ chains: divergentChains() });
		await h.controller.load();
		expect(h.controller.state.repair?.steps).toHaveLength(2);
		// Another device removes passkey B while the plan is on screen.
		(h.api.listCredentials as ReturnType<typeof vi.fn>).mockResolvedValue([
			credentialA,
			{
				...credentialA,
				credentialId: "cred-b",
				name: "Old phone",
				publicKeyX: keyB.x,
				publicKeyY: keyB.y,
				removedAt: "2026-02-01T00:00:00Z",
			},
		]);
		h.controller.startRepairOwners();
		await settle(flowIs(h, "repair", "confirm"));
		const confirm = () =>
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "repair"; step: "confirm" }
			>;
		confirm().acknowledge(true);
		confirm().approve();
		await settle(flowIs(h, "repair", "done"));
		const done = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "repair"; step: "done" }
		>;
		expect(done.ok).toBe(false);
		expect(
			done.results[0].chains.find((row) => row.chainId === 31338),
		).toMatchObject({
			state: "failed",
			detail: expect.stringContaining("removed"),
		});
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);
		expect(h.api.recordOwnerEvent).not.toHaveBeenCalled();
	});

	it("adds nothing for a passkey when the registry cannot be read again", async () => {
		const h = harness({ chains: divergentChains() });
		await h.controller.load();
		(h.api.listCredentials as ReturnType<typeof vi.fn>).mockRejectedValue(
			new Error("network"),
		);
		h.controller.startRepairOwners();
		await settle(flowIs(h, "repair", "confirm"));
		const confirm = () =>
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "repair"; step: "confirm" }
			>;
		confirm().acknowledge(true);
		confirm().approve();
		await settle(flowIs(h, "repair", "done"));
		expect(
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ type: "repair"; step: "done" }
				>
			).ok,
		).toBe(false);
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);
	});

	it("blocks a network where the signed-in passkey is not an owner itself", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, bytesB] },
				31338: { deployed: true, owners: [bytesB] },
			},
		});
		await h.controller.load();
		const plan = h.controller.state.repair;
		expect(plan?.blockedChains.map((chain) => chain.chainId)).toEqual([31338]);
		expect(plan?.steps).toEqual([]);
	});

	it("stops at the first owner whose addition failed; the rest are not attempted", async () => {
		const h = harness({ chains: divergentChains() });
		await h.controller.load();
		const request = h.runtimeFor(31338).provider.request as ReturnType<
			typeof vi.fn
		>;
		request.mockRejectedValueOnce(
			new Error("The passkey prompt was dismissed"),
		);
		h.controller.startRepairOwners();
		await settle(flowIs(h, "repair", "confirm"));
		const confirm = () =>
			h.controller.flow as Extract<
				ManagementFlow,
				{ type: "repair"; step: "confirm" }
			>;
		confirm().acknowledge(true);
		confirm().approve();
		await settle(flowIs(h, "repair", "done"));
		const done = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "repair"; step: "done" }
		>;
		expect(done.ok).toBe(false);
		expect(done.results.map((result) => result.attempted)).toEqual([
			true,
			false,
		]);
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);
	});
});

describe("enrollment registers the new passkey with no device hint (prefer-mobile-passkeys)", () => {
	/**
	 * A browser that answers registrations with a real P-256 key, recording what it was asked. The
	 * wallet runs with any preference: enrollment takes none, so the new passkey stays on this device.
	 */
	function enrollmentBrowser(h: Harness) {
		const keys: { x: Hex; y: Hex }[] = [];
		const create = vi.fn(async (_options: CredentialCreationOptions) => {
			const pair = await crypto.subtle.generateKey(
				{ name: "ECDSA", namedCurve: "P-256" },
				true,
				["sign", "verify"],
			);
			const raw = new Uint8Array(
				await crypto.subtle.exportKey("raw", pair.publicKey),
			);
			const hex = (bytes: Uint8Array) =>
				`0x${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}` as Hex;
			keys.push({ x: hex(raw.slice(1, 33)), y: hex(raw.slice(33)) });
			const spki = await crypto.subtle.exportKey("spki", pair.publicKey);
			return {
				id: "bmV3LXBhc3NrZXk",
				rawId: new Uint8Array([7, 7, 7]).buffer,
				type: "public-key",
				getClientExtensionResults: () => ({}),
				response: {
					clientDataJSON: new TextEncoder().encode("{}").buffer,
					attestationObject: new ArrayBuffer(0),
					getPublicKey: () => spki,
					getTransports: () => ["internal"],
				},
			};
		});
		const get = vi.fn();
		Object.defineProperty(globalThis.navigator, "credentials", {
			value: { create, get },
			configurable: true,
		});
		const challenge = new Uint8Array(32).fill(7);
		vi.mocked(h.api.claimPendingAddition).mockResolvedValue({
			rpId: "wallet.example",
			challenge: btoa(String.fromCharCode(...challenge))
				.replace(/\+/g, "-")
				.replace(/\//g, "_")
				.replace(/=+$/, ""),
			pendingAdditionId: "slot-1",
			walletAddress: WALLET,
		} as never);
		// wallet-api echoes the key the device created
		vi.mocked(h.api.fillPendingAddition).mockImplementation(
			async () => ({ ok: true, publicKey: keys[keys.length - 1] }) as never,
		);
		const expectUnhinted = () => {
			expect(create).toHaveBeenCalledOnce();
			const options = create.mock.calls[0][0].publicKey as unknown as Record<
				string,
				unknown
			>;
			expect(options).not.toHaveProperty("hints");
			expect(new Uint8Array(options.challenge as Uint8Array)).toEqual(
				challenge,
			);
			expect(options.authenticatorSelection).toMatchObject({
				userVerification: "required",
				residentKey: "required",
			});
			expect(options.authenticatorSelection).not.toHaveProperty(
				"authenticatorAttachment",
			);
			expect(get).not.toHaveBeenCalled();
		};
		const fingerprintOfCreated = () =>
			ownerFingerprint(publicKeyOwnerBytes(keys[0].x, keys[0].y));
		return { create, expectUnhinted, fingerprintOfCreated };
	}

	it("adding a passkey on this device: no hint, and the fingerprint consent still comes before any owner signature", async () => {
		const h = harness({ realDeposit: true });
		const browser = enrollmentBrowser(h);
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));

		browser.expectUnhinted();
		const confirm = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "add"; step: "confirm-fingerprint" }
		>;
		expect(confirm.fingerprint).toBe(browser.fingerprintOfCreated());
		// Nothing is signed or sent until the user confirms the fingerprint.
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);

		confirm.approve();
		await settle(() => h.events.some((event) => event.startsWith("send:")));
		// The authorising owner signature goes through the chain's provider, which applies the
		// wallet's preference; the enrollment ceremony is not repeated.
		expect(h.runtimeFor(31337).provider.request).toHaveBeenCalledWith(
			expect.objectContaining({ method: "eth_sendTransaction" }),
		);
		expect(browser.create).toHaveBeenCalledOnce();
	});

	it("claiming an addition on the new device: no hint, and the fingerprint to compare is the created key's", async () => {
		const h = harness({ session: null, realDeposit: true });
		const browser = enrollmentBrowser(h);
		h.controller.startClaimOnThisDevice("AB3D9KFM");
		const input = h.controller.flow as Extract<
			ManagementFlow,
			{ type: "claim"; step: "input" }
		>;
		input.submit();
		await settle(flowIs(h, "claim", "deposited"));

		browser.expectUnhinted();
		expect(h.api.claimPendingAddition).toHaveBeenCalledWith({
			claimCode: "AB3D9KFM",
		});
		expect(
			(
				h.controller.flow as Extract<
					ManagementFlow,
					{ type: "claim"; step: "deposited" }
				>
			).fingerprint,
		).toBe(browser.fingerprintOfCreated());
	});
});
