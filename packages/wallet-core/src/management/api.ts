import type { Hex } from "viem";
import { serializeRegistrationCredential } from "../provider-injection/wallet-api/serialization";
import { SessionEndedError } from "../provider-injection/wallet-api/session-ended-error";

/**
 * Client for the wallet-api's wallet-management surface: the pending-addition lifecycle
 * (D8), credential naming and removal. This is plain fetch against documented endpoints —
 * no Giano-specific privilege — so a bring-your-own-UI tenant drives exactly the same
 * calls the stock interface does (WM-60).
 */

export type PendingAdditionStatus =
	| "open"
	| "filled"
	| "consumed"
	| "declined"
	| "expired";

/**
 * The device and browser a passkey was added from, from that request's User-Agent (PS-1).
 * Self-reported by the browser, display only. Null fields when unknown.
 */
export type PasskeyAddedFrom = {
	device: string | null;
	browser: string | null;
};

/**
 * How a new device names its slot: a level-0 claim code (a bare string, as before), or a member
 * invite's token (openspec member-invites).
 */
export type PendingAdditionRoute =
	| string
	| { claimCode: string }
	| { inviteToken: string };

const routeBody = (route: PendingAdditionRoute) =>
	typeof route === "string" ? { claimCode: route } : route;

export type PendingAddition = {
	id: string;
	/** `invite` for a member invite (level 1). Absent from a wallet-api that predates invites. */
	kind?: "device" | "invite";
	/** A member invite's label. */
	label?: string | null;
	status: PendingAdditionStatus;
	expiresAt: string;
	publicKey: { x: Hex; y: Hex } | null;
	/** Where the deposited key came from, once deposited. Absent from an older wallet-api. */
	addedFrom?: PasskeyAddedFrom | null;
};

/** A member invite as the admin's wallet lists it: open, or waiting for the admin's approval. */
export type MemberInvite = PendingAddition & {
	kind: "invite";
	label: string;
	createdAt: string;
	/** When the member's passkey arrived; null while the invite is open. */
	filledAt: string | null;
	/** The member's passkey provider, from its AAGUID; null when unknown or not yet set up. */
	provider: string | null;
};

/** Where a member's invite stands, as their join screen sees it. */
export type MemberInviteState =
	| "open"
	| "waiting"
	| "approved"
	| "declined"
	| "expired";

/** What the session's tenant allows (openspec member-invites). */
export type TenantCapabilities = {
	memberInvites: {
		enabled: boolean;
		ttlSeconds: number;
		/**
		 * False when the tenant skips the fingerprint comparison on member invites (openspec
		 * invite-fingerprint-option). Absent from a wallet-api that predates it, which means true.
		 */
		fingerprintCheck?: boolean;
	};
};

/**
 * A deposited key the wallet never bound: the owner change may have reached the chain while saving
 * it failed. `completePendingAddition` saves it once the chain lists the key.
 */
export type UnsavedAddition = {
	id: string;
	publicKey: { x: Hex; y: Hex };
	addedFrom: PasskeyAddedFrom;
};

/**
 * Where a passkey is stored, as its authenticator reported it to wallet-api (PS-1). Display only:
 * never an input to any decision. Every field is null for a passkey registered before wallet-api
 * recorded it.
 */
export type PasskeyStorage = {
	/** The passkey provider (e.g. "Google Password Manager", "1Password"), or null when unknown. */
	provider: string | null;
	/** True when the passkey is backed up (synced), false when it is not. */
	synced: boolean | null;
	/** 'singleDevice': it cannot leave its authenticator. 'multiDevice': it can be synced. */
	deviceType: "singleDevice" | "multiDevice" | null;
	/** The authenticator's AAGUID, as reported. */
	aaguid: string | null;
};

export type RegistryCredential = {
	credentialId: string;
	walletAddress: string;
	name: string | null;
	publicKeyX: Hex;
	publicKeyY: Hex;
	transports: string[] | null;
	createdAt: string;
	removedAt: string | null;
	/** Absent from a wallet-api that predates it. */
	storage?: PasskeyStorage;
	/** The device and browser it was added from. Absent from a wallet-api that predates it. */
	addedFrom?: PasskeyAddedFrom;
};

/**
 * Carries the machine-readable error code, so a caller can tell `pending-expired` from a
 * network failure (WM-23) and key its copy off the code rather than the prose.
 */
export class WalletManagementApiError extends Error {
	constructor(
		public readonly code: string,
		message: string,
		public readonly status: number,
	) {
		super(message);
		this.name = "WalletManagementApiError";
	}
}

export type CreateWalletManagementApiOptions = {
	/** Base URL of the wallet-api (e.g. '/api' when proxied same-origin). */
	apiUrl: string;
	/** Session bearer for the authenticated endpoints; claim/fill need none by design (WM-19). */
	getSessionToken?: () => string | null;
	/**
	 * Ends the session when wallet-api refuses it (401); the injection's `onUnauthorized` (G5),
	 * given the token the refused request carried.
	 */
	onUnauthorized?: (token: string) => void;
	fetch?: typeof fetch;
};

/** The wallet-api's credential-registry and pending-addition endpoints, as typed calls. */
export type WalletManagementApi = {
	me: () => Promise<{
		externalUserId: string;
		walletAddress: Hex;
		credentialId: string;
		/** What the session's tenant allows. Absent from a wallet-api that predates it. */
		tenant?: TenantCapabilities;
	}>;
	listCredentials: () => Promise<RegistryCredential[]>;
	renameCredential: (
		credentialId: string,
		name: string | null,
	) => Promise<{ ok: true; name: string | null }>;
	/** Tells the registry an owner key was removed on-chain; it verifies before believing. */
	markCredentialRemoved: (
		credentialId: string,
	) => Promise<{ ok: true; removedCurrentSession: boolean }>;
	openPendingAddition: () => Promise<{
		id: string;
		claimCode: string;
		expiresAt: string;
	}>;
	getPendingAddition: (id: string) => Promise<PendingAddition>;
	/**
	 * Of the keys named (at most 50), the ones deposited for this wallet and never bound: one entry
	 * per key, its newest slot.
	 */
	listUnsavedAdditions: (
		publicKeys: { x: Hex; y: Hex }[],
	) => Promise<UnsavedAddition[]>;
	/**
	 * Declines a pending addition. "fingerprint-mismatch" (the default) is the alertable WM-52 event;
	 * "cancelled" is the user leaving the flow, recorded apart.
	 */
	declinePendingAddition: (
		id: string,
		reason?: "fingerprint-mismatch" | "cancelled",
	) => Promise<{ ok: true }>;
	completePendingAddition: (
		id: string,
		body: { chainIds: number[]; name?: string },
	) => Promise<{ ok: true; credentialId: string }>;
	claimPendingAddition: (route: PendingAdditionRoute) => Promise<{
		rpId: string;
		challenge: string;
		pendingAdditionId: string;
		/** The wallet being joined. Absent from a wallet-api that predates it. */
		walletAddress?: Hex;
		/** A member invite's label; null for a device slot. */
		label?: string | null;
	}>;
	fillPendingAddition: (
		route: PendingAdditionRoute,
		credential: Omit<PublicKeyCredential, "toJSON">,
	) => Promise<{ ok: true; publicKey: { x: Hex; y: Hex } }>;

	// ── member invites (openspec member-invites) ──
	/**
	 * Opens a member invite bound to the session's wallet. The token is returned only here; put it
	 * in the link with `inviteUrl`. Refused with `invites-not-enabled` unless a platform admin
	 * turned member invites on for the tenant.
	 */
	openInvite: (
		label: string,
	) => Promise<{ id: string; inviteToken: string; expiresAt: string }>;
	/** The session user's invites that are open or waiting for approval, newest first. */
	listInvites: () => Promise<MemberInvite[]>;
	/** Where an invite stands, for the member's join screen. Needs no session: the token is enough. */
	inviteStatus: (inviteToken: string) => Promise<MemberInviteState>;
	/**
	 * The same, with whether the member's screen shows the fingerprint for the admin to compare
	 * (openspec invite-fingerprint-option). True from a wallet-api that does not say.
	 */
	readInvite: (
		inviteToken: string,
	) => Promise<{ state: MemberInviteState; fingerprintCheck: boolean }>;
	recordOwnerEvent: (body: {
		action: "owner-added" | "owner-removed" | "owner-change-refused";
		ownerKind: "address" | "passkey";
		owner: string;
		chainIds: number[];
		detail?: string;
	}) => Promise<{ ok: true }>;
};

export function createWalletManagementApi(
	options: CreateWalletManagementApiOptions,
): WalletManagementApi {
	const base = options.apiUrl.replace(/\/$/, "");
	const fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);

	async function api<T>(
		path: string,
		init: RequestInit & { auth?: boolean } = {},
	): Promise<T> {
		// Only set the JSON content-type when there IS a body: Fastify rejects an empty body
		// that declares application/json, and several of these endpoints are bodyless POSTs.
		const headers: Record<string, string> = {
			...(init.body !== undefined
				? { "content-type": "application/json" }
				: {}),
			...(init.headers as Record<string, string> | undefined),
		};
		const token = init.auth ? options.getSessionToken?.() : undefined;
		if (init.auth) {
			if (!token)
				throw new WalletManagementApiError(
					"no-session",
					`${path} requires a session — sign in first`,
					401,
				);
			headers.authorization = `Bearer ${token}`;
		}
		const response = await fetchImpl(`${base}${path}`, { ...init, headers });
		if (response.status === 401 && token) {
			// A sign-in replaced the session while this was in flight: not the end of the new one.
			if (options.getSessionToken?.() !== token)
				throw new WalletManagementApiError(
					"session-replaced",
					`${path} was sent with a session that has since been replaced; try again`,
					401,
				);
			options.onUnauthorized?.(token);
			throw new SessionEndedError();
		}
		if (!response.ok) {
			let code = String(response.status);
			let message = `${path} failed with ${response.status}`;
			try {
				const body = (await response.json()) as {
					error?: string;
					message?: string;
				};
				code = body.error ?? code;
				message = body.message ?? message;
			} catch {
				// non-JSON error body
			}
			throw new WalletManagementApiError(code, message, response.status);
		}
		return (await response.json()) as T;
	}

	const readInvite = async (inviteToken: string) => {
		const { status, fingerprintCheck } = await api<{
			status: MemberInviteState;
			fingerprintCheck?: boolean;
		}>("/v1/wallet/pending-additions/invite/status", {
			method: "POST",
			body: JSON.stringify({ inviteToken }),
		});
		return { state: status, fingerprintCheck: fingerprintCheck !== false };
	};

	return {
		me: () =>
			api<{
				externalUserId: string;
				walletAddress: Hex;
				credentialId: string;
				tenant?: TenantCapabilities;
			}>("/v1/me", { auth: true }),

		listCredentials: async () =>
			(
				await api<{ credentials: RegistryCredential[] }>("/v1/me/credentials", {
					auth: true,
				})
			).credentials,

		renameCredential: (credentialId: string, name: string | null) =>
			api<{ ok: true; name: string | null }>(
				`/v1/me/credentials/${encodeURIComponent(credentialId)}`,
				{
					method: "PATCH",
					auth: true,
					body: JSON.stringify({ name }),
				},
			),

		/** Tells the registry an owner key was removed on-chain; it verifies before believing. */
		markCredentialRemoved: (credentialId: string) =>
			api<{ ok: true; removedCurrentSession: boolean }>(
				`/v1/me/credentials/${encodeURIComponent(credentialId)}/removed`,
				{
					method: "POST",
					auth: true,
				},
			),

		// ── Pending additions — the authorising device's side (session-bound, WM-19) ──

		openPendingAddition: () =>
			api<{ id: string; claimCode: string; expiresAt: string }>(
				"/v1/wallet/pending-additions",
				{ method: "POST", auth: true },
			),

		getPendingAddition: (id: string) =>
			api<PendingAddition>(`/v1/wallet/pending-additions/${id}`, {
				auth: true,
			}),

		listUnsavedAdditions: async (publicKeys: { x: Hex; y: Hex }[]) =>
			(
				await api<{ additions: UnsavedAddition[] }>(
					"/v1/wallet/pending-additions/unsaved",
					{
						method: "POST",
						auth: true,
						body: JSON.stringify({ publicKeys }),
					},
				)
			).additions,

		declinePendingAddition: (
			id: string,
			reason?: "fingerprint-mismatch" | "cancelled",
		) =>
			api<{ ok: true }>(`/v1/wallet/pending-additions/${id}/decline`, {
				method: "POST",
				auth: true,
				...(reason ? { body: JSON.stringify({ reason }) } : {}),
			}),

		completePendingAddition: (
			id: string,
			body: { chainIds: number[]; name?: string },
		) =>
			api<{ ok: true; credentialId: string }>(
				`/v1/wallet/pending-additions/${id}/complete`,
				{
					method: "POST",
					auth: true,
					body: JSON.stringify(body),
				},
			),

		// ── Pending additions — the new device's side (the claim code only routes) ──

		claimPendingAddition: (route: PendingAdditionRoute) =>
			api<{
				rpId: string;
				challenge: string;
				pendingAdditionId: string;
				walletAddress?: Hex;
				label?: string | null;
			}>("/v1/wallet/pending-additions/claim", {
				method: "POST",
				body: JSON.stringify(routeBody(route)),
			}),

		fillPendingAddition: (
			route: PendingAdditionRoute,
			credential: Omit<PublicKeyCredential, "toJSON">,
		) =>
			api<{ ok: true; publicKey: { x: Hex; y: Hex } }>(
				"/v1/wallet/pending-additions/claim/fill",
				{
					method: "POST",
					body: JSON.stringify({
						...routeBody(route),
						response: serializeRegistrationCredential(credential),
					}),
				},
			),

		// ── Member invites (openspec member-invites) ──

		openInvite: (label: string) =>
			api<{ id: string; inviteToken: string; expiresAt: string }>(
				"/v1/wallet/pending-additions",
				{
					method: "POST",
					auth: true,
					body: JSON.stringify({ kind: "invite", label }),
				},
			),

		listInvites: async () =>
			(
				await api<{ invites: MemberInvite[] }>(
					"/v1/wallet/pending-additions?kind=invite",
					{ auth: true },
				)
			).invites,

		inviteStatus: async (inviteToken: string) =>
			(await readInvite(inviteToken)).state,

		readInvite,

		// ── Audit for owner changes the registry has no row for (WM-50) ──

		recordOwnerEvent: (body: {
			action: "owner-added" | "owner-removed" | "owner-change-refused";
			ownerKind: "address" | "passkey";
			owner: string;
			chainIds: number[];
			detail?: string;
		}) =>
			api<{ ok: true }>("/v1/wallet/owner-events", {
				method: "POST",
				auth: true,
				body: JSON.stringify(body),
			}),
	};
}
