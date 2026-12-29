import {
	isSessionEndedError,
	type RegistryCredential,
} from "@appliedblockchain/giano-wallet-core";
import type { SignedInAccount } from "../requests";
import type { WalletRuntime } from "../runtimes";
import { managementApiFor } from "../wallet-api";

// What the host needs of wallet-api, as four small interfaces a test can replace, and their
// defaults over wallet-api's management API with each runtime's session.

/** The `data.reason` of the 4200 a wallet answers `giano_inviteMember` with when invites are off. */
export const INVITES_NOT_ENABLED_REASON: string = "invites-not-enabled";

/** What the host needs of wallet-api to answer `giano_inviteMember` (openspec member-invites). */
export type HostInvites = {
	/** The tenant's member-invite switch, as the session sees it; null from an older wallet-api. */
	policy: (runtime: WalletRuntime) => Promise<{ enabled: boolean } | null>;
	/** Opens an invite bound to the session's wallet. */
	open: (
		runtime: WalletRuntime,
		label: string,
	) => Promise<{ inviteToken: string; expiresAt: string }>;
	/** The origin invite links point at: the wallet origin. */
	walletOrigin: () => string;
};

/**
 * The default {@link HostInvites}: wallet-api's management API with each runtime's session. Invite
 * links point at `walletOrigin` when given, else at this page's origin.
 */
export function createHostInvites(
	walletApiUrl: string,
	walletOrigin?: string,
): HostInvites {
	const apiFor = (runtime: WalletRuntime) =>
		managementApiFor(walletApiUrl, runtime);
	return {
		policy: async (runtime) =>
			(await apiFor(runtime).me()).tenant?.memberInvites ?? null,
		open: (runtime, label) => apiFor(runtime).openInvite(label),
		walletOrigin: () => walletOrigin ?? globalThis.location.origin,
	};
}

/** What the host needs of wallet-api to say which account is signed in. */
export type HostAccounts = {
	/**
	 * The session's account; "signed-out" when wallet-api refuses the session, and null when the
	 * account cannot be read in time. Never rejects, and never ends the session.
	 */
	current: (
		runtime: WalletRuntime,
	) => Promise<SignedInAccount | "signed-out" | null>;
};

/** How long a connect waits for the signed-in account before its screen shows without it. */
export const ACCOUNT_READ_TIMEOUT_MS = 5_000;

/** The default {@link HostAccounts}: wallet-api's `/v1/me` and registry with the runtime's session. */
export function createHostAccounts(
	walletApiUrl: string,
	readTimeoutMs: number = ACCOUNT_READ_TIMEOUT_MS,
): HostAccounts {
	return {
		current: async (runtime) => {
			// No onUnauthorized: a refused session is about to be replaced by this connect's sign-in, and
			// ending it here would announce "your session ended" in the middle of it.
			const api = managementApiFor(walletApiUrl, runtime, {
				reportUnauthorized: false,
			});
			const credentials = withinTime(api.listCredentials(), readTimeoutMs);
			// Awaited only once the address is known; its failure is the missing name's, not the account's.
			credentials.catch(() => undefined);
			try {
				const me = await withinTime(api.me(), readTimeoutMs);
				if (!me) return null;
				const rows = await credentials.catch(() => null);
				return {
					address: me.walletAddress,
					credential:
						rows?.find((row) => row.credentialId === me.credentialId) ?? null,
				};
			} catch (error) {
				return isSessionEndedError(error) ? "signed-out" : null;
			}
		},
	};
}

/**
 * Whether wallet-api refuses the runtime's session, for a wallet without account selection. False
 * when it did not say in time. Never rejects, and never ends the session (see createHostAccounts).
 */
export type HostSessionRefused = (runtime: WalletRuntime) => Promise<boolean>;

/** The default {@link HostSessionRefused}: wallet-api's `/v1/me` with the runtime's session. */
export function createHostSessionRefused(
	walletApiUrl: string,
	readTimeoutMs: number = ACCOUNT_READ_TIMEOUT_MS,
): HostSessionRefused {
	return async (runtime) => {
		const api = managementApiFor(walletApiUrl, runtime, {
			reportUnauthorized: false,
		});
		try {
			await withinTime(api.me(), readTimeoutMs);
			return false;
		} catch (error) {
			return isSessionEndedError(error);
		}
	};
}

/** The promise's value, or null when it takes longer than `timeoutMs`. */
async function withinTime<T>(
	promise: Promise<T>,
	timeoutMs: number,
): Promise<T | null> {
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		return await Promise.race([
			promise,
			new Promise<null>((resolve) => {
				timer = setTimeout(() => resolve(null), timeoutMs);
			}),
		]);
	} finally {
		clearTimeout(timer);
	}
}

/** What the host needs of wallet-api for the 'created' screen (openspec passkey-naming-ux). */
export type HostNewPasskeys = {
	/**
	 * The new passkey's registry row; null when it cannot be read in time. Never rejects, and the
	 * default gives up after {@link NEW_PASSKEY_READ_TIMEOUT_MS}.
	 */
	credential: (
		runtime: WalletRuntime,
		credentialId: string,
	) => Promise<RegistryCredential | null>;
	/** Names the passkey; resolves to whether it was saved. Never rejects. */
	rename: (
		runtime: WalletRuntime,
		credentialId: string,
		name: string,
	) => Promise<boolean>;
};

/** How long the 'created' screen waits for the new passkey's registry row by default. */
export const NEW_PASSKEY_READ_TIMEOUT_MS = 5_000;

/** The default {@link HostNewPasskeys}: wallet-api's registry with each runtime's session. */
export function createHostNewPasskeys(
	walletApiUrl: string,
	/** How long the 'created' screen waits for the registry row before it shows without it. */
	credentialReadTimeoutMs: number = NEW_PASSKEY_READ_TIMEOUT_MS,
): HostNewPasskeys {
	const apiFor = (runtime: WalletRuntime) =>
		managementApiFor(walletApiUrl, runtime);
	return {
		credential: async (runtime, credentialId) => {
			// Display only, so a slow or stalled wallet-api never holds the screen back: past the
			// deadline the screen shows without where the passkey is stored.
			try {
				const rows = await withinTime(
					apiFor(runtime).listCredentials(),
					credentialReadTimeoutMs,
				);
				return rows?.find((row) => row.credentialId === credentialId) ?? null;
			} catch {
				return null;
			}
		},
		rename: async (runtime, credentialId, name) => {
			try {
				await apiFor(runtime).renameCredential(credentialId, name);
				return true;
			} catch {
				return false;
			}
		},
	};
}
