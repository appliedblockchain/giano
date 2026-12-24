/**
 * What the wallet origin keeps in the browser's `localStorage`: every key the kit reads or writes,
 * and the one way it reaches the storage.
 *
 * The keys and the format of their values hold user state on devices in the field: neither may
 * change without a migration.
 */

/** The wallet-api session token of the wallet in use (see runtimes). */
export const SESSION_TOKEN_KEY = "giano:session-token";

/** The external user id of the wallet in use (see runtimes); a grant is tied to it (see grants). */
export const USER_ID_KEY = "giano:external-user-id";

/**
 * The prefix of a connection grant's key, followed by the application's origin. Its value is JSON:
 * `{ grantedAt, user }` (see grants).
 */
export const CONNECTION_GRANT_KEY_PREFIX = "giano:connection-grant:";

/** `"1"` when this device is known to hold a passkey for the wallet origin (see passkey-on-device). */
export const PASSKEY_ON_DEVICE_KEY = "giano:passkey-on-device";

/**
 * Until when, in epoch milliseconds, a passkey this device deposited into a pending addition may
 * still be approved (see passkey-on-device).
 */
export const PASSKEY_JOINING_UNTIL_KEY = "giano:passkey-joining-until";

/**
 * The invites this device set up a passkey for, as JSON keyed by the hash of the invite's token,
 * never the token itself (see invite-joins).
 */
export const INVITE_JOINS_KEY = "giano:invite-joins";

/** The part of `Storage` the kit uses, so a test or a caller can give its own. */
export type WalletStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;

/**
 * The wallet origin's `localStorage`.
 *
 * Its one failure policy is to hide nothing: every call reads the global again, because its getter
 * throws when site data is blocked, and each method lets that error out, as it does the error of an
 * environment with no `localStorage` at all. What a failure means is the caller's to say: a grant
 * that cannot be revoked must fail loudly, a device mark that cannot be written is only a hint lost,
 * and the runtimes cannot start without the session's storage.
 */
export const browserStorage: WalletStorage = {
	getItem: (key) => localStorage.getItem(key),
	setItem: (key, value) => localStorage.setItem(key, value),
	removeItem: (key) => localStorage.removeItem(key),
};

/**
 * {@link browserStorage}, or `null` where the environment has no `localStorage`. The `in` check
 * does not run the property getter, so it does not throw where site data is blocked.
 */
export function browserStorageOrNull(): WalletStorage | null {
	return "localStorage" in globalThis ? browserStorage : null;
}
