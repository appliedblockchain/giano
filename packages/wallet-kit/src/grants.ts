/**
 * Each grant has its own storage key. `grant` and `revoke` each make one write to their own
 * origin's key and read nothing first. A shared list would need a read, a change and a write, and
 * two popups doing that at once could save a stale list and restore a revoked grant.
 */
const GRANT_KEY_PREFIX = "giano:connection-grant:";

/** Where the wallet origin keeps the external user id of the wallet in use (see runtimes). */
export const USER_ID_KEY = "giano:external-user-id";

/**
 * What a saved grant holds: the user, and so the wallet, the origin was connected to. A grant is
 * honoured only while that wallet is still the one in use. Without this, signing in with another
 * passkey ("Use another passkey") would hand the new wallet's address to every origin that had
 * connected to the old one, with no consent. A grant saved before this field existed names no
 * wallet and is not honoured: the origin connects once more.
 */
type SavedGrant = { grantedAt: string; user: string | null };

function parseGrant(raw: string | null): SavedGrant | null {
	if (raw === null) return null;
	try {
		const parsed = JSON.parse(raw) as Partial<SavedGrant> | null;
		if (
			parsed &&
			typeof parsed === "object" &&
			typeof parsed.grantedAt === "string" &&
			(typeof parsed.user === "string" || parsed.user === null)
		) {
			return { grantedAt: parsed.grantedAt, user: parsed.user };
		}
	} catch {
		// A grant from before grants named a wallet (a bare timestamp).
	}
	return null;
}

const grantKey = (dappOrigin: string) => `${GRANT_KEY_PREFIX}${dappOrigin}`;

/**
 * The dApp origins the user has connected to this wallet (WK-34).
 *
 * A grant is recorded when the user approves `eth_requestAccounts` for an origin, and is tied to
 * the wallet in use then: once another wallet is in use, the origin has no grant. Without one, an
 * origin cannot read the account or reach any method that uses it. The popup is ephemeral, so the
 * grants are kept in the wallet origin's storage, not in memory: each request after the connect
 * arrives in a fresh popup and must still find the grant.
 */
export type ConnectionGrants = {
	has: (dappOrigin: string) => boolean;
	/**
	 * Records the origin's grant. Throws when the storage refuses the write: a grant kept only in
	 * this popup's memory would outlive a revoke made in another popup.
	 */
	grant: (dappOrigin: string) => void;
	/**
	 * Removes the origin's grant. Throws when the storage refuses the write: the saved grant
	 * would otherwise let the next popup accept the origin again.
	 */
	revoke: (dappOrigin: string) => void;
};

type GrantStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;

/**
 * The wallet origin's `localStorage`, or `null` where the environment has none. The `in` check
 * does not run the property getter. The wrapper reads the property on every call, because the
 * getter throws when site data is blocked. Each method must see that error: a revoke must fail
 * instead of reporting success while a saved grant stays on disk.
 */
function defaultStorage(): GrantStorage | null {
	if (!("localStorage" in globalThis)) return null;
	return {
		getItem: (key) => globalThis.localStorage.getItem(key),
		setItem: (key, value) => globalThis.localStorage.setItem(key, value),
		removeItem: (key) => globalThis.localStorage.removeItem(key),
	};
}

function readUser(storage: GrantStorage | null): string | null {
	if (!storage) return null;
	try {
		return storage.getItem(USER_ID_KEY);
	} catch {
		return null;
	}
}

/**
 * Grants backed by `storage` (the wallet origin's `localStorage` by default). The storage is the
 * only place a grant lives, so a revoke in any popup ends it in every popup: `has` reads the
 * storage on each call. When the storage refuses a grant, `grant` throws and nothing is granted.
 * Pass `null` for no storage: the grants then live in this popup's memory, which no other popup
 * shares.
 */
export function createConnectionGrants(
	storage: GrantStorage | null = defaultStorage(),
	/**
	 * The user, and so the wallet, in use now. Read on every check, so a sign-in with another
	 * passkey ends every grant made for the wallet before it. Defaults to the wallet origin's
	 * stored external user id.
	 */
	currentUser: () => string | null = () => readUser(storage),
): ConnectionGrants {
	// With no storage, this popup's grants, each with the user it was made for. With storage, only
	// `false`, for an origin whose revoke the storage refused: the storage still holds that grant,
	// and this popup must not honour it.
	const local = new Map<string, { user: string | null } | false>();

	const saved = (dappOrigin: string): { user: string | null } | false => {
		if (!storage) return false;
		try {
			return parseGrant(storage.getItem(grantKey(dappOrigin))) ?? false;
		} catch {
			// Unreadable storage grants nothing.
			return false;
		}
	};

	const user = (): string | null => {
		try {
			return currentUser();
		} catch {
			return null;
		}
	};

	return {
		has: (dappOrigin) => {
			const grant = local.get(dappOrigin) ?? saved(dappOrigin);
			return grant !== false && grant.user === user();
		},
		grant: (dappOrigin) => {
			const record: SavedGrant = {
				grantedAt: new Date().toISOString(),
				user: user(),
			};
			if (!storage) {
				local.set(dappOrigin, { user: record.user });
				return;
			}
			// A refused write throws to the caller and grants nothing.
			storage.setItem(grantKey(dappOrigin), JSON.stringify(record));
			local.delete(dappOrigin);
		},
		revoke: (dappOrigin) => {
			if (!storage) {
				local.delete(dappOrigin);
				return;
			}
			try {
				storage.removeItem(grantKey(dappOrigin));
				local.delete(dappOrigin);
			} catch (error) {
				// This popup stops serving the origin; the caller must report the failure.
				local.set(dappOrigin, false);
				throw error;
			}
		},
	};
}
