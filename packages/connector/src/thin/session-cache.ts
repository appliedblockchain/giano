/** Pre-namespacing cache key — migrated to the per-wallet key on first read. */
const LEGACY_STORAGE_KEY = "giano:sdk:session";

export type CachedSession = { accounts: string[]; chainId: string };

export type SessionCache = {
	read: () => CachedSession | null;
	write: (session: CachedSession | null) => void;
};

/**
 * The dApp-side record of a connection: the accounts and chain the wallet granted, kept so
 * `eth_accounts` answers without a popup. Without a storage nothing is kept.
 */
export function createSessionCache({
	storage,
	walletOrigin,
	chainId,
}: {
	storage: Pick<Storage, "getItem" | "setItem" | "removeItem"> | undefined;
	walletOrigin: string;
	chainId: number;
}): SessionCache {
	// Namespaced per wallet origin + chain: one dApp origin may legitimately address two
	// wallet origins (two tenants), and an unnamespaced key would cross-answer eth_accounts.
	const storageKey = `giano:sdk:session:${walletOrigin}:${chainId}`;

	const read = (): CachedSession | null => {
		try {
			let raw = storage?.getItem(storageKey);
			if (!raw) {
				// one-time migration from the pre-namespacing key
				const legacy = storage?.getItem(LEGACY_STORAGE_KEY);
				if (legacy) {
					storage?.setItem(storageKey, legacy);
					storage?.removeItem(LEGACY_STORAGE_KEY);
					raw = legacy;
				}
			}
			return raw ? (JSON.parse(raw) as CachedSession) : null;
		} catch {
			return null;
		}
	};
	const write = (session: CachedSession | null) => {
		if (!storage) return;
		if (session) storage.setItem(storageKey, JSON.stringify(session));
		else storage.removeItem(storageKey);
	};

	return { read, write };
}
