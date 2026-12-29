/**
 * How many `eth_prepareUserOperation` requests one origin may make for one account in
 * {@link PREPARE_WINDOW_MS}.
 *
 * The method needs no consent, and each call makes the sponsorship service sign an authorisation
 * and hold a reservation against the tenant's balance for 300 s. The service lets one sender hold
 * 16 at a time, and past that it refuses the sender's own transactions too. Eight is half of that:
 * an origin that prepares in a loop cannot use up the account's allowance by itself, and the other
 * half stays free for what the user actually sends. An honest raw flow prepares once per operation
 * and each operation then needs the user's passkey, so eight in five minutes is out of its reach.
 */
export const PREPARE_LIMIT = 8;

/** The sliding window of {@link PREPARE_LIMIT}: the lifetime of a sponsorship reservation. */
export const PREPARE_WINDOW_MS = 300_000;

const KEY_PREFIX = "giano:prepare-window:";

type ThrottleStorage = Pick<Storage, "getItem" | "setItem">;

/** Counts an origin's `eth_prepareUserOperation` requests for an account. */
export type PrepareThrottle = {
	/**
	 * Records one request. Returns null when it is within the limit, otherwise the milliseconds
	 * until the origin may prepare again, and records nothing.
	 */
	take: (dappOrigin: string, account: string) => number | null;
};

/** The wallet origin's `localStorage`, read on every call (see grants.ts); null where there is none. */
function defaultStorage(): ThrottleStorage | null {
	if (!("localStorage" in globalThis)) return null;
	return {
		getItem: (key) => globalThis.localStorage.getItem(key),
		setItem: (key, value) => globalThis.localStorage.setItem(key, value),
	};
}

function parseTimes(raw: string | null): number[] {
	if (raw === null) return [];
	try {
		const parsed: unknown = JSON.parse(raw);
		if (Array.isArray(parsed))
			return parsed.filter(
				(time): time is number =>
					typeof time === "number" && Number.isFinite(time),
			);
	} catch {
		// Unreadable: counted as empty, and this popup's own memory still counts.
	}
	return [];
}

/**
 * A throttle kept in `storage` (the wallet origin's `localStorage` by default), beside the
 * connection grants: the popup is ephemeral, so a count kept in memory alone would start again
 * each time the application reopened it. The count is also kept in this popup's memory, and the
 * larger of the two applies: storage that cannot be read or written (blocked site data, a full
 * quota) never lifts the limit, it only stops other popups from sharing the count. Pass `null`
 * for memory alone.
 */
export function createPrepareThrottle(
	storage: ThrottleStorage | null = defaultStorage(),
	now: () => number = Date.now,
): PrepareThrottle {
	const memory = new Map<string, number[]>();

	return {
		take: (dappOrigin, account) => {
			const key = `${KEY_PREFIX}${account.toLowerCase()}:${dappOrigin}`;
			const time = now();
			let stored: number[] = [];
			if (storage) {
				try {
					stored = parseTimes(storage.getItem(key));
				} catch {
					stored = [];
				}
			}
			// A time in the future (a clock set back) counts until the window from now has passed.
			const live = (times: number[]) =>
				times.filter((at) => at > time - PREPARE_WINDOW_MS);
			const own = live(memory.get(key) ?? []);
			const shared = live(stored);
			const times = (shared.length > own.length ? shared : own)
				.map((at) => Math.min(at, time))
				.sort((a, b) => a - b)
				.slice(-PREPARE_LIMIT);
			if (times.length >= PREPARE_LIMIT) {
				memory.set(key, times);
				const oldest = times[0] ?? time;
				return Math.max(1, oldest + PREPARE_WINDOW_MS - time);
			}
			times.push(time);
			memory.set(key, times);
			if (storage) {
				try {
					storage.setItem(key, JSON.stringify(times));
				} catch {
					// Kept in memory above.
				}
			}
			return null;
		},
	};
}
