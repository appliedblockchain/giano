import { isIPv4, isIPv6 } from "node:net";

/**
 * Fixed one-minute windows, in memory, for keys a caller can choose or multiply: a client address,
 * a user of a tenant. The windows that are keyed on a tenant id alone stay plain Maps, because a
 * tenant is an operator's record and their number is small.
 *
 * Growth is bounded. A window untouched for a minute is dropped when the map reaches `sweepAt`, and
 * the map never holds more than `maxKeys` windows. At that cap a key that has no window is NOT
 * counted here (`take` answers "untracked") and the caller applies its wider window alone, the
 * tenant's. The two alternatives are worse:
 *
 * - Refusing unknown keys at the cap would let whoever filled the map lock every new client out.
 * - Evicting a live window to make room would hand a refused caller a fresh budget on demand.
 *
 * So at the cap the keys already counted keep their limit, a refused key stays refused until its
 * minute ends, and a new key gets what every key had before these windows existed. Someone who can
 * present `maxKeys` distinct keys in a minute can present a fresh key for each request anyway, so
 * the cap gives them nothing they did not have.
 */
export const RATE_WINDOW_MS = 60_000;

/**
 * The most per-user windows one map holds (`<tenant>:<user>` keys; about 10 MB at the cap). A user
 * is a registered account behind a session, so reaching this takes that many accounts active in
 * one minute; past it a new user is held by the tenant's window alone.
 */
export const MAX_USER_WINDOWS = 50_000;

export type SlotResult = "ok" | "refused" | "untracked";

export type RateWindows = {
	/** Takes one slot of `key`'s window. A refused call takes no slot from any other window. */
	take: (key: string, limit: number) => SlotResult;
	/** The windows held now, for tests and gauges. */
	readonly size: number;
};

export function createRateWindows(opts: {
	maxKeys: number;
	/** The size at which stale windows are swept on the next new key. Default: a quarter of `maxKeys`. */
	sweepAt?: number;
	now?: () => number;
}): RateWindows {
	const { maxKeys } = opts;
	const sweepAt = Math.min(maxKeys, opts.sweepAt ?? Math.max(1, maxKeys >> 2));
	const now = opts.now ?? Date.now;
	const windows = new Map<string, { windowStart: number; count: number }>();
	/** A sweep walks the whole map, so at the cap it runs at most once a second, not once a request. */
	let sweptAt = Number.NEGATIVE_INFINITY;

	const sweep = (at: number) => {
		sweptAt = at;
		for (const [key, window] of windows)
			if (at - window.windowStart >= RATE_WINDOW_MS) windows.delete(key);
	};

	return {
		take(key, limit) {
			const at = now();
			const window = windows.get(key);
			if (window && at - window.windowStart < RATE_WINDOW_MS) {
				window.count += 1;
				return window.count <= limit ? "ok" : "refused";
			}
			if (window) {
				window.windowStart = at;
				window.count = 1;
				return "ok";
			}
			if (windows.size >= sweepAt && at - sweptAt >= 1000) sweep(at);
			if (windows.size >= maxKeys) return "untracked";
			windows.set(key, { windowStart: at, count: 1 });
			return "ok";
		},
		get size() {
			return windows.size;
		},
	};
}

/**
 * The key a client address is counted under. IPv4: the address. IPv6: its /64, because a single
 * subscriber is routinely given a whole /64 (RFC 6177) and can use any address in it, so counting
 * per address would give one client 2^64 budgets. An IPv4-mapped IPv6 address
 * (`::ffff:198.51.100.7`) is counted as the IPv4 address it carries.
 */
export function clientRateKey(ip: string): string {
	if (isIPv4(ip)) return ip;
	// A zone id (`fe80::1%en0`) names the interface, not the peer.
	const address = ip.split("%")[0] ?? ip;
	if (!isIPv6(address)) return ip;
	const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
	if (mapped?.[1]) return mapped[1];
	const [head = "", tail = ""] = address.split("::");
	const groups = (part: string) => (part === "" ? [] : part.split(":"));
	const left = groups(head);
	const right = address.includes("::") ? groups(tail) : [];
	// A trailing dotted quad stands for the last two groups; they are beyond the /64 either way.
	const rightLength =
		right.length + (right.at(-1)?.includes(".") === true ? 1 : 0);
	const zeros = Math.max(0, 8 - left.length - rightLength);
	const prefix = [...left, ...Array<string>(zeros).fill("0"), ...right]
		.slice(0, 4)
		.map((group) => Number.parseInt(group, 16).toString(16));
	return `${prefix.join(":")}::/64`;
}
