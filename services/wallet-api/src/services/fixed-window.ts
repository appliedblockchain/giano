/** Windows untouched for longer than the window are dropped when the map grows past this many keys. */
const SWEEP_AT = 1024;

/**
 * A per-key fixed-window counter, in memory and single-process: the limiter behind the paymaster
 * route, the bundler relay, the user-operation relay and the read relays. A key is a tenant or a
 * session.
 *
 * `take` counts one call against the key's window and says whether it is within `limit`. The first
 * call of a window is always within it, and a refused call still counts. The limit is given per
 * call because some callers read it from the tenant's policy each time.
 */
export function createFixedWindow(windowMs = 60_000) {
	const windows = new Map<string, { windowStart: number; count: number }>();
	return {
		take(key: string, limit: number): boolean {
			const now = Date.now();
			const window = windows.get(key);
			if (!window || now - window.windowStart >= windowMs) {
				if (!window && windows.size >= SWEEP_AT) {
					for (const [stale, entry] of windows)
						if (now - entry.windowStart >= windowMs) windows.delete(stale);
				}
				windows.set(key, { windowStart: now, count: 1 });
				return true;
			}
			window.count += 1;
			return window.count <= limit;
		},
		/** How many keys hold a window, stale ones included until the next sweep. */
		get size(): number {
			return windows.size;
		},
	};
}

export type FixedWindow = ReturnType<typeof createFixedWindow>;
