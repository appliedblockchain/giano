/**
 * The one poll timer of a management controller, shared by every flow: at most one poll runs at a
 * time, and `stop` clears whichever is current. A flow that polls stops the timer itself before it
 * starts its own, and each tick checks that its flow is still the current one before it acts.
 */
export type Poller = {
	/** Clears the timer, whichever poll set it. Does nothing when none is set. */
	stop: () => void;
	/**
	 * Starts a poll, without stopping one that runs: the caller stops it first.
	 *
	 * Without `backoff`, `tick` runs every `intervalMs` until `stop`. With it, the first `tick` runs
	 * after `intervalMs` and no other is scheduled: `tick` asks for the next one with the `next` it
	 * is given, and each wait is `factor` times the one before, up to `capMs`.
	 */
	start: (options: {
		intervalMs: number;
		backoff?: { factor: number; capMs: number };
		tick: (next: () => void) => void;
	}) => void;
};

export function createPoller(): Poller {
	let timer:
		| ReturnType<typeof setInterval>
		| ReturnType<typeof setTimeout>
		| null = null;
	const none = () => undefined;
	return {
		stop() {
			if (timer) {
				// One timer at a time, from setInterval or setTimeout: clearInterval clears either.
				clearInterval(timer);
				timer = null;
			}
		},
		start({ intervalMs, backoff, tick }) {
			if (!backoff) {
				timer = setInterval(() => tick(none), intervalMs);
				return;
			}
			let delay = intervalMs;
			const next = () => {
				timer = setTimeout(() => tick(next), delay);
				delay = Math.min(delay * backoff.factor, backoff.capMs);
			};
			next();
		},
	};
}

/**
 * How a device waiting for another's decision polls: each wait doubles, up to 15 times the first.
 * The endpoints it asks share the per-IP ceremony rate limit.
 */
export const POLL_BACKOFF = (
	intervalMs: number,
): { factor: number; capMs: number } => ({
	factor: 2,
	capMs: intervalMs * 15,
});
