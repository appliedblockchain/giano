import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createPoller } from "../../src/management/poll";

describe("the management controller's poll timer", () => {
	beforeEach(() => vi.useFakeTimers());
	afterEach(() => vi.useRealTimers());

	it("ticks at a fixed interval until stopped", () => {
		const poller = createPoller();
		const tick = vi.fn();
		poller.start({ intervalMs: 100, tick });
		vi.advanceTimersByTime(99);
		expect(tick).not.toHaveBeenCalled();
		vi.advanceTimersByTime(201);
		expect(tick).toHaveBeenCalledTimes(3);
		poller.stop();
		vi.advanceTimersByTime(1000);
		expect(tick).toHaveBeenCalledTimes(3);
	});

	it("with a backoff, ticks once and waits to be asked for the next", () => {
		const poller = createPoller();
		const tick = vi.fn();
		poller.start({
			intervalMs: 100,
			backoff: { factor: 2, capMs: 1500 },
			tick,
		});
		vi.advanceTimersByTime(100);
		expect(tick).toHaveBeenCalledTimes(1);
		vi.advanceTimersByTime(10_000);
		expect(tick).toHaveBeenCalledTimes(1);
	});

	it("doubles each wait up to the cap", () => {
		const poller = createPoller();
		const at: number[] = [];
		const started = Date.now();
		poller.start({
			intervalMs: 100,
			backoff: { factor: 2, capMs: 1500 },
			tick: (next) => {
				at.push(Date.now() - started);
				next();
			},
		});
		vi.advanceTimersByTime(100 + 200 + 400 + 800 + 1500 + 1500);
		expect(at).toEqual([100, 300, 700, 1500, 3000, 4500]);
	});

	it("stop clears a wait that was asked for, and does nothing when none is set", () => {
		const poller = createPoller();
		poller.stop();
		const tick = vi.fn((next: () => void) => next());
		poller.start({
			intervalMs: 100,
			backoff: { factor: 2, capMs: 1500 },
			tick,
		});
		vi.advanceTimersByTime(100);
		poller.stop();
		vi.advanceTimersByTime(10_000);
		expect(tick).toHaveBeenCalledTimes(1);
	});
});
