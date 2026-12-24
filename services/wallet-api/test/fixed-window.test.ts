import { afterEach, describe, expect, it, vi } from "vitest";
import { createFixedWindow } from "../src/services/fixed-window.js";

describe("createFixedWindow", () => {
	afterEach(() => {
		vi.useRealTimers();
	});

	it("allows up to the limit in a window, per key", () => {
		const windows = createFixedWindow();
		expect(windows.take("a", 2)).toBe(true);
		expect(windows.take("a", 2)).toBe(true);
		expect(windows.take("a", 2)).toBe(false);
		expect(windows.take("b", 2)).toBe(true);
	});

	it("always allows the first call of a window, and counts refused calls", () => {
		const windows = createFixedWindow();
		expect(windows.take("a", 0)).toBe(true);
		expect(windows.take("a", 0)).toBe(false);
		// the two calls above count: a limit of 3 leaves one more
		expect(windows.take("a", 3)).toBe(true);
		expect(windows.take("a", 3)).toBe(false);
	});

	it("starts a new window once the old one has passed", () => {
		vi.useFakeTimers();
		const windows = createFixedWindow();
		expect(windows.take("a", 1)).toBe(true);
		expect(windows.take("a", 1)).toBe(false);
		vi.advanceTimersByTime(60_000);
		expect(windows.take("a", 1)).toBe(true);
	});

	it("drops stale windows when a new key arrives past the sweep size", () => {
		vi.useFakeTimers();
		const windows = createFixedWindow();
		for (let i = 0; i < 1024; i++) windows.take(`stale-${i}`, 1);
		expect(windows.size).toBe(1024);
		vi.advanceTimersByTime(30_000);
		windows.take("fresh", 1);
		// nothing is stale yet: the sweep ran and removed nothing
		expect(windows.size).toBe(1025);
		vi.advanceTimersByTime(30_000);
		windows.take("new", 1);
		// the 1024 old windows went; the half-minute-old one and the new one stay
		expect(windows.size).toBe(2);
		expect(windows.take("fresh", 1)).toBe(false);
	});
});
