import { describe, expect, it } from "vitest";
import type { ApiError } from "./platform-api";
import { mergeHistoryPage, ReadTickets, readOutcome } from "./platform-read";

const refusal: ApiError = { status: 500, error: "internal", message: "boom" };

describe("ReadTickets", () => {
	it("keeps a single read current", () => {
		const tickets = new ReadTickets();
		const read = tickets.start();
		expect(tickets.current(read)).toBe(true);
	});

	it("makes an older read stale when a newer one starts", () => {
		const tickets = new ReadTickets();
		const first = tickets.start();
		const second = tickets.start();
		expect(tickets.current(first)).toBe(false);
		expect(tickets.current(second)).toBe(true);
	});

	it("makes every read in flight stale when invalidated", () => {
		const tickets = new ReadTickets();
		const read = tickets.start();
		tickets.invalidate();
		expect(tickets.current(read)).toBe(false);
	});

	it("keeps a read started after an invalidation current", () => {
		const tickets = new ReadTickets();
		tickets.start();
		tickets.invalidate();
		const later = tickets.start();
		expect(tickets.current(later)).toBe(true);
	});
});

describe("readOutcome", () => {
	it("reports an ended session, whether or not the read is still current", () => {
		expect(readOutcome(undefined, true)).toEqual({ kind: "ended" });
		expect(readOutcome(undefined, false)).toEqual({ kind: "ended" });
	});

	it("drops a stale answer, a value and a refusal alike", () => {
		expect(readOutcome({ ok: true, value: 1 }, false)).toEqual({
			kind: "stale",
		});
		expect(readOutcome({ ok: false, error: refusal }, false)).toEqual({
			kind: "stale",
		});
	});

	it("passes on the refusal of the latest read", () => {
		expect(readOutcome({ ok: false, error: refusal }, true)).toEqual({
			kind: "refused",
			error: refusal,
		});
	});

	it("passes on the value of the latest read", () => {
		expect(readOutcome({ ok: true, value: { chains: [] } }, true)).toEqual({
			kind: "read",
			value: { chains: [] },
		});
	});
});

describe("mergeHistoryPage", () => {
	it("replaces what is shown with the first page", () => {
		expect(mergeHistoryPage(["a", "b"], ["c"], undefined)).toEqual(["c"]);
		expect(mergeHistoryPage(undefined, [], undefined)).toEqual([]);
	});

	it("puts an older page after what is shown", () => {
		expect(mergeHistoryPage(["a", "b"], ["c", "d"], "cursor")).toEqual([
			"a",
			"b",
			"c",
			"d",
		]);
	});

	it("shows an older page alone when nothing was shown yet", () => {
		expect(mergeHistoryPage(undefined, ["c"], "cursor")).toEqual(["c"]);
	});
});
