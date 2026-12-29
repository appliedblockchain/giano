import type { ApiError, ApiResult } from "./platform-api";

/**
 * Tells the latest read of a resource from the ones it replaced. Reads overlap (a Refresh during a
 * slow read, a reload after a write), and an older one can answer last: only the answer of the read
 * started last may be shown.
 */
export class ReadTickets {
	#latest = 0;

	/** A read starts: its ticket. */
	start(): number {
		this.#latest += 1;
		return this.#latest;
	}

	/** A newer value is shown from elsewhere (a write's answer): every read in flight is stale. */
	invalidate(): void {
		this.#latest += 1;
	}

	/** Whether the read with this ticket may still replace the value shown (or show its error). */
	current(ticket: number): boolean {
		return ticket === this.#latest;
	}
}

/**
 * What one platform read came to. `ended`: the session ended under it, and the area is back on
 * sign-in. `stale`: a newer read started, or a write's answer replaced the value, while it ran.
 */
export type ReadOutcome<T> =
	| { kind: "ended" }
	| { kind: "stale" }
	| { kind: "refused"; error: ApiError }
	| { kind: "read"; value: T };

/** An ended session is checked first: it is the same answer for a stale read and for the latest. */
export function readOutcome<T>(
	result: ApiResult<T> | undefined,
	current: boolean,
): ReadOutcome<T> {
	if (!result) return { kind: "ended" };
	if (!current) return { kind: "stale" };
	if (!result.ok) return { kind: "refused", error: result.error };
	return { kind: "read", value: result.value };
}

/** One page of a cursor-paged history, newest first. `next` is the cursor of the page after it. */
export type HistoryPage<E> = { entries: E[]; next: string | null };

/**
 * The entries shown once a page is read: the first page (no `before` cursor) replaces them, an older
 * page goes after them.
 */
export function mergeHistoryPage<E>(
	shown: E[] | undefined,
	page: E[],
	before: string | undefined,
): E[] {
	return before ? [...(shown ?? []), ...page] : page;
}
