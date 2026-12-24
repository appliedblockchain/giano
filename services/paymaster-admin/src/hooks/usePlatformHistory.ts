import { useCallback, useEffect, useRef, useState } from "react";
import { describeError } from "../lib/format";
import type { ApiResult, PlatformApi } from "../lib/platform-api";
import { type HistoryPage, mergeHistoryPage } from "../lib/platform-read";
import { usePlatform } from "../lib/platform-session";

export type PlatformHistoryOptions = {
	/** The history is read again from its first page when this changes: what it is the history of. */
	key?: unknown;
	/** The history is read again from its first page when this changes, like `key`: a version. */
	trigger?: unknown;
	/** A page was read and is shown; `cursor` is the one it was asked with, absent for the first. Where the caller logs it. */
	onRead?: (page: { cursor: string | undefined; count: number }) => void;
	/** A page could not be read: the thrown value, or wallet-api's refusal. Where the caller logs it. */
	onFailed?: (detail: unknown) => void;
};

export type PlatformHistory<E> = {
	/** Newest first. Undefined until the first page is read. */
	entries: E[] | undefined;
	/** The cursor of the next older page (wallet-api's `nextCursor`), or null at the end. */
	nextCursor: string | null;
	loadingMore: boolean;
	error: string | undefined;
	loadMore: () => Promise<void>;
};

/**
 * A cursor-paged history, newest first: the first page when the view mounts, and an older page with
 * each `loadMore`. A failed read is shown as `error` and leaves the entries already read.
 */
export function usePlatformHistory<E>(
	fetchPage: (
		api: PlatformApi,
		cursor: string | undefined,
	) => Promise<ApiResult<HistoryPage<E>>>,
	options: PlatformHistoryOptions = {},
): PlatformHistory<E> {
	const { run } = usePlatform();
	const [entries, setEntries] = useState<E[]>();
	const [nextCursor, setNextCursor] = useState<string | null>(null);
	const [loadingMore, setLoadingMore] = useState(false);
	const [error, setError] = useState<string>();
	// The callbacks of the latest render, so `read` changes only with the session and the key.
	const latest = useRef({ fetchPage, ...options });
	latest.current = { fetchPage, ...options };
	const { key, trigger } = options;

	// biome-ignore lint/correctness/useExhaustiveDependencies: `key` is a trigger: it is another history
	const read = useCallback(
		async (cursor?: string) => {
			let result: ApiResult<HistoryPage<E>> | undefined;
			try {
				result = await run((api) => latest.current.fetchPage(api, cursor));
			} catch (cause) {
				// run() rethrows a network or decoding failure: show it, never leave "Reading…"
				latest.current.onFailed?.(cause);
				return setError(describeError(cause));
			}
			if (!result) return;
			if (!result.ok) {
				latest.current.onFailed?.(result.error);
				return setError(result.error.message);
			}
			const page = result.value;
			setError(undefined);
			setEntries((current) => mergeHistoryPage(current, page.entries, cursor));
			setNextCursor(page.nextCursor);
			latest.current.onRead?.({ cursor, count: page.entries.length });
		},
		[run, key],
	);

	// biome-ignore lint/correctness/useExhaustiveDependencies: `trigger` is a trigger: read again when it changes
	useEffect(() => {
		void read();
	}, [read, trigger]);

	const loadMore = async () => {
		if (!nextCursor) return;
		setLoadingMore(true);
		try {
			await read(nextCursor);
		} finally {
			setLoadingMore(false);
		}
	};
	return { entries, nextCursor, loadingMore, error, loadMore };
}
