import {
	type Dispatch,
	type SetStateAction,
	useCallback,
	useEffect,
	useRef,
	useState,
} from "react";
import { describeError } from "../lib/format";
import type { ApiError, ApiResult } from "../lib/platform-api";
import { ReadTickets, readOutcome } from "../lib/platform-read";
import { usePlatform } from "../lib/platform-session";

type Run = ReturnType<typeof usePlatform>["run"];

export type PlatformReadOptions<T> = {
	/** The read is made again when this changes: what the read is about, such as an id. */
	key?: unknown;
	/** The read is made again when this changes, like `key`: a revision counter. */
	trigger?: unknown;
	/** Each read starts. */
	onStart?: () => void;
	/** The latest read answered with a value, now shown. Where the caller logs the success. */
	onRead?: (value: T) => void;
	/** wallet-api refused the latest read; its message is the error shown. Where the caller logs it. */
	onRefused?: (error: ApiError) => void;
	/** The latest read threw (the network, or an answer that is not JSON). Where the caller logs it. */
	onFailed?: (cause: unknown) => void;
	/** A read answered, or threw `cause`, after a newer one started: nothing is shown. */
	onStale?: (cause?: unknown) => void;
};

export type PlatformRead<T> = {
	/** Undefined until the first value is read; kept while a later read fails. */
	value: T | undefined;
	/** Replaces the value shown without a read, such as with a write's answer. */
	setValue: Dispatch<SetStateAction<T | undefined>>;
	loading: boolean;
	error: string | undefined;
	setError: Dispatch<SetStateAction<string | undefined>>;
	load: () => Promise<void>;
	/** Makes every read in flight stale: call it before showing a newer value from elsewhere. */
	invalidate: () => void;
};

/**
 * Reads a platform resource when the view mounts and whenever `load` is called: the value, whether a
 * read is in flight and the last error. Only the answer of the read started last is shown, so a slow
 * read cannot replace a newer one's. A read whose session ended shows nothing: the area is back on
 * sign-in. The caller logs each outcome in the callbacks.
 */
export function usePlatformRead<T>(
	read: (run: Run) => Promise<ApiResult<T> | undefined>,
	options: PlatformReadOptions<T> = {},
): PlatformRead<T> {
	const { run } = usePlatform();
	const [value, setValue] = useState<T>();
	const [loading, setLoading] = useState(false);
	const [error, setError] = useState<string>();
	const [tickets] = useState(() => new ReadTickets());
	// The callbacks of the latest render, so `load` changes only with the session and the key.
	const latest = useRef({ read, ...options });
	latest.current = { read, ...options };
	const { key, trigger } = options;

	// biome-ignore lint/correctness/useExhaustiveDependencies: `key` is a trigger: what the read is about changed
	const load = useCallback(async () => {
		const ticket = tickets.start();
		latest.current.onStart?.();
		setLoading(true);
		try {
			const result = await latest.current.read(run);
			const outcome = readOutcome(result, tickets.current(ticket));
			if (outcome.kind === "ended") return;
			if (outcome.kind === "stale") return latest.current.onStale?.();
			if (outcome.kind === "refused") {
				latest.current.onRefused?.(outcome.error);
				return setError(outcome.error.message);
			}
			setError(undefined);
			setValue(outcome.value);
			latest.current.onRead?.(outcome.value);
		} catch (cause) {
			if (!tickets.current(ticket)) return latest.current.onStale?.(cause);
			latest.current.onFailed?.(cause);
			setError(describeError(cause));
		} finally {
			setLoading(false);
		}
	}, [run, tickets, key]);

	// biome-ignore lint/correctness/useExhaustiveDependencies: `trigger` is a trigger: read again when it changes
	useEffect(() => {
		void load();
	}, [load, trigger]);

	const invalidate = useCallback(() => tickets.invalidate(), [tickets]);
	return { value, setValue, loading, error, setError, load, invalidate };
}
