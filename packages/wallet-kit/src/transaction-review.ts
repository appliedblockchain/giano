import type { TransactionDescription } from "@appliedblockchain/giano-tx-describe";
import type { PendingRequest, RequestCall } from "./requests";
import type { SponsorshipPreflight } from "./runtimes";
import { checkSelfCall } from "./self-calls";

/**
 * The review gate of a request that makes calls (WK-13…WK-15): what has to settle before a view
 * may offer to approve it. A user must not be asked for a passkey until they have seen what they
 * are approving and know it can be paid for, so two things are asked of the request's runtime:
 *
 *   1. a description of every call (`describeCalls`), which never fails: a call that cannot be
 *      described is `unknown`, with the raw request;
 *   2. the sponsorship pre-flight (`checkSponsorship`), once for the whole request, when the
 *      request is one the wallet submits.
 *
 * The gate is headless: it holds no pixels and writes nothing to the console. A view renders the
 * status, and shows an approve control for `approvable` only.
 */
export type TransactionReviewStatus =
	/** Still describing the calls, or waiting for the pre-flight. Nothing is approvable. */
	| "preparing"
	/** Every call is described and the request can be paid for. */
	| "approvable"
	/** The application will not sponsor the request; `preflight` says why. */
	| "refused"
	/** Sponsorship could not be asked: an outage, worth trying again (`retry`). */
	| "unavailable"
	/** The request cannot be encoded: it is malformed, and trying again cannot help. */
	| "invalid"
	/** wallet-api refused the session: nothing can be sent until the user signs in again. */
	| "session-ended"
	/**
	 * The request would make the account call one of its own functions, or its calls cannot be
	 * checked. The host refuses these before consent; the gate is a second layer, and asks the
	 * runtime nothing for one.
	 */
	| "blocked";

export type TransactionReviewState = {
	status: TransactionReviewStatus;
	/** The calls under review, in order: a single transaction is a batch of one. */
	calls: readonly RequestCall[];
	/** One description per call, in order; null until every one has settled. */
	descriptions: TransactionDescription[] | null;
	/** The pre-flight's answer; null until it has one, and for a request with no pre-flight. */
	preflight: SponsorshipPreflight | null;
};

export type TransactionReviewOptions = {
	/**
	 * False to skip the sponsorship pre-flight, for a request the wallet signs and does not submit
	 * (`giano_signUserOperation`): it is approvable once its calls are described. Default: true for a
	 * 'transaction' request, false for any other.
	 */
	sponsorship?: boolean;
	/** Called with the descriptions once they have settled, for a view that logs them. */
	onDescribed?: (descriptions: TransactionDescription[]) => void;
	/** Called with the pre-flight's answer and the calls it was asked about, for a view that logs it. */
	onPreflight?: (
		preflight: SponsorshipPreflight,
		calls: readonly RequestCall[],
	) => void;
	/**
	 * Called when the pre-flight itself threw, with its message. The gate then holds
	 * `{ state: "unavailable", message }`, and `onPreflight` is not called for it.
	 */
	onPreflightFailed?: (message: string) => void;
};

export type TransactionReview = {
	/** The current state; a new object at each change. */
	readonly state: TransactionReviewState;
	/** Calls `listener` at each change of state. Returns what unsubscribes it. */
	subscribe: (listener: (state: TransactionReviewState) => void) => () => void;
	/** Starts over: both answers are dropped and asked again. */
	retry: () => void;
	/** Ends the review: answers still on their way are ignored. */
	stop: () => void;
};

/**
 * The calls of a request. The host puts them on the request (one for eth_sendTransaction, every
 * call of a wallet_sendCalls batch, the calls of a user operation to sign). A 'transaction' from a
 * host from before that field existed carries a single transaction in `params`.
 */
export function reviewCalls(pending: PendingRequest): readonly RequestCall[] {
	if (pending.calls) return pending.calls;
	if (pending.kind !== "transaction") return [];
	const [tx] = (pending.params as
		| [{ to?: `0x${string}`; value?: `0x${string}`; data?: `0x${string}` }]
		| undefined) ?? [{}];
	return [{ to: tx?.to, value: tx?.value ?? "0x0", data: tx?.data ?? "0x" }];
}

/** What a view shows for a call whose description failed: unknown, with the raw request. */
export function undescribed(
	call: RequestCall,
	error: unknown,
): TransactionDescription {
	return {
		kind: "unknown",
		reason: "decode-failed",
		selector: call.data.length >= 10 ? call.data.slice(0, 10) : null,
		contract: call.to ?? null,
		warnings: [
			{
				code: "engine",
				message: error instanceof Error ? error.message : "description failed",
			},
		],
		raw: { to: call.to ?? null, value: call.value, data: call.data },
	};
}

/** Whether the request makes the account call itself, or its calls cannot be checked. */
function selfCallBlocked(pending: PendingRequest): boolean {
	const account = pending.runtime.provider.getSmartAccount();
	// No account means the host refuses the request after consent anyway.
	return (
		account !== null &&
		checkSelfCall(pending.method, pending.params, account.address) !== "none"
	);
}

/** The status the two answers make. A pre-flight that blocks is said at once, described or not. */
export function reviewStatus(
	descriptions: TransactionDescription[] | null,
	preflight: SponsorshipPreflight | null,
	sponsorship: boolean,
): TransactionReviewStatus {
	if (
		preflight?.state === "refused" ||
		preflight?.state === "unavailable" ||
		preflight?.state === "invalid" ||
		preflight?.state === "session-ended"
	)
		return preflight.state;
	if (descriptions === null) return "preparing";
	if (sponsorship && preflight === null) return "preparing";
	return "approvable";
}

/** The state a review starts from, before the runtime has answered anything. */
export function reviewAtStart(pending: PendingRequest): TransactionReviewState {
	return {
		status: selfCallBlocked(pending) ? "blocked" : "preparing",
		calls: reviewCalls(pending),
		descriptions: null,
		preflight: null,
	};
}

/**
 * Starts the review of a pending request that makes calls: a 'transaction', or the 'sign' of an
 * `giano_signUserOperation`. Framework-free; `useTransactionReview` (the React entry) wraps it.
 *
 * Stop it when the request leaves the screen. The request's own `approve` and `reject` are not
 * touched: the gate only says whether a view may offer them.
 */
export function createTransactionReview(
	pending: PendingRequest,
	options: TransactionReviewOptions = {},
): TransactionReview {
	const sponsorship = options.sponsorship ?? pending.kind === "transaction";
	const { runtime } = pending;
	const listeners = new Set<(state: TransactionReviewState) => void>();
	let state = reviewAtStart(pending);
	/** Raised by `retry` and `stop`: an answer asked under an older value is ignored. */
	let run = 0;

	const set = (
		answers: Pick<TransactionReviewState, "descriptions" | "preflight">,
	) => {
		state = {
			...state,
			...answers,
			status: reviewStatus(
				answers.descriptions,
				answers.preflight,
				sponsorship,
			),
		};
		for (const listener of [...listeners]) listener(state);
	};

	const start = () => {
		const mine = run;
		const stale = () => mine !== run;
		const { calls } = state;

		// The runtime never rejects here, but a screen that could hang on a promise that did would
		// leave the user with no button at all — so the fallback is spelled out anyway.
		void runtime
			.describeCalls(calls)
			.catch((error: unknown) => calls.map((call) => undescribed(call, error)))
			.then((results) => {
				if (stale()) return;
				set({ descriptions: results, preflight: state.preflight });
				options.onDescribed?.(results);
			});

		if (!sponsorship) return;
		// One question for the whole request: the calls are encoded as they will be submitted.
		void runtime
			.checkSponsorship(calls)
			.then((result) => {
				if (stale()) return;
				set({ descriptions: state.descriptions, preflight: result });
				options.onPreflight?.(result, calls);
			})
			.catch((error: unknown) => {
				if (stale()) return;
				const message =
					error instanceof Error ? error.message : "sponsorship check failed";
				options.onPreflightFailed?.(message);
				set({
					descriptions: state.descriptions,
					preflight: { state: "unavailable", message },
				});
			});
	};

	if (state.status !== "blocked") start();

	return {
		get state() {
			return state;
		},
		subscribe: (listener) => {
			listeners.add(listener);
			return () => {
				listeners.delete(listener);
			};
		},
		retry: () => {
			run += 1;
			state = reviewAtStart(pending);
			for (const listener of [...listeners]) listener(state);
			if (state.status !== "blocked") start();
		},
		stop: () => {
			run += 1;
			listeners.clear();
		},
	};
}
