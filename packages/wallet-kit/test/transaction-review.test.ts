import type { TransactionDescription } from "@appliedblockchain/giano-tx-describe";
import { describe, expect, it, vi } from "vitest";
import type { RequestCall } from "../src/requests";
import type { SponsorshipPreflight } from "../src/runtimes";
import {
	createTransactionReview,
	type ReviewableRequest,
	reviewStatus,
	type TransactionReviewState,
} from "../src/transaction-review";
import { fakeRuntime } from "./support/fake-runtime";

const ACCOUNT = "0x1111111111111111111111111111111111111111";
const TOKEN = "0x2222222222222222222222222222222222222222";
const CALL: RequestCall = { to: TOKEN, value: "0x0", data: "0x12345678" };

const described = (intent: string): TransactionDescription =>
	({
		kind: "described",
		intent,
		source: "generic",
		fields: [],
		warnings: [],
	}) as unknown as TransactionDescription;

/** A promise the test settles, to play the runtime's answers in the order it wants. */
function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (error: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

function harness({
	kind = "transaction",
	method = "eth_sendTransaction",
	calls = [CALL],
	params = [{ to: TOKEN, data: CALL.data }],
	account = ACCOUNT,
}: {
	kind?: ReviewableRequest["kind"];
	method?: string;
	/** Null for a signature that makes no calls. */
	calls?: readonly RequestCall[] | null;
	params?: unknown;
	account?: string | null;
} = {}) {
	const descriptions: ReturnType<typeof deferred<TransactionDescription[]>>[] =
		[];
	const preflights: ReturnType<typeof deferred<SponsorshipPreflight>>[] = [];
	const describeCalls = vi.fn(() => {
		const next = deferred<TransactionDescription[]>();
		descriptions.push(next);
		return next.promise;
	});
	const checkSponsorship = vi.fn(() => {
		const next = deferred<SponsorshipPreflight>();
		preflights.push(next);
		return next.promise;
	});
	const pending = {
		kind,
		method,
		params,
		...(calls ? { calls } : {}),
		dappOrigin: "https://dapp.example",
		chainId: 31337,
		chainName: "Chain 31337",
		runtime: fakeRuntime({
			provider: {
				getSmartAccount: () => (account ? { address: account } : null),
			},
			describeCalls,
			checkSponsorship,
		}),
	} as unknown as ReviewableRequest;
	return { pending, describeCalls, checkSponsorship, descriptions, preflights };
}

/** Lets the gate's promise chains run. */
const settle = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

describe("the review gate of a transaction", () => {
	it("asks for the descriptions, then the pre-flight, once each, with the request's calls", () => {
		const { pending, describeCalls, checkSponsorship } = harness();
		const order: string[] = [];
		describeCalls.mockImplementationOnce(() => {
			order.push("describe");
			return new Promise(() => {});
		});
		checkSponsorship.mockImplementationOnce(() => {
			order.push("preflight");
			return new Promise(() => {});
		});
		const review = createTransactionReview(pending);
		expect(order).toEqual(["describe", "preflight"]);
		expect(describeCalls).toHaveBeenCalledWith([CALL]);
		expect(checkSponsorship).toHaveBeenCalledWith([CALL]);
		expect(review.state).toEqual({
			status: "preparing",
			calls: [CALL],
			descriptions: null,
			preflight: null,
		});
	});

	it.each([["sponsored"], ["not-applicable"]] as const)(
		"is approvable only once every call is described and the pre-flight answered %s",
		async (state) => {
			const { pending, descriptions, preflights } = harness();
			const review = createTransactionReview(pending);
			const seen: TransactionReviewState[] = [];
			review.subscribe((next) => seen.push(next));

			preflights[0].resolve({ state });
			await settle();
			expect(review.state.status).toBe("preparing");
			expect(review.state.preflight).toEqual({ state });

			descriptions[0].resolve([described("Send 1 TOKEN")]);
			await settle();
			expect(review.state.status).toBe("approvable");
			expect(seen.map((next) => next.status)).toEqual([
				"preparing",
				"approvable",
			]);
		},
	);

	it("stays preparing with the calls described until the pre-flight answers", async () => {
		const { pending, descriptions } = harness();
		const review = createTransactionReview(pending);
		descriptions[0].resolve([described("Send 1 TOKEN")]);
		await settle();
		expect(review.state.status).toBe("preparing");
		expect(review.state.descriptions).toHaveLength(1);
	});

	it.each([
		[
			"refused",
			{
				state: "refused",
				reason: "sponsorship-disabled",
				message: "no",
				ruleResults: [],
			},
		],
		["unavailable", { state: "unavailable", message: "down" }],
		["invalid", { state: "invalid", message: "not an address" }],
		["session-ended", { state: "session-ended" }],
	] as const)(
		"is %s as soon as the pre-flight says so, and never approvable after",
		async (status, preflight) => {
			const { pending, descriptions, preflights } = harness();
			const review = createTransactionReview(pending);
			preflights[0].resolve(preflight as SponsorshipPreflight);
			await settle();
			expect(review.state.status).toBe(status);
			descriptions[0].resolve([described("Send 1 TOKEN")]);
			await settle();
			expect(review.state.status).toBe(status);
			expect(review.state.descriptions).toHaveLength(1);
		},
	);

	it("shows a call whose description failed as unknown, with the raw request", async () => {
		const { pending, descriptions } = harness();
		const review = createTransactionReview(pending);
		descriptions[0].reject(new Error("engine broke"));
		await settle();
		expect(review.state.descriptions).toEqual([
			{
				kind: "unknown",
				reason: "decode-failed",
				selector: "0x12345678",
				contract: TOKEN,
				warnings: [{ code: "engine", message: "engine broke" }],
				raw: { to: TOKEN, value: "0x0", data: "0x12345678" },
			},
		]);
	});

	it("is unavailable when the pre-flight itself throws, and says so to the view that logs", async () => {
		const { pending, preflights } = harness();
		const onPreflight = vi.fn();
		const onPreflightFailed = vi.fn();
		const review = createTransactionReview(pending, {
			onPreflight,
			onPreflightFailed,
		});
		preflights[0].reject(new Error("network"));
		await settle();
		expect(review.state.status).toBe("unavailable");
		expect(review.state.preflight).toEqual({
			state: "unavailable",
			message: "network",
		});
		expect(onPreflightFailed).toHaveBeenCalledWith("network");
		expect(onPreflight).not.toHaveBeenCalled();
	});

	it("gives each answer to the view that logs it", async () => {
		const { pending, descriptions, preflights } = harness();
		const onDescribed = vi.fn();
		const onPreflight = vi.fn();
		createTransactionReview(pending, { onDescribed, onPreflight });
		const results = [described("Send 1 TOKEN")];
		descriptions[0].resolve(results);
		preflights[0].resolve({ state: "sponsored" });
		await settle();
		expect(onDescribed).toHaveBeenCalledWith(results);
		expect(onPreflight).toHaveBeenCalledWith({ state: "sponsored" }, [CALL]);
	});

	it("starts over on retry, and ignores the answers of the attempt before", async () => {
		const { pending, descriptions, preflights, describeCalls } = harness();
		const review = createTransactionReview(pending);
		preflights[0].resolve({ state: "unavailable", message: "down" });
		await settle();
		expect(review.state.status).toBe("unavailable");

		review.retry();
		expect(review.state).toMatchObject({
			status: "preparing",
			descriptions: null,
			preflight: null,
		});
		expect(describeCalls).toHaveBeenCalledTimes(2);

		// the first attempt's description arrives late: it is not the retry's
		descriptions[0].resolve([described("stale")]);
		await settle();
		expect(review.state.descriptions).toBeNull();

		descriptions[1].resolve([described("Send 1 TOKEN")]);
		preflights[1].resolve({ state: "sponsored" });
		await settle();
		expect(review.state.status).toBe("approvable");
	});

	it("ignores every answer after stop, and tells no one", async () => {
		const { pending, descriptions, preflights } = harness();
		const review = createTransactionReview(pending);
		const listener = vi.fn();
		review.subscribe(listener);
		review.stop();
		descriptions[0].resolve([described("Send 1 TOKEN")]);
		preflights[0].resolve({ state: "sponsored" });
		await settle();
		expect(review.state.status).toBe("preparing");
		expect(listener).not.toHaveBeenCalled();
	});

	it("blocks a request that makes the account call itself, and asks the runtime nothing", () => {
		const { pending, describeCalls, checkSponsorship } = harness({
			calls: [{ to: ACCOUNT, value: "0x0", data: "0x12345678" }],
			params: [{ to: ACCOUNT, data: "0x12345678" }],
		});
		const review = createTransactionReview(pending);
		expect(review.state.status).toBe("blocked");
		review.retry();
		expect(review.state.status).toBe("blocked");
		expect(describeCalls).not.toHaveBeenCalled();
		expect(checkSponsorship).not.toHaveBeenCalled();
	});

	it("does not block when the provider holds no account: the host refuses that request itself", () => {
		const { pending } = harness({
			account: null,
			calls: [{ to: ACCOUNT, value: "0x0", data: "0x12345678" }],
			params: [{ to: ACCOUNT, data: "0x12345678" }],
		});
		expect(createTransactionReview(pending).state.status).toBe("preparing");
	});

	it("reviews the calls the host put on the request, never ones read off its params", () => {
		// A signature that makes no calls carries none, whatever its params look like.
		const { pending, describeCalls } = harness({
			kind: "sign",
			method: "personal_sign",
			calls: null,
			params: [{ to: TOKEN }],
		});
		const review = createTransactionReview(pending);
		expect(review.state.calls).toEqual([]);
		expect(describeCalls).toHaveBeenCalledWith([]);
	});
});

describe("the review gate of a user operation to sign", () => {
	it("asks for no pre-flight, and is approvable once the calls are described", async () => {
		const { pending, descriptions, checkSponsorship } = harness({
			kind: "sign",
			method: "personal_sign",
		});
		const review = createTransactionReview(pending);
		expect(checkSponsorship).not.toHaveBeenCalled();
		expect(review.state.status).toBe("preparing");
		descriptions[0].resolve([described("Send 1 TOKEN")]);
		await settle();
		expect(review.state).toMatchObject({
			status: "approvable",
			preflight: null,
		});
	});
});

describe("the status two answers make", () => {
	it("needs both answers when there is a pre-flight, and the descriptions alone when there is none", () => {
		const one = [described("x")];
		expect(reviewStatus(null, null, true)).toBe("preparing");
		expect(reviewStatus(one, null, true)).toBe("preparing");
		expect(reviewStatus(null, { state: "sponsored" }, true)).toBe("preparing");
		expect(reviewStatus(one, { state: "sponsored" }, true)).toBe("approvable");
		expect(reviewStatus(one, { state: "not-applicable" }, true)).toBe(
			"approvable",
		);
		expect(reviewStatus(one, null, false)).toBe("approvable");
		expect(reviewStatus(null, { state: "session-ended" }, true)).toBe(
			"session-ended",
		);
	});
});
