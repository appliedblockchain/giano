import {
	MAX_BATCH_CALLS,
	SEND_CALLS_VERSION,
} from "@appliedblockchain/giano-wallet-core";
import {
	type ConnectPrompt,
	connectPromptOf,
	displayNameOf,
	loginHintOf,
	RPC_ERRORS,
	TransportRpcError,
} from "@appliedblockchain/giano-wallet-transport";
import type { RequestCall } from "../requests";
import { userOperationCalls } from "../self-calls";

/**
 * What the host reads off, and writes into, a request's params. Pure: nothing here touches a
 * runtime, the request store or the grants.
 */

/**
 * The label of a `giano_inviteMember` request: `[{ label }]`, a valid display name (see
 * displayNameOf). Display only. Null when the params are anything else.
 */
export function inviteLabelOf(params: unknown): string | null {
	if (!Array.isArray(params) || params.length !== 1) return null;
	const [first] = params as unknown[];
	if (typeof first !== "object" || first === null) return null;
	return displayNameOf((first as { label?: unknown }).label);
}

/**
 * The name an application gives for its user with a connect: `[{ passkeyUserName }]`. Undefined when
 * there is none or it is not a valid display name, because an invalid name never fails a connect.
 */
export function passkeyUserNameOf(params: unknown): string | undefined {
	if (!Array.isArray(params)) return undefined;
	const [first] = params as unknown[];
	if (typeof first !== "object" || first === null) return undefined;
	const { passkeyUserName } = first as { passkeyUserName?: unknown };
	return displayNameOf(passkeyUserName) ?? undefined;
}

/** How an application guides a connect (openspec account-selection-on-connect). */
export type ConnectHints = {
	loginHint: `0x${string}` | null;
	prompt: ConnectPrompt | null;
};

/**
 * The `loginHint` and `prompt` of a connect's params, `[{ loginHint, prompt }]`. An invalid value
 * counts as none and never fails the connect. With `prompt: "create"` the hint is dropped: a new
 * account can never be the one expected.
 */
export function connectHintsOf(params: unknown): ConnectHints {
	const first = Array.isArray(params) ? (params as unknown[])[0] : undefined;
	if (typeof first !== "object" || first === null)
		return { loginHint: null, prompt: null };
	const given = first as { loginHint?: unknown; prompt?: unknown };
	const prompt = connectPromptOf(given.prompt);
	return {
		loginHint: prompt === "create" ? null : loginHintOf(given.loginHint),
		prompt,
	};
}

export const sameAddress = (a: string, b: string): boolean =>
	a.toLowerCase() === b.toLowerCase();

/**
 * The wallet_sendCalls request the provider gets after approval: the calls the consent screen
 * showed and the pre-flight asked about, and nothing else of the application's request. `from`
 * is the account the calls were checked against, so the provider refuses the batch if it holds
 * another account by the time it submits.
 */
export function pinBatch(
	calls: readonly RequestCall[],
	chainId: number,
	account: string,
): unknown {
	return [
		{
			version: SEND_CALLS_VERSION,
			chainId: `0x${chainId.toString(16)}`,
			from: account,
			atomicRequired: true,
			calls,
		},
	];
}

/**
 * The one call of an eth_sendTransaction request, normalised for the consent screen.
 * assertNoSelfCall has already required an array whose first entry is an object, with `to` and
 * `data` absent or strings. A `value` that is not a number, or is negative, is refused (-32602)
 * before consent: the provider cannot submit such a request, so the user is never asked to
 * approve a review of it.
 */
export function transactionCalls(params: unknown): RequestCall[] {
	const [transaction] = params as [Record<string, unknown>];
	const { to, value, data } = transaction;
	let amount = 0n;
	if (value !== undefined) {
		try {
			amount = BigInt(value as string | number | bigint);
		} catch {
			throw new TransportRpcError(
				RPC_ERRORS.INVALID_PARAMS,
				"eth_sendTransaction: `value` is not a number",
			);
		}
		// BigInt(-1) and BigInt("-1") do not throw, and `0x-1` is not a quantity the provider can
		// encode, so a negative amount is refused here too.
		if (amount < 0n) {
			throw new TransportRpcError(
				RPC_ERRORS.INVALID_PARAMS,
				"eth_sendTransaction: `value` is negative",
			);
		}
	}
	return [
		{
			...(typeof to === "string" && to !== ""
				? { to: to as `0x${string}` }
				: {}),
			value: `0x${amount.toString(16)}`,
			data:
				typeof data === "string" && data !== ""
					? (data as `0x${string}`)
					: "0x",
		},
	];
}

/**
 * The calls of a user operation to sign, for its consent screen. Refused (-32602) before consent
 * when it makes more calls than a wallet_sendCalls batch may: the screen describes and shows
 * every call, so an unbounded batch would cost a metadata read and a card per call before the
 * user could even reject it.
 */
export function signedOperationCalls(params: unknown): RequestCall[] {
	const calls = userOperationCalls(params);
	if (calls.length > MAX_BATCH_CALLS) {
		throw new TransportRpcError(
			RPC_ERRORS.INVALID_PARAMS,
			`giano_signUserOperation: a user operation takes at most ${MAX_BATCH_CALLS} calls, got ${calls.length}`,
		);
	}
	return calls;
}

/**
 * Binds a user operation to be signed to the account it was checked against. The provider
 * awaits before it signs, and it signs with whatever account it holds by then. It also refuses
 * a `sender` that is not that account. So with `sender` set to the checked account, a change of
 * account inside the provider makes it refuse the request instead of signing an unchecked one.
 *
 * A `sender` that is not the checked account is refused here, before consent. A missing one is
 * filled in. Other methods are returned unchanged: giano_sendSignedUserOperation already requires
 * `sender`, and the others build the operation from the account itself.
 */
export function pinSender(
	method: string,
	params: unknown,
	account: string,
): unknown {
	if (method !== "giano_signUserOperation") return params;
	// assertNoSelfCall has already required an array whose first entry is an object.
	const [operation, ...rest] = params as [
		Record<string, unknown>,
		...unknown[],
	];
	const { sender } = operation;
	if (
		sender !== undefined &&
		(typeof sender !== "string" ||
			sender.toLowerCase() !== account.toLowerCase())
	) {
		throw new TransportRpcError(
			RPC_ERRORS.UNAUTHORIZED,
			"the user operation's sender is not the connected account",
		);
	}
	return [{ ...operation, sender: account }, ...rest];
}
