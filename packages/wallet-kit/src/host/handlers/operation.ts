import type { RequestCall } from "../../requests";
import { toRpcError } from "../../requests";
import type { WalletRuntime } from "../../runtimes";
import {
	ACCOUNT_METHODS,
	CONSENT_METHODS,
	type HostContext,
	type RequestContext,
	screenOf,
	TRANSACTION_METHODS,
} from "../context";
import { assertNoSelfCall, checkBatch } from "../guards";
import {
	pinBatch,
	pinSender,
	signedOperationCalls,
	transactionCalls,
} from "../params";

/**
 * Every method that reaches the provider as the application sent it, or bound to the account it was
 * checked against: the read paths, which forward with no consent; the signing and transaction
 * methods, which ask the user first; and the operation methods with no screen of their own.
 *
 * The order of the checks is the security of this function, and so is where it awaits. It awaits
 * in three places only: the silent restore, the consent, and the provider request. Every check
 * between two of them is synchronous, so that:
 * - for a method with no consent, nothing awaits between the grant check and the provider call;
 * - after a consent, nothing awaits between the checks made again and the provider call.
 * Do not move a check into an `async` helper, and do not add an `await` between them.
 */
export async function handleOperation(
	host: HostContext,
	runtime: WalletRuntime,
	method: string,
	params: unknown,
	context: RequestContext,
): Promise<unknown> {
	const { requests, requireGrant, refuseWhileConnectOpens } = host;
	const needsConsent = CONSENT_METHODS.has(method);
	// WK-12: a signing/tx request from a connected origin can land on a freshly (re)opened
	// popup whose in-memory account was lost when the previous popup closed. Silently
	// rebuild it from the persisted session before asking for consent — no extra passkey
	// prompt; the single ceremony still happens when the operation is actually signed. If
	// it can't be restored, the request fails with a disconnect error (from the self-call
	// check below for an operation, from the provider otherwise) and the dApp must
	// reconnect via eth_requestAccounts.
	if (ACCOUNT_METHODS.has(method) && !runtime.provider.getSmartAccount()) {
		await runtime.provider
			.request({ method: "giano_restoreAccount" } as never)
			.catch(() => undefined);
	}
	// Another popup can revoke the origin while the restore runs. Checked again here, so the
	// user is never asked to approve a request from an origin that is no longer connected.
	// For a method with no consent, nothing awaits between this check and the provider call.
	if (ACCOUNT_METHODS.has(method)) requireGrant(context.dappOrigin);
	// A dApp must never get the account to call one of its own functions: that is how owners
	// are added or removed and how the account is upgraded. Refused before consent, so the
	// user is never shown an Approve button for one, and checked again after consent, because
	// the account can change while the user decides.
	// A batch is checked first (EIP-5792: version, chain, sender, size, contract creation, id,
	// required capabilities), so a malformed one gets its own error code, and the user is never
	// shown an approve control for a request the provider would refuse.
	const batch =
		method === "wallet_sendCalls" ? checkBatch(runtime, params) : undefined;
	const checked = assertNoSelfCall(runtime, method, params);
	if (checked) pinSender(method, params, checked);
	// What a consent shows: one call for eth_sendTransaction, every call of a batch, and the
	// calls a user operation to sign makes, decoded from its callData. The signature goes back
	// to the application, which can submit it, so the user must see those calls, not raw JSON.
	const calls: readonly RequestCall[] | undefined =
		batch ??
		(method === "eth_sendTransaction"
			? transactionCalls(params)
			: method === "giano_signUserOperation"
				? signedOperationCalls(params)
				: undefined);
	if (needsConsent) refuseWhileConnectOpens();
	if (needsConsent) {
		const screen = { method, params, ...screenOf(runtime, context.dappOrigin) };
		await requests.requestConsent(
			TRANSACTION_METHODS.has(method)
				? // Both transaction methods carry calls: one, or every call of the batch.
					{ ...screen, kind: "transaction", calls: calls ?? [] }
				: { ...screen, kind: "sign", ...(calls ? { calls } : {}) },
		);
	}
	let forwarded = params;
	if (needsConsent) {
		// The origin can be revoked while the user decides. Checked again with no await before
		// the provider call. A revoke that arrives while the provider itself awaits (during the
		// passkey ceremony) is not seen: the request has already started.
		if (ACCOUNT_METHODS.has(method)) requireGrant(context.dappOrigin);
		const account = assertNoSelfCall(runtime, method, params);
		if (account) forwarded = pinSender(method, params, account);
		// The provider gets the calls the user was shown, bound to the account they were
		// checked against before consent: the one the user reviewed them for and the
		// sponsorship pre-flight asked about. Checked again here, so an account change while
		// the user decided is refused (4100) even when the application gave no `from`, and the
		// provider refuses it too if the account changes after this check.
		// Capabilities are not passed on: the optional ones are ignored.
		if (batch && checked) {
			forwarded = pinBatch(batch, runtime.chainId, checked);
			checkBatch(runtime, forwarded);
		}
	}
	try {
		return await runtime.provider.request({
			method,
			params: forwarded,
		} as never);
	} catch (error) {
		throw toRpcError(error, runtime.injection.isWalletApiUrl);
	}
}
