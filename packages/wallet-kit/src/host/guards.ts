import {
	checkSendCallsRequest,
	SendCallsRequestError,
} from "@appliedblockchain/giano-wallet-core";
import {
	RPC_ERRORS,
	TransportRpcError,
} from "@appliedblockchain/giano-wallet-transport";
import type { RequestCall } from "../requests";
import type { WalletRuntime } from "../runtimes";
import { checkSelfCall, OPERATION_METHODS } from "../self-calls";

/**
 * The checks of an operation request against the account the provider holds. Both are synchronous
 * on purpose: a handler runs them, and then the provider request, with no await in between.
 */

/**
 * Refuses an operation request that would make the account call itself, or that cannot be
 * checked. A value-only transfer to self carries no calldata and stays allowed. The management
 * view builds its self-calls and calls the provider directly, so it does not pass through here.
 *
 * Returns the address of the account it checked against, for an operation method.
 *
 * Synchronous on purpose: the caller runs the provider request right after it, with no await
 * in between, so the request starts against the account that was checked.
 */
export function assertNoSelfCall(
	runtime: WalletRuntime,
	method: string,
	params: unknown,
): string | undefined {
	if (!OPERATION_METHODS.has(method)) return undefined;
	const account = runtime.provider.getSmartAccount();
	// Without an account there is nothing to check against, so the request is refused here.
	// The provider would refuse it too; this is the error toRpcError gives for that case.
	if (!account) {
		throw new TransportRpcError(
			RPC_ERRORS.DISCONNECTED,
			"Wallet session expired — reconnect",
		);
	}
	const selfCall = checkSelfCall(method, params, account.address);
	if (selfCall === "self-call") {
		throw new TransportRpcError(
			RPC_ERRORS.UNAUTHORIZED,
			"an application cannot make the wallet call itself; use giano_openWalletManagement to let the user manage the wallet",
		);
	}
	if (selfCall === "unreadable") {
		throw new TransportRpcError(
			RPC_ERRORS.UNAUTHORIZED,
			"the request cannot be checked: params must be an array, the transaction or user operation must be an object, `to` and `data` must be hex strings, and a user operation's callData must be an execute or executeBatch call",
		);
	}
	return account.address;
}

/**
 * Checks a wallet_sendCalls request against the session's chain and the connected account, and
 * returns its calls. A refusal carries the EIP-5792 code (5710 wrong chain, 5740 more calls than
 * the limit, 5700 required capability, 4100 wrong sender, -32602 anything malformed, an empty
 * batch included).
 */
export function checkBatch(
	runtime: WalletRuntime,
	params: unknown,
): RequestCall[] {
	const account = runtime.provider.getSmartAccount();
	// The same answer as assertNoSelfCall gives: without an account, `from` cannot be checked.
	if (!account) {
		throw new TransportRpcError(
			RPC_ERRORS.DISCONNECTED,
			"Wallet session expired — reconnect",
		);
	}
	try {
		return checkSendCallsRequest(params, {
			chainId: runtime.chainId,
			account: account.address,
		});
	} catch (error) {
		if (error instanceof SendCallsRequestError) {
			throw new TransportRpcError(error.code, error.message);
		}
		throw error;
	}
}
