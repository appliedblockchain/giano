import { GianoError, type GianoErrorOptions } from "../giano-error";

/**
 * The provider has no account, or no chain, to answer with: nobody is signed in, or the session
 * that was restored is gone. `code` is EIP-1193's 4900 "Disconnected", which is what a wallet
 * answers the application with.
 */
export class GianoNotConnectedError extends GianoError {
	override readonly name: string = "GianoNotConnectedError";
	readonly code = 4900 as const;

	constructor(message = "Giano not connected", options?: GianoErrorOptions) {
		super(message, options);
	}
}

/**
 * A request named an address that is not the connected account's. `code` is JSON-RPC's -32603
 * "Internal error", the code a wallet answers this refusal with today.
 */
export class GianoAddressMismatchError extends GianoError {
	override readonly name: string = "GianoAddressMismatchError";
	readonly code = -32603 as const;

	constructor(message = "Address mismatch", options?: GianoErrorOptions) {
		super(message, options);
	}
}

/**
 * A request named a chain that is not the connected one. `code` is JSON-RPC's -32603 "Internal
 * error", the code a wallet answers this refusal with today.
 */
export class GianoChainMismatchError extends GianoError {
	override readonly name: string = "GianoChainMismatchError";
	readonly code = -32603 as const;

	constructor(message = "Chain mismatch", options?: GianoErrorOptions) {
		super(message, options);
	}
}

/** Returns the connected account, or throws {@link GianoNotConnectedError}. */
export function requireAccount<Account>(
	account: Account | null | undefined,
): Account {
	if (!account) {
		throw new GianoNotConnectedError();
	}
	return account;
}

/**
 * Throws {@link GianoNotConnectedError} when there is no connected account. An assertion, for a
 * caller that goes on reading its own variable: it narrows the variable and captures nothing.
 */
export function assertConnected<Account>(
	account: Account | null | undefined,
): asserts account is Account {
	requireAccount(account);
}

/**
 * Throws {@link GianoAddressMismatchError} unless `given` is the connected account's address
 * `own`. Addresses compare without regard to case.
 */
export function assertOwnAddress(given: string, own: string): void {
	if (given.toLowerCase() !== own.toLowerCase()) {
		throw new GianoAddressMismatchError();
	}
}

/**
 * The provider does not serve the method: it is neither one of its own nor a chain read it
 * forwards. `code` is EIP-1193's 4200 "Unsupported method", which is what a wallet answers the
 * application with. The method was not sent to the chain's node.
 */
export class GianoUnsupportedMethodError extends GianoError {
	override readonly name: string = "GianoUnsupportedMethodError";
	readonly code = 4200 as const;
	readonly method: string;

	constructor(method: string, options?: GianoErrorOptions) {
		super(`${method} is not supported by this wallet`, options);
		this.method = method;
	}
}
