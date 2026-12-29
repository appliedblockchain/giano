import { TransportError } from "@appliedblockchain/giano-wallet-transport";

/** Where the wallet-api of a wallet origin is, for the public receipt route. */
export type ReceiptSource = {
	walletOrigin: string;
	/** Path prefix under the wallet origin that proxies to the wallet-api. */
	walletApiPath: string;
};

/** The wallet-api's public receipt route for one user operation hash. */
export const userOpReceiptUrl = (
	{ walletOrigin, walletApiPath }: ReceiptSource,
	hash: string,
): string => `${walletOrigin}${walletApiPath}/v1/userops/${hash}/receipt`;

/** The request never got an answer. `cause` is what `fetch` threw. */
export class ReceiptUnreachableError extends Error {
	constructor(readonly cause: unknown) {
		super("the wallet service could not be reached");
		this.name = "ReceiptUnreachableError";
	}
}

/** What the receipt route answered: its body when the answer was a success, its status when not. */
export type UserOpReceiptAnswer =
	| { ok: true; receipt: unknown; chainId?: unknown }
	| { ok: false; status: number };

/**
 * One read of the receipt route, with no retry. Throws {@link ReceiptUnreachableError} when the
 * request itself failed; a body that is not the route's JSON throws its own error. What a failed
 * read means is the caller's decision: the two callers differ on purpose.
 */
export async function fetchUserOpReceipt(
	source: ReceiptSource,
	hash: string,
): Promise<UserOpReceiptAnswer> {
	const url = userOpReceiptUrl(source, hash);
	let response: Response;
	try {
		response = await fetch(url);
	} catch (cause) {
		throw new ReceiptUnreachableError(cause);
	}
	if (!response.ok) return { ok: false, status: response.status };
	const { receipt, chainId } = (await response.json()) as {
		receipt: unknown;
		chainId?: unknown;
	};
	return { ok: true, receipt, chainId };
}

/**
 * Polls the receipt route every 2 s until the operation has a receipt, for 120 s. An answer that
 * is not a success is tried again like a missing receipt; a request that fails outright ends the
 * wait with the error `fetch` threw.
 */
export async function waitForUserOpReceipt(
	source: ReceiptSource,
	hash: string,
): Promise<unknown> {
	const deadline = Date.now() + 120_000;
	while (Date.now() < deadline) {
		let answer: UserOpReceiptAnswer;
		try {
			answer = await fetchUserOpReceipt(source, hash);
		} catch (error) {
			throw error instanceof ReceiptUnreachableError ? error.cause : error;
		}
		if (answer.ok && answer.receipt) return answer.receipt;
		await new Promise((resolve) => setTimeout(resolve, 2_000));
	}
	throw new TransportError(
		"REQUEST_TIMEOUT",
		`no receipt for ${hash} within 120s`,
	);
}
