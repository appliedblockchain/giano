import type { TestContext } from "../setup.js";

/** The EntryPoint the test chains are configured with. */
export const ENTRY_POINT = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";

/** The relay's stable JSON-RPC error codes (`routes/bundler-relay.ts`). */
export const RELAY = {
	invalidParams: -32602,
	chainOrEntryPointMismatch: -32010,
	policyRejected: -32020,
	rateLimited: -32021,
	duplicate: -32022,
	/** Unavailable, timed out, answer too large, or a send whose outcome is unknown. */
	bundler: -32023,
} as const;

export type RelayError = {
	code: number;
	message: string;
	data?: {
		reason?: string;
		policy?: { rule: string; passed: boolean; detail?: string }[];
		userOperationHash?: string;
	};
};

export type RelayAnswer = {
	/** The HTTP status: 200 for every JSON-RPC answer, a refusal included. */
	status: number;
	/** The user-operation hash of an accepted submission. */
	hash: string | undefined;
	error: RelayError | undefined;
	/** The body as answered: JSON-RPC, or the HTTP error body of a request refused before the relay. */
	body: Record<string, unknown>;
};

/**
 * Submits a user operation the one way there is: `eth_sendUserOperation` on the bundler relay of
 * the chain named in the path.
 */
export async function sendUserOperation(
	app: Pick<TestContext["app"], "inject">,
	token: string | undefined,
	userOperation: unknown,
	{
		chainId = 31337,
		entryPoint = ENTRY_POINT,
		headers = {},
	}: {
		chainId?: number;
		entryPoint?: string;
		headers?: Record<string, string>;
	} = {},
): Promise<RelayAnswer> {
	const res = await app.inject({
		method: "POST",
		url: `/v1/bundler/${chainId}`,
		headers: {
			...(token ? { authorization: `Bearer ${token}` } : {}),
			...headers,
		},
		payload: {
			jsonrpc: "2.0",
			id: 1,
			method: "eth_sendUserOperation",
			params: [userOperation, entryPoint],
		},
	});
	const body = res.json() as Record<string, unknown>;
	return {
		status: res.statusCode,
		hash: typeof body.result === "string" ? body.result : undefined,
		error:
			typeof body.error === "object" && body.error !== null
				? (body.error as RelayError)
				: undefined,
		body,
	};
}
