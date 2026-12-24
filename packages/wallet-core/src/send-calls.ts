import { type Address, type Hex, isAddress, isHex } from "viem";
import { GianoError } from "./giano-error";

/** The EIP-5792 request version Giano speaks. */
export const SEND_CALLS_VERSION = "2.0.0";

/**
 * The most calls one batch may carry. It keeps the review screen readable and an ordinary batch
 * of token and escrow calls under the relay's default call gas limit. Raising it is not a
 * breaking change.
 */
export const MAX_BATCH_CALLS = 10;

/** The codes a `wallet_sendCalls` request is refused with (EIP-5792, EIP-1193, JSON-RPC). */
export const SEND_CALLS_ERRORS = {
	/** The request has the wrong shape, an unknown version, a contract creation or its own `id`. */
	INVALID_PARAMS: -32602,
	/** `from` names an account other than the connected one. */
	UNAUTHORIZED: 4100,
	/** A capability Giano does not support is not marked `optional`. */
	UNSUPPORTED_CAPABILITY: 5700,
	/** `chainId` is not the chain the wallet session is bound to. */
	UNSUPPORTED_CHAIN: 5710,
	/** The batch has no call, or more than {@link MAX_BATCH_CALLS}. */
	BATCH_TOO_LARGE: 5740,
} as const;

export type SendCallsErrorCode =
	(typeof SEND_CALLS_ERRORS)[keyof typeof SEND_CALLS_ERRORS];

/** A `wallet_sendCalls` request the wallet refuses before it shows or signs anything. */
export class SendCallsRequestError extends GianoError {
	override readonly name: string = "SendCallsRequestError";

	constructor(
		public readonly code: SendCallsErrorCode,
		message: string,
	) {
		super(message);
	}
}

/** A capability as an application sends it: any fields, and `optional` when it may be ignored. */
export type SendCallsCapability = { optional?: boolean } & Record<
	string,
	unknown
>;

/** One call of a `wallet_sendCalls` request, as an application sends it. */
export type SendCallsRequestCall = {
	to?: Address;
	/** Hex quantity of native currency; absent means none. */
	value?: Hex;
	data?: Hex;
	capabilities?: Record<string, SendCallsCapability>;
};

/** The single parameter of `wallet_sendCalls` (EIP-5792 2.0.0). */
export type SendCallsRequest = {
	version: string;
	/** Hex chain id. It must be the chain the wallet session is bound to. */
	chainId: Hex;
	/** The connected account, when given. */
	from?: Address;
	/** Both values are accepted: every Giano batch is atomic. */
	atomicRequired?: boolean;
	calls: readonly SendCallsRequestCall[];
	capabilities?: Record<string, SendCallsCapability>;
	/** Refused when set: Giano issues the batch id itself. */
	id?: string;
};

/** What `wallet_sendCalls` answers: the batch id, which is the user operation's hash. */
export type SendCallsResponse = { id: Hex };

/** A call of a checked batch: every field present, `value` as a hex quantity. */
export type SendCallsCall = { to: Address; value: Hex; data: Hex };

const invalid = (message: string): SendCallsRequestError =>
	new SendCallsRequestError(SEND_CALLS_ERRORS.INVALID_PARAMS, message);

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
	typeof value === "object" && value !== null && !Array.isArray(value);

/** A hex quantity ("0x0", "0x1a"), as JSON-RPC writes a number. */
const isQuantity = (value: unknown): value is Hex =>
	typeof value === "string" && /^0x[0-9a-fA-F]+$/.test(value);

/** Refuses a capability that is not marked optional: Giano supports none on a request. */
function assertCapabilitiesOptional(capabilities: unknown, where: string) {
	if (capabilities === undefined || capabilities === null) return;
	if (!isPlainObject(capabilities)) {
		throw invalid(`wallet_sendCalls: ${where} capabilities must be an object`);
	}
	for (const [name, capability] of Object.entries(capabilities)) {
		if (isPlainObject(capability) && capability.optional === true) continue;
		throw new SendCallsRequestError(
			SEND_CALLS_ERRORS.UNSUPPORTED_CAPABILITY,
			`wallet_sendCalls: the capability "${name}" is not supported; mark it optional or remove it`,
		);
	}
}

/**
 * Checks a `wallet_sendCalls` request and returns its calls, normalised, in the order given.
 * Throws {@link SendCallsRequestError} with the EIP-5792 code for the first thing wrong.
 *
 * The wallet origin runs this before it shows a consent screen, so a user is never offered an
 * approve control for a request that would fail. The provider runs it again, because a wallet
 * origin of its own design can call the provider directly.
 *
 * - `version` must be "2.0.0", and `chainId` the session's chain (5710).
 * - `from`, when given, must be the connected account (4100).
 * - At least one call (-32602), and no more than {@link MAX_BATCH_CALLS} (5740). Each needs a
 *   `to`: a call without one would create a contract (-32602).
 * - An `id` chosen by the application is refused (-32602): the id is the user operation's hash.
 * - A capability, on the request or on a call, must be marked `optional` (5700). An optional one
 *   is ignored. This covers `paymasterService`: who pays is the tenant's decision, through its
 *   sponsorship rules, and never the application's.
 * - `atomicRequired` may be true or false: every batch is one user operation, all or nothing.
 */
export function checkSendCallsRequest(
	params: unknown,
	context: { chainId: number; account: string },
): SendCallsCall[] {
	// The provider unpacks any iterable, so anything but a real array is refused outright.
	if (!Array.isArray(params) || !isPlainObject(params[0])) {
		throw invalid("wallet_sendCalls takes [{ version, chainId, calls }]");
	}
	const request = params[0];

	if (request.version !== SEND_CALLS_VERSION) {
		throw invalid(
			`wallet_sendCalls: version must be "${SEND_CALLS_VERSION}", got ${JSON.stringify(request.version) ?? "none"}`,
		);
	}
	if (
		request.atomicRequired !== undefined &&
		typeof request.atomicRequired !== "boolean"
	) {
		throw invalid("wallet_sendCalls: atomicRequired must be a boolean");
	}

	if (!isQuantity(request.chainId)) {
		throw invalid("wallet_sendCalls: chainId must be a hex chain id");
	}
	if (BigInt(request.chainId) !== BigInt(context.chainId)) {
		throw new SendCallsRequestError(
			SEND_CALLS_ERRORS.UNSUPPORTED_CHAIN,
			`wallet_sendCalls: this wallet session is bound to chain ${context.chainId}, not ${BigInt(request.chainId)}`,
		);
	}

	if (request.from !== undefined && request.from !== null) {
		if (typeof request.from !== "string") {
			throw invalid("wallet_sendCalls: from must be an address");
		}
		if (request.from.toLowerCase() !== context.account.toLowerCase()) {
			throw new SendCallsRequestError(
				SEND_CALLS_ERRORS.UNAUTHORIZED,
				"wallet_sendCalls: from is not the connected account",
			);
		}
	}

	const { calls } = request;
	if (!Array.isArray(calls)) {
		throw invalid("wallet_sendCalls: calls must be an array");
	}
	// EIP-5792's 5740 means "batch too large". An empty batch is not too large, only malformed.
	if (calls.length === 0) {
		throw invalid("wallet_sendCalls: a batch takes at least one call");
	}
	if (calls.length > MAX_BATCH_CALLS) {
		throw new SendCallsRequestError(
			SEND_CALLS_ERRORS.BATCH_TOO_LARGE,
			`wallet_sendCalls: a batch takes 1 to ${MAX_BATCH_CALLS} calls, got ${calls.length}`,
		);
	}

	const checked = calls.map((call: unknown, index): SendCallsCall => {
		const position = `call ${index + 1}`;
		if (!isPlainObject(call)) {
			throw invalid(`wallet_sendCalls: ${position} must be an object`);
		}
		const { to, value, data } = call;
		if (to === undefined || to === null) {
			throw invalid(
				`wallet_sendCalls: ${position} has no \`to\`; a batch cannot create a contract`,
			);
		}
		if (typeof to !== "string" || !isAddress(to, { strict: false })) {
			throw invalid(`wallet_sendCalls: ${position} \`to\` is not an address`);
		}
		if (value !== undefined && value !== null && !isQuantity(value)) {
			throw invalid(
				`wallet_sendCalls: ${position} \`value\` must be a hex quantity`,
			);
		}
		if (
			data !== undefined &&
			data !== null &&
			!(typeof data === "string" && isHex(data) && data.length % 2 === 0)
		) {
			throw invalid(`wallet_sendCalls: ${position} \`data\` must be hex bytes`);
		}
		return {
			to,
			// Canonical, so the same amount always reads the same: "0x00" and "0x0" are one value.
			value: `0x${BigInt(value ?? "0x0").toString(16)}`,
			data: (data as Hex | null | undefined) ?? "0x",
		};
	});

	if (request.id !== undefined && request.id !== null) {
		throw invalid(
			"wallet_sendCalls: an application-chosen id is not supported; use the id the wallet returns",
		);
	}

	assertCapabilitiesOptional(request.capabilities, "the request's");
	calls.forEach((call, index) => {
		assertCapabilitiesOptional(
			(call as Record<string, unknown>).capabilities,
			`call ${index + 1}'s`,
		);
	});

	return checked;
}
