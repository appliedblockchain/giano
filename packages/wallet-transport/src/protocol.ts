import { z } from "zod";

/**
 * Versioned message envelope for the Giano popup transport, modeled on the
 * keys.coinbase.com postMessage pattern: every message is `{giano, id, type, payload}`,
 * zod-validated in BOTH directions, and only ever exchanged between the pinned dApp
 * origin and the wallet origin.
 */

export const PROTOCOL_VERSION = 1 as const;

// Each schema's shape is spelled out so its type can be read without inference (isolatedDeclarations);
// zod derives the parsed and input types from the shape exactly as it would from the inferred one.
type RpcErrorShape = {
	code: z.ZodNumber;
	message: z.ZodString;
	data: z.ZodOptional<z.ZodUnknown>;
};

export const rpcErrorSchema: z.ZodObject<RpcErrorShape, z.core.$strip> =
	z.object({
		code: z.number().int(),
		message: z.string(),
		data: z.unknown().optional(),
	});
export type RpcError = z.infer<typeof rpcErrorSchema>;

type BaseShape = {
	giano: z.ZodLiteral<typeof PROTOCOL_VERSION>;
	id: z.ZodString;
};
/** The envelope every message shares, plus its `type` and (for most) a payload. */
type MessageShape<
	Type extends string,
	Rest extends z.ZodRawShape = Record<never, never>,
> = BaseShape & { type: z.ZodLiteral<Type> } & Rest;

const base: BaseShape = {
	giano: z.literal(PROTOCOL_VERSION),
	id: z.string().min(10).max(64),
};

/** Popup page finished loading its transport host — sent to opener before origins are pinned. */
export const readyMessageSchema: z.ZodObject<
	MessageShape<"ready">,
	z.core.$strip
> = z.object({ ...base, type: z.literal("ready") });

/**
 * dApp → wallet: start a session; carries the SDK's package version and the chain the dApp will
 * transact on. A peer of an earlier release also sends `capabilities`, which is ignored: the
 * schema strips unknown keys. `chainId` is REQUIRED: naming the chain is mandatory
 * and there is no default chain anywhere in the system (MC-11). A handshake without one
 * is refused with `handshake:nack { reason: 'chain-required' }` — this is a breaking
 * protocol change, affordable exactly once because nothing is deployed (MC-148).
 */
export const handshakeMessageSchema: z.ZodObject<
	MessageShape<
		"handshake",
		{
			payload: z.ZodObject<
				{
					sdkVersion: z.ZodString;
					chainId: z.ZodOptional<z.ZodNumber>;
				},
				z.core.$strip
			>;
		}
	>,
	z.core.$strip
> = z.object({
	...base,
	type: z.literal("handshake"),
	payload: z.object({
		sdkVersion: z.string(),
		/** The chain the dApp will transact on, fixed for the life of the session (MC-01, MC-02). */
		chainId: z.number().int().positive().optional(),
	}),
});

/**
 * wallet → dApp: session accepted; carries the wallet's version, the chain
 * GRANTED for this session (always equal to the requested one — a mismatch is a nack, not
 * an ack) and every chain this wallet origin serves (MC-05).
 */
export const handshakeAckMessageSchema: z.ZodObject<
	MessageShape<
		"handshake:ack",
		{
			payload: z.ZodObject<
				{
					walletVersion: z.ZodString;
					chainId: z.ZodNumber;
					supportedChainIds: z.ZodArray<z.ZodNumber>;
				},
				z.core.$strip
			>;
		}
	>,
	z.core.$strip
> = z.object({
	...base,
	type: z.literal("handshake:ack"),
	payload: z.object({
		walletVersion: z.string(),
		chainId: z.number().int().positive(),
		supportedChainIds: z.array(z.number().int().positive()),
	}),
});

/**
 * wallet → dApp: the handshake was REFUSED — distinct from `close`, which is teardown.
 * `supportedChainIds` is present for 'unsupported-chain' and 'chain-required', so an
 * integrator can diagnose a refusal without access to the wallet origin's configuration
 * (MC-04). There is deliberately no other endpoint enumerating served chains (MC-13).
 *
 * 'protocol-version' answers a handshake whose envelope version the wallet does not speak. That
 * nack alone is stamped with the SENDER's version, not {@link PROTOCOL_VERSION}, so the sender can
 * parse it.
 */
export const handshakeNackMessageSchema: z.ZodObject<
	MessageShape<
		"handshake:nack",
		{
			payload: z.ZodObject<
				{
					reason: z.ZodEnum<{
						"unsupported-chain": "unsupported-chain";
						"chain-required": "chain-required";
						"origin-not-allowed": "origin-not-allowed";
						"protocol-version": "protocol-version";
					}>;
					message: z.ZodString;
					supportedChainIds: z.ZodOptional<z.ZodArray<z.ZodNumber>>;
				},
				z.core.$strip
			>;
		}
	>,
	z.core.$strip
> = z.object({
	...base,
	type: z.literal("handshake:nack"),
	payload: z.object({
		reason: z.enum([
			"unsupported-chain",
			"chain-required",
			"origin-not-allowed",
			"protocol-version",
		]),
		message: z.string(),
		supportedChainIds: z.array(z.number().int().positive()).optional(),
	}),
});

/** dApp → wallet: EIP-1193 request. */
export const rpcMessageSchema: z.ZodObject<
	MessageShape<
		"rpc",
		{
			payload: z.ZodObject<
				{ method: z.ZodString; params: z.ZodOptional<z.ZodUnknown> },
				z.core.$strip
			>;
		}
	>,
	z.core.$strip
> = z.object({
	...base,
	type: z.literal("rpc"),
	payload: z.object({
		method: z.string().min(1),
		params: z.unknown().optional(),
	}),
});

/** wallet → dApp: response for the rpc message with the same id. */
export const rpcResponseMessageSchema: z.ZodObject<
	MessageShape<
		"rpc:response",
		{
			payload: z.ZodObject<
				{
					result: z.ZodOptional<z.ZodUnknown>;
					error: z.ZodOptional<typeof rpcErrorSchema>;
				},
				z.core.$strip
			>;
		}
	>,
	z.core.$strip
> = z.object({
	...base,
	type: z.literal("rpc:response"),
	// NOT a union: z.unknown() makes `result` effectively optional, so an error payload
	// would happily parse as the result branch. A single object + explicit error check
	// keeps the wire format unambiguous.
	payload: z.object({
		result: z.unknown().optional(),
		error: rpcErrorSchema.optional(),
	}),
});

/** wallet → dApp: EIP-1193 event (accountsChanged, chainChanged, disconnect, …). */
export const eventMessageSchema: z.ZodObject<
	MessageShape<
		"event",
		{
			payload: z.ZodObject<
				{ event: z.ZodString; data: z.ZodOptional<z.ZodUnknown> },
				z.core.$strip
			>;
		}
	>,
	z.core.$strip
> = z.object({
	...base,
	type: z.literal("event"),
	payload: z.object({
		event: z.string().min(1),
		data: z.unknown().optional(),
	}),
});

/** either direction: session teardown. */
export const closeMessageSchema: z.ZodObject<
	MessageShape<"close">,
	z.core.$strip
> = z.object({ ...base, type: z.literal("close") });

export const transportMessageSchema: z.ZodDiscriminatedUnion<
	[
		typeof readyMessageSchema,
		typeof handshakeMessageSchema,
		typeof handshakeAckMessageSchema,
		typeof handshakeNackMessageSchema,
		typeof rpcMessageSchema,
		typeof rpcResponseMessageSchema,
		typeof eventMessageSchema,
		typeof closeMessageSchema,
	],
	"type"
> = z.discriminatedUnion("type", [
	readyMessageSchema,
	handshakeMessageSchema,
	handshakeAckMessageSchema,
	handshakeNackMessageSchema,
	rpcMessageSchema,
	rpcResponseMessageSchema,
	eventMessageSchema,
	closeMessageSchema,
]);

export type TransportMessage = z.infer<typeof transportMessageSchema>;
export type HandshakeMessage = z.infer<typeof handshakeMessageSchema>;
export type HandshakeNackMessage = z.infer<typeof handshakeNackMessageSchema>;
export type HandshakeNackReason = HandshakeNackMessage["payload"]["reason"];
export type RpcMessage = z.infer<typeof rpcMessageSchema>;

/** Parses unknown postMessage data; null for anything that is not a valid Giano message. */
export function parseTransportMessage(data: unknown): TransportMessage | null {
	const result = transportMessageSchema.safeParse(data);
	return result.success ? result.data : null;
}

/** EIP-1193 provider error codes used over the wire. */
export const RPC_ERRORS = {
	USER_REJECTED: 4001,
	UNAUTHORIZED: 4100,
	UNSUPPORTED_METHOD: 4200,
	DISCONNECTED: 4900,
	/** The chain is served but temporarily unreachable — retryable, unlike UNSUPPORTED_CHAIN. */
	CHAIN_DISCONNECTED: 4901,
	/** EIP-3326's "Unrecognized chain ID" — this deployment does not serve that chain (permanent). */
	UNSUPPORTED_CHAIN: 4902,
	/** JSON-RPC "Invalid params": the request is malformed, refused before any popup or consent. */
	INVALID_PARAMS: -32602,
	INTERNAL: -32603,
} as const;

/**
 * `data.reason` on the 4100 a wallet host answers to an origin that holds no connection grant
 * (WK-34). 4100 has other causes, such as a refused self-call or an ended wallet session. Only
 * this one means the dApp's cached connection is stale.
 */
export const NOT_CONNECTED_REASON = "not-connected";

/**
 * `data.reason` on the 4100 a wallet host answers when the passkey the user signed in with is not
 * an owner of the wallet on the session's chain: it was added on another chain, and the change
 * never reached this one (an owner change skips a chain where the wallet is not deployed yet).
 * Signing in again with the same passkey will not help; the wallet's owners must be brought up to
 * date on this chain from a device that already works there.
 */
export const NOT_AN_OWNER_REASON = "not-an-owner-on-chain";

/**
 * Reserved event name: a wallet announces, before it shows a screen on a request that has
 * already failed, the error the request ends with. `data` is `{ id, error }`: the rpc message id
 * and an RpcError. If the popup is then closed, or the request times out, before the response
 * arrives, the dApp settles that request with this error instead of POPUP_CLOSED or
 * REQUEST_TIMEOUT. A client that does not know the event ignores it.
 */
export const PENDING_ERROR_EVENT = "giano:pending-error";
