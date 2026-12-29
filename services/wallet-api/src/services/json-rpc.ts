import { z } from "zod";

/** The JSON-RPC 2.0 envelope the relay routes share. */

export const jsonRpcIdSchema = z.union([z.string(), z.number(), z.null()]);

/**
 * The longest JSON-RPC method name either relay serves is under 40 characters. A refusal echoes the
 * method back and takes no rate-limit slot, so a longer name is refused by the schema (400) instead.
 */
const MAX_METHOD_LENGTH = 64;
export const jsonRpcMethodSchema = z.string().max(MAX_METHOD_LENGTH);

/** One request object. A batch array fails this, which is the point: one call, one slot. */
export const jsonRpcRequestSchema = z.object({
	jsonrpc: z.literal("2.0"),
	id: jsonRpcIdSchema,
	method: jsonRpcMethodSchema,
	params: z.array(z.unknown()).optional(),
});

export const jsonRpcResponseSchema = z.object({
	jsonrpc: z.literal("2.0"),
	id: jsonRpcIdSchema,
	result: z.unknown().optional(),
	error: z
		.object({
			code: z.number(),
			message: z.string(),
			data: z.unknown().optional(),
		})
		.optional(),
});

export type JsonRpcRequest = z.infer<typeof jsonRpcRequestSchema>;
export type JsonRpcResponse = z.infer<typeof jsonRpcResponseSchema>;
