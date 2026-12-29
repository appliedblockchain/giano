import { z } from "zod";

/**
 * Schemas and patterns every route file needs. One declaration each, so a new route cannot retype
 * a slightly different one. Each is a plain value: reusing it changes nothing in the OpenAPI document.
 */

/** The `{error, message}` body of a refusal, with nothing else in it. */
export const errorBodySchema = z.object({
	error: z.string(),
	message: z.string(),
});

/** The same body, for routes whose refusals may carry more fields (the platform tier). */
export const errorBodyPassthroughSchema = z
	.object({ error: z.string(), message: z.string() })
	.passthrough();

/** A 0x-prefixed 20-byte address, in either case. */
export const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

/** The message most address fields answer with. */
export const ADDRESS_MESSAGE = "expected a 0x address";

/**
 * `?chainId=`: the chain an admin or tx-mappings request acts on. Optional in the schema only so
 * that its absence is answered by `requireChain` with `400 chain-required` and the served chain
 * ids; the request is refused without it, also where one chain is served (MC-53).
 */
export const optionalChainQuerySchema = z.object({
	chainId: z.coerce.number().int().positive().optional(),
});

/** `/:chainId` in a path. */
export const chainIdParamsSchema = z.object({
	chainId: z.coerce.number().int().positive(),
});
