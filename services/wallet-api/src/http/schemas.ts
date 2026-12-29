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

/** `?chainId=`: selects the chain when several are served; supplied automatically when one is (MC-53). */
export const optionalChainQuerySchema = z.object({
	chainId: z.coerce.number().int().positive().optional(),
});

/** `/:chainId` in a path. */
export const chainIdParamsSchema = z.object({
	chainId: z.coerce.number().int().positive(),
});
