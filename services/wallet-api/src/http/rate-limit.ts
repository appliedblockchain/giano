import type { FastifyRequest } from "fastify";
import type { AppConfig } from "../config.js";

/**
 * The rate limit of a ceremony route: CEREMONY_RATE_LIMIT_PER_MINUTE per tenant and client IP, so
 * one tenant's traffic cannot starve another's ceremonies. `bucket` gives a route a window of its
 * own under the same ceiling.
 */
export function ceremonyRateLimit(
	config: Pick<AppConfig, "CEREMONY_RATE_LIMIT_PER_MINUTE">,
	bucket?: string,
) {
	const suffix = bucket === undefined ? "" : `:${bucket}`;
	return {
		config: {
			rateLimit: {
				max: config.CEREMONY_RATE_LIMIT_PER_MINUTE,
				timeWindow: "1 minute",
				keyGenerator: (request: FastifyRequest) =>
					`${request.tenant?.id ?? "none"}:${request.ip}${suffix}`,
			},
		},
	};
}
