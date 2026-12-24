import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import type { AppConfig } from "../config.js";
import { ifMatchVersion } from "./if-match.js";

/** The OpenAPI tags and security scheme of every platform admin route. */
export const platformDocs = (): {
	tags: string[];
	security: { platformSession: never[] }[];
} => ({ tags: ["platform"], security: [{ platformSession: [] }] });

/**
 * The per-session rate limit of the platform tier. requirePlatformAdmin runs first (an instance
 * hook), so the session is known when the key is generated.
 */
export function platformRateLimit(
	config: Pick<AppConfig, "PLATFORM_RATE_LIMIT_PER_MINUTE">,
) {
	return {
		config: {
			rateLimit: {
				max: config.PLATFORM_RATE_LIMIT_PER_MINUTE,
				timeWindow: "1 minute",
				keyGenerator: (request: FastifyRequest) =>
					`platform-session:${request.platformAdmin?.sessionId ?? "none"}`,
			},
		},
	};
}

/**
 * What every platform route file starts with: the typed instance with the requirePlatformAdmin hook
 * added, the per-session rate limit to spread into each route's options, and the docs fields to
 * spread into each schema.
 */
export function platformRoute(
	instance: FastifyInstance,
	config: Pick<AppConfig, "PLATFORM_RATE_LIMIT_PER_MINUTE">,
) {
	const app = instance.withTypeProvider<ZodTypeProvider>();
	app.addHook("onRequest", app.requirePlatformAdmin);
	return { app, route: platformRateLimit(config), docs: platformDocs() };
}

/**
 * The `If-Match` version a versioned write requires. Returns the version, or null after answering
 * 428 (header absent) or 412 (not a version) with the caller's messages; the caller then returns
 * the reply.
 */
export function requireIfMatch(
	request: FastifyRequest,
	reply: FastifyReply,
	messages: { required: string; malformed: string },
): number | null {
	const version = ifMatchVersion(request);
	if (version === undefined) {
		reply
			.code(428)
			.send({ error: "precondition-required", message: messages.required });
		return null;
	}
	if (version === null) {
		reply
			.code(412)
			.send({ error: "version-mismatch", message: messages.malformed });
		return null;
	}
	return version;
}
