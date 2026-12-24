import type { FastifyInstance, FastifyRequest } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import { bearerToken, requireSessionOf } from "../plugins/auth.js";
import type { SessionService } from "../services/sessions.js";

const FORM = "application/x-www-form-urlencoded";

/**
 * An application ends the wallet session on its own sign-out (openspec app-sign-out, G69). The wallet
 * reads the session's sign-out handle and gives it to a connected application, which later sends it
 * back here from its own origin. The handle is the whole authority: no session, no tenant, no cookie.
 */
export default async function appSignOutRoutes(
	instance: FastifyInstance,
	opts: { config: AppConfig; sessions: SessionService },
) {
	const app = instance.withTypeProvider<ZodTypeProvider>();
	const { config, sessions } = opts;

	// RFC 7009 sends the token as a form. A form POST also needs no CORS preflight, so it can still go
	// out while the application's page is being left. Scoped to this plugin: no other route takes forms.
	app.addContentTypeParser(
		FORM,
		{ parseAs: "string" },
		(_request, body, done) =>
			done(null, Object.fromEntries(new URLSearchParams(body as string))),
	);

	app.post(
		"/v1/sessions/sign-out-handle",
		{
			preHandler: app.requireSession,
			schema: {
				tags: ["me"],
				summary:
					"The calling session's sign-out handle: a value that can end this session and do nothing else",
				security: [{ session: [] }],
				response: { 200: z.object({ handle: z.string() }) },
			},
		},
		async (request, reply) => {
			const token = bearerToken(request);
			if (!token)
				throw new Error("requireSession let a request with no token through");
			reply.header("cache-control", "no-store");
			return {
				handle: await sessions.signOutHandle(
					requireSessionOf(request).sessionId,
					token,
				),
			};
		},
	);

	app.post(
		"/v1/sessions/revoke",
		{
			config: {
				rateLimit: {
					max: config.CEREMONY_RATE_LIMIT_PER_MINUTE,
					timeWindow: "1 minute",
					keyGenerator: (request: FastifyRequest) =>
						`session-revoke:${request.ip}`,
				},
			},
			schema: {
				tags: ["me"],
				summary: "End the one session a sign-out handle belongs to (RFC 7009)",
				description:
					"For an application's own sign-out. Answers 200 whether or not the handle is valid, as RFC 7009 does, so it reveals nothing about it.",
				consumes: [FORM],
				body: z.object({ token: z.string().min(1).max(256) }),
				response: { 200: z.object({ ok: z.literal(true) }) },
			},
		},
		async (request) => {
			await sessions.revokeByHandle(request.body.token);
			return { ok: true as const };
		},
	);
}
