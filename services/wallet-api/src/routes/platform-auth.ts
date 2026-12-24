import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { parseSiweMessage } from "viem/siwe";
import { z } from "zod";
import {
	ADDRESS_MESSAGE,
	ADDRESS_RE,
	errorBodySchema,
} from "../http/schemas.js";
import {
	PLATFORM_UNAUTHORIZED,
	requirePlatformAdminOf,
} from "../plugins/auth.js";
import type { PlatformSessionService } from "../services/platform-sessions.js";

/**
 * Sign-in is limited per client IP and address, so neither one platform admin's retries nor a stranger naming
 * an admin's address from elsewhere locks that admin out (request.ip is the client only when TRUST_PROXY names
 * the proxies). A per-client-IP ceiling of ten times that, across every address listed or not, bounds the ECDSA
 * work one client spraying unlisted addresses can cause while staying far above what real platform admins need.
 * A deployment-wide ceiling of ten times the per-client one bounds the total across every client, so many source
 * addresses (a botnet, an IPv6 range) cannot multiply that work without limit, while no single client can reach it
 * alone and lock the admins out.
 */
const SIGN_IN_CEILING_FACTOR = 10;
const SIGN_IN_DEPLOYMENT_CEILING_FACTOR = SIGN_IN_CEILING_FACTOR * 10;

const unauthorizedSchema = z.object({
	error: z.literal("unauthorized"),
	message: z.string(),
});
const rateLimitedSchema = errorBodySchema;

/**
 * Platform admin sign-in with a wallet (EIP-4361; specs/PLATFORM-ADMIN-SPECS.md §4.2). Registered only
 * when the environment has a sign-in domain (src/environments.ts). Challenge and verify are unauthenticated, so they run the
 * Origin refusal only; logout runs the whole guard.
 */
export default async function platformAuthRoutes(
	instance: FastifyInstance,
	opts: {
		platformAdminSessions: PlatformSessionService;
		ratePerMinute: number;
	},
) {
	const app = instance.withTypeProvider<ZodTypeProvider>();
	app.addHook("onRequest", app.refusePlatformOrigin);

	const ceiling = app.createRateLimit({
		max: opts.ratePerMinute * SIGN_IN_CEILING_FACTOR,
		timeWindow: "1 minute",
		keyGenerator: (request: FastifyRequest) => `platform-sign-in:${request.ip}`,
	});
	const deploymentCeiling = app.createRateLimit({
		max: opts.ratePerMinute * SIGN_IN_DEPLOYMENT_CEILING_FACTOR,
		timeWindow: "1 minute",
		keyGenerator: () => "platform-sign-in",
	});
	const signInLimit = (
		route: string,
		addressOf: (request: FastifyRequest) => string,
	) => ({
		config: {
			rateLimit: {
				// after body parsing, so the key can be the address the request is about
				hook: "preHandler" as const,
				max: opts.ratePerMinute,
				timeWindow: "1 minute",
				keyGenerator: (request: FastifyRequest) =>
					`admin-${route}:${request.ip}:${addressOf(request)}`,
			},
		},
		preHandler: async (request: FastifyRequest, reply: FastifyReply) => {
			// The client's own ceiling first: a client already over it is refused without
			// spending the deployment-wide budget.
			for (const check of [ceiling, deploymentCeiling]) {
				const limit = await check(request);
				if (!limit.isAllowed && limit.isExceeded) {
					return reply.code(429).send({
						error: "rate-limited",
						message:
							"too many platform admin sign-in attempts; try again shortly",
					});
				}
			}
		},
	});

	app.post(
		"/v1/platform/auth/challenge",
		{
			...signInLimit("challenge", (request) =>
				String(
					(request.body as { address?: string })?.address ?? "",
				).toLowerCase(),
			),
			schema: {
				tags: ["platform"],
				summary:
					"Issue an EIP-4361 sign-in message for a platform admin address",
				body: z.object({
					address: z.string().regex(ADDRESS_RE, ADDRESS_MESSAGE),
					chainId: z.number().int().positive(),
				}),
				response: {
					200: z.object({ message: z.string() }),
					429: rateLimitedSchema,
				},
			},
		},
		async (request) => opts.platformAdminSessions.issueChallenge(request.body),
	);

	app.post(
		"/v1/platform/auth/verify",
		{
			...signInLimit("verify", (request) => {
				try {
					return (
						parseSiweMessage(
							String((request.body as { message?: string })?.message ?? ""),
						).address?.toLowerCase() ?? "malformed"
					);
				} catch {
					return "malformed";
				}
			}),
			schema: {
				tags: ["platform"],
				summary:
					"Exchange a signed sign-in message for a platform admin session",
				body: z.object({
					message: z.string().min(1).max(4096),
					signature: z
						.string()
						.regex(/^0x[0-9a-fA-F]+$/, "expected a 0x hex signature"),
				}),
				response: {
					200: z.object({
						token: z.string(),
						expiresAt: z.string(),
						admin: z.object({ id: z.string(), address: z.string() }),
					}),
					401: unauthorizedSchema,
					429: rateLimitedSchema,
				},
			},
		},
		async (request, reply) => {
			const result = await opts.platformAdminSessions.verify({
				message: request.body.message,
				signature: request.body.signature as `0x${string}`,
			});
			if (!result.ok) {
				app.metrics.platformAuthFailures.inc({ reason: result.reason });
				request.log.info(
					{ reason: result.reason },
					"platform admin sign-in refused",
				);
				return reply.code(401).send(PLATFORM_UNAUTHORIZED);
			}
			const session = await opts.platformAdminSessions.createSession({
				admin: result.admin,
				chainId: result.chainId,
				ip: request.ip,
				userAgent: request.headers["user-agent"],
			});
			request.log.info({ admin: result.admin.id }, "platform admin signed in");
			return {
				token: session.token,
				expiresAt: session.expiresAt.toISOString(),
				admin: result.admin,
			};
		},
	);

	app.post(
		"/v1/platform/auth/logout",
		{
			onRequest: app.requirePlatformAdmin,
			schema: {
				tags: ["platform"],
				summary: "Revoke the presented platform admin session",
				security: [{ platformSession: [] }],
				response: { 204: z.null(), 401: unauthorizedSchema },
			},
		},
		async (request, reply) => {
			await opts.platformAdminSessions.revoke(
				requirePlatformAdminOf(request).sessionId,
			);
			return reply.code(204).send(null);
		},
	);
}
