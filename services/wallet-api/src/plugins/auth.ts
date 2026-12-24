import { timingSafeEqual } from "node:crypto";
import type { FastifyReply, FastifyRequest } from "fastify";
import fp from "fastify-plugin";
import { sha256hex } from "../crypto.js";
import type {
	PlatformAdminContext,
	PlatformSessionService,
} from "../services/platform-sessions.js";
import type { SessionContext, SessionService } from "../services/sessions.js";
import type { TenantService } from "../services/tenant-resolver.js";
import type { Tenant } from "../services/tenant-schema.js";

declare module "fastify" {
	interface FastifyRequest {
		session: SessionContext | null;
		/** Tenant whose admin key authorized this request (set by requireAdmin). */
		adminTenant: Tenant | null;
		/** Id of the admin key that authorized this request (set by requireAdmin), for attribution. */
		adminKeyId: string | null;
		/** The platform admin whose session authorized this request (set by requirePlatformAdmin). */
		platformAdmin: PlatformAdminContext | null;
	}
	interface FastifyInstance {
		requireSession: (
			request: FastifyRequest,
			reply: FastifyReply,
		) => Promise<void>;
		requireAdmin: (
			request: FastifyRequest,
			reply: FastifyReply,
		) => Promise<void>;
		resolveAdminTenant: (request: FastifyRequest) => Promise<Tenant | null>;
		refusePlatformOrigin: (
			request: FastifyRequest,
			reply: FastifyReply,
		) => Promise<void>;
		requirePlatformAdmin: (
			request: FastifyRequest,
			reply: FastifyReply,
		) => Promise<void>;
	}
}

/** One body for every platform admin authentication failure, whatever the cause (no oracle). */
export const PLATFORM_UNAUTHORIZED = {
	error: "unauthorized",
	message: "platform admin session required",
} as const;

/**
 * Accessors for the fields the guards below set. A route reads them only after its guard ran,
 * so a missing value is a programming error (a route without its guard), never a client error:
 * each accessor throws instead of letting the route continue without the value.
 */

/** The session set by requireSession. */
export function requireSessionOf(request: FastifyRequest): SessionContext {
	if (!request.session) {
		throw new Error(
			"request.session is not set: the route is missing its requireSession guard",
		);
	}
	return request.session;
}

/** The tenant whose admin key authorized the request, set by requireAdmin. */
export function requireAdminTenantOf(request: FastifyRequest): Tenant {
	if (!request.adminTenant) {
		throw new Error(
			"request.adminTenant is not set: the route is missing its requireAdmin guard",
		);
	}
	return request.adminTenant;
}

/** The id of the admin key that authorized the request, set by requireAdmin. */
export function requireAdminKeyIdOf(request: FastifyRequest): string {
	if (!request.adminKeyId) {
		throw new Error(
			"request.adminKeyId is not set: the route is missing its requireAdmin guard",
		);
	}
	return request.adminKeyId;
}

/** The platform admin whose session authorized the request, set by requirePlatformAdmin. */
export function requirePlatformAdminOf(
	request: FastifyRequest,
): PlatformAdminContext {
	if (!request.platformAdmin) {
		throw new Error(
			"request.platformAdmin is not set: the route is missing its requirePlatformAdmin guard",
		);
	}
	return request.platformAdmin;
}

export function bearerToken(request: FastifyRequest): string | null {
	const header = request.headers.authorization;
	if (!header?.startsWith("Bearer ")) return null;
	return header.slice("Bearer ".length).trim() || null;
}

/**
 * The hash of the admin key a request presented, for attribution in audit rows. Null when the
 * request carries no bearer token, which requireAdmin has already refused.
 */
export function adminKeyHashOf(request: FastifyRequest): string | null {
	const token = bearerToken(request);
	return token === null ? null : sha256hex(token);
}

export default fp(
	async (
		app,
		opts: {
			sessions: SessionService;
			tenants: TenantService;
			platformAdminSessions?: PlatformSessionService;
		},
	) => {
		app.decorateRequest("session", null);
		app.decorateRequest("adminTenant", null);
		app.decorateRequest("adminKeyId", null);
		app.decorateRequest("platformAdmin", null);

		/**
		 * Admin key → tenant (G2.1/G2.4): sha256 the presented key and look it up by hash —
		 * O(1) on a unique index, no length leak, no O(keys) scan. The timingSafeEqual over
		 * the two equal-length hex digests is a belt-and-braces constant-time recheck.
		 */
		const resolveAdminKey = async (
			request: FastifyRequest,
		): Promise<{ tenant: Tenant; keyId: string } | null> => {
			const token = bearerToken(request);
			if (!token) return null;
			const hash = sha256hex(token);
			const row = await opts.tenants.getByAdminKeyHash(hash);
			if (!row) return null;
			if (!timingSafeEqual(Buffer.from(hash), Buffer.from(row.keyHash)))
				return null;
			return { tenant: row.tenant, keyId: row.keyId };
		};

		app.decorate(
			"resolveAdminTenant",
			async (request: FastifyRequest): Promise<Tenant | null> =>
				(await resolveAdminKey(request))?.tenant ?? null,
		);

		app.decorate(
			"requireAdmin",
			async (request: FastifyRequest, reply: FastifyReply) => {
				const key = await resolveAdminKey(request);
				if (!key) {
					return reply
						.code(401)
						.send({ error: "unauthorized", message: "admin API key required" });
				}
				request.adminTenant = key.tenant;
				request.adminKeyId = key.keyId;
			},
		);

		app.decorate(
			"requireSession",
			async (request: FastifyRequest, reply: FastifyReply) => {
				const token = bearerToken(request);
				if (!token) {
					return reply.code(401).send({
						error: "unauthorized",
						message: "bearer session token required",
					});
				}
				const resolved = await opts.sessions.resolve(token);
				if (!resolved) {
					return reply.code(401).send({
						error: "unauthorized",
						message: "invalid or expired session",
					});
				}
				const { touchDue, ...session } = resolved;
				// G2.3: a session is scoped to its tenant. When the request carries a resolvable
				// Origin, the two must agree — same generic body as an invalid token (no oracle).
				if (request.tenant && request.tenant.id !== session.tenantId) {
					request.log.warn(
						{ alert: "cross-tenant-session", sessionTenant: session.tenantId },
						"session token used on a foreign tenant origin",
					);
					app.metrics.crossTenantRejections.inc({
						tenant: request.tenant.slug,
						kind: "session",
					});
					return reply.code(401).send({
						error: "unauthorized",
						message: "invalid or expired session",
					});
				}
				// No Origin (server-to-server, same-origin GET): the session IS the tenant authority —
				// but only while that tenant is active. A session minted before a suspension must not keep
				// working on calls that carry no Origin; same generic body as an invalid token.
				if (!request.tenant) {
					const tenant = await opts.tenants.getActiveById(session.tenantId);
					if (!tenant) {
						return reply.code(401).send({
							error: "unauthorized",
							message: "invalid or expired session",
						});
					}
					request.tenant = tenant;
					request.log = request.log.child({ tenant: tenant.slug });
				}
				// Only now is the session used: a request refused above (a foreign origin, a suspended
				// tenant) does not reset its idle timer (design D1).
				if (touchDue) await opts.sessions.touch(session.sessionId);
				request.session = session;
			},
		);

		/**
		 * Platform admin routes refuse any request carrying an Origin (specs/PLATFORM-ADMIN-SPECS.md §4.5):
		 * no browser page on any origin can call them cross-origin, whatever CORS answers. The
		 * console reaches them through its own proxy, which strips the header. A cheap extra layer,
		 * not the access control — platform admin tokens are never attached by the browser on its own.
		 */
		app.decorate(
			"refusePlatformOrigin",
			async (request: FastifyRequest, reply: FastifyReply) => {
				if (request.headers.origin !== undefined) {
					return reply.code(403).send({
						error: "platform-origin-refused",
						message: "platform routes cannot be called from a browser page",
					});
				}
			},
		);

		/**
		 * Platform admin session → platform admin (§4.4). Never shares a lookup with requireAdmin: a tenant admin
		 * key is not a session hash, and a session token is not in tenant_admin_keys.
		 */
		app.decorate(
			"requirePlatformAdmin",
			async (request: FastifyRequest, reply: FastifyReply) => {
				await app.refusePlatformOrigin(request, reply);
				if (reply.sent) return reply;
				const token = bearerToken(request);
				const admin =
					token && opts.platformAdminSessions
						? await opts.platformAdminSessions.resolve(token)
						: null;
				if (!admin) {
					app.metrics.platformAuthFailures.inc({
						reason: token ? "invalid-session" : "missing-token",
					});
					return reply.code(401).send(PLATFORM_UNAUTHORIZED);
				}
				request.platformAdmin = admin;
				request.log = request.log.child({ admin: admin.id });
			},
		);
	},
	{ name: "auth", dependencies: ["tenant", "metrics"] },
);
