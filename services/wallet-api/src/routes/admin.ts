import { and, eq } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import type { Db } from "../db/index.js";
import { rorOrigins } from "../db/schema.js";
import { ApiError } from "../errors.js";
import { errorBodySchema } from "../http/schemas.js";
import { requireAdminKeyIdOf, requireAdminTenantOf } from "../plugins/auth.js";
import {
	adminRevocationSchema,
	type SessionService,
} from "../services/sessions.js";

const originSchema = z
	.string()
	.url()
	.refine((value) => {
		const url = new URL(value);
		return url.origin === value;
	}, "must be a bare origin (scheme://host[:port], no path)");

/**
 * Admin routes are scoped to the tenant whose key authorized the request
 * (request.adminTenant, set by requireAdmin) — no admin key can read or mutate
 * another tenant's data.
 */
export default async function adminRoutes(
	instance: FastifyInstance,
	opts: { db: Db; sessions: SessionService },
) {
	const app = instance.withTypeProvider<ZodTypeProvider>();
	app.addHook("preHandler", app.requireAdmin);

	app.get(
		"/v1/admin/ror-origins",
		{
			schema: {
				tags: ["admin"],
				security: [{ adminKey: [] }],
				response: {
					200: z.object({
						origins: z.array(z.object({ id: z.string(), origin: z.string() })),
					}),
				},
			},
		},
		async (request) => {
			const tenant = requireAdminTenantOf(request);
			const rows = await opts.db
				.select({ id: rorOrigins.id, origin: rorOrigins.origin })
				.from(rorOrigins)
				.where(eq(rorOrigins.tenantId, tenant.id));
			return { origins: rows };
		},
	);

	app.post(
		"/v1/admin/ror-origins",
		{
			schema: {
				tags: ["admin"],
				security: [{ adminKey: [] }],
				body: z.object({ origin: originSchema }),
				response: { 201: z.object({ id: z.string(), origin: z.string() }) },
			},
		},
		async (request, reply) => {
			const tenant = requireAdminTenantOf(request);
			const [row] = await opts.db
				.insert(rorOrigins)
				.values({ tenantId: tenant.id, origin: request.body.origin })
				.onConflictDoUpdate({
					target: [rorOrigins.tenantId, rorOrigins.origin],
					set: { origin: request.body.origin },
				})
				.returning({ id: rorOrigins.id, origin: rorOrigins.origin });
			return reply.code(201).send(row);
		},
	);

	app.delete(
		"/v1/admin/ror-origins/:id",
		{
			schema: {
				tags: ["admin"],
				security: [{ adminKey: [] }],
				params: z.object({ id: z.string().uuid() }),
				response: {
					204: z.null(),
					404: errorBodySchema,
				},
			},
		},
		async (request, reply) => {
			const tenant = requireAdminTenantOf(request);
			// another tenant's row is indistinguishable from a missing one (404, not 403)
			const deleted = await opts.db
				.delete(rorOrigins)
				.where(
					and(
						eq(rorOrigins.id, request.params.id),
						eq(rorOrigins.tenantId, tenant.id),
					),
				)
				.returning({ id: rorOrigins.id });
			if (deleted.length === 0) {
				throw new ApiError(404, "not-found", "origin not found");
			}
			return reply.code(204).send(null);
		},
	);

	app.post(
		"/v1/admin/sessions/revoke",
		{
			schema: {
				tags: ["admin"],
				summary:
					"Revoke the live sessions of one of this tenant's users, by externalUserId or wallet address (G5)",
				security: [{ adminKey: [] }],
				body: adminRevocationSchema,
				response: { 200: z.object({ revoked: z.number().int() }) },
			},
		},
		async (request) => {
			// scoped to the key's tenant: a user or wallet of another tenant revokes nothing
			const revoked = await opts.sessions.revokeAndRecord(
				requireAdminTenantOf(request).id,
				request.body,
				{ actor: `tenant-admin-key:${requireAdminKeyIdOf(request)}` },
			);
			return { revoked };
		},
	);
}
