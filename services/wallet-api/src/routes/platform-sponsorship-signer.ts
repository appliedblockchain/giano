import type { FastifyInstance, FastifyRequest } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import type { Address } from "viem";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import { requirePlatformAdminOf } from "../plugins/auth.js";
import type { ChainRegistry, ChainServices } from "../services/chains.js";
import { KMS_KEY_ARN_FORMAT, parseKmsKeyArn } from "../services/kms-key-arn.js";
import {
	type SignerSnapshot,
	SignerWriteError,
	type SponsorshipSignerStore,
	versionMismatch,
} from "../services/sponsorship-signer-store.js";
import { actorOf } from "../services/tenant-admin.js";
import { ifMatchVersion } from "./if-match.js";

/**
 * The sponsorship signer (openspec hsm-signing-keys, design D5). Platform admins read the active
 * signer and its registration on each chain, check a key, switch the signer, and read the history.
 * Every route needs a platform admin session and is rate limited per session, like the rest of the
 * platform tier.
 *
 * A switch is checked before it is stored: an `hsm` key must sign the probe, and its address must be a
 * signer on every sponsoring chain that answers. A chain that does not answer does not refuse it, so a
 * rotation still works during an incident; sponsorship there waits for the signer-set check. In a TEE
 * (GIANO_KEY_CUSTODY=tee) the environment chooses the signer, and a check and a switch are refused with
 * 409 for every key (openspec tee-service-keys, design D2).
 */

const HISTORY_PAGE_SIZE = 50;

const errorSchema = z
	.object({ error: z.string(), message: z.string() })
	.passthrough();
const errors = {
	400: errorSchema,
	401: errorSchema,
	409: errorSchema,
	412: errorSchema,
	422: errorSchema,
	428: errorSchema,
};

/** A switch or a check: a KMS key by its key ARN, or the local key. Strict, so a typo is refused. */
const switchBody = z.discriminatedUnion("kind", [
	z
		.object({
			kind: z.literal("hsm"),
			// Not echoed in the message: a mistaken value could be a private key.
			keyRef: z
				.string()
				.refine(
					(value) => parseKmsKeyArn(value) !== undefined,
					`must be a KMS key ARN (${KMS_KEY_ARN_FORMAT}); an alias ARN is refused, because a rotation changes the key ARN and never moves an alias`,
				),
		})
		.strict(),
	z.object({ kind: z.literal("local") }).strict(),
]);
type SwitchBody = z.infer<typeof switchBody>;

const signerSnapshotSchema = z.object({
	kind: z.enum(["local", "hsm"]),
	keyRef: z.string().nullable(),
	address: z.string(),
});

const chainRegistrationSchema = z.object({
	chainId: z.number().int(),
	name: z.string(),
	paymaster: z.string(),
	/** Whether the address is in the paymaster's signer set; null when the chain did not answer. */
	registered: z.boolean().nullable(),
});

const viewSchema = z.object({
	/** wallet-api runs in a TEE, where the environment chooses the signer, and a check and a switch are refused. */
	environmentChoosesSigner: z.boolean(),
	/** 0 when no signer is stored; send it in If-Match to switch. */
	version: z.number().int(),
	/**
	 * The active signer (design D3): the stored one, or with none stored (and always in a TEE)
	 * the one the environment names. Null when there is neither, or when KMS does
	 * not give the environment key's address; `signerMissing` says which.
	 */
	signer: signerSnapshotSchema
		.extend({
			source: z.enum(["stored", "environment"]),
			/** Null for the environment's signer. */
			updatedAt: z.string().nullable(),
			/** Null for the environment's signer. */
			updatedBy: z.string().nullable(),
		})
		.nullable(),
	/**
	 * Why `signer` is null: the environment names no signer (`not-configured`), or KMS does not give the
	 * address of the key the environment names (`environment-key-unavailable`). Null when a signer is
	 * active.
	 */
	signerMissing: z
		.enum(["not-configured", "environment-key-unavailable"])
		.nullable(),
	/** Whether the active signer signs now (its signing probe). */
	health: z.enum(["ok", "unavailable"]),
	/** The active address's registration on each sponsoring chain. */
	chains: z.array(chainRegistrationSchema),
	/** Whether this wallet-api has a local key, and its address. */
	local: z.object({
		available: z.boolean(),
		address: z.string().nullable(),
	}),
	/**
	 * The signer the last switch replaced, and the time after which its address can be removed from the
	 * paymasters. Null when no switch replaced another address.
	 */
	previous: signerSnapshotSchema
		.extend({ switchedAt: z.string(), removableAfter: z.string() })
		.nullable(),
});
type SignerView = z.infer<typeof viewSchema>;

const checkSchema = z.object({
	kind: z.enum(["local", "hsm"]),
	keyRef: z.string().nullable(),
	/** The key's address; null when the key service did not give it. */
	address: z.string().nullable(),
	probe: z.object({
		passed: z.boolean(),
		/** Why the probe failed; null when it passed. */
		message: z.string().nullable(),
	}),
	chains: z.array(chainRegistrationSchema),
});

/** The chains that sponsor: each has a paymaster and a sponsorship service. */
const sponsoringChains = (registry: ChainRegistry) =>
	registry.all.filter(
		(
			chain,
		): chain is ChainServices & {
			paymaster: NonNullable<ChainServices["paymaster"]>;
		} => Boolean(chain.paymaster && chain.sponsorship),
	);

/** Each sponsoring chain's answer for `address`, read live; null for a chain that is down or fails. */
async function registrations(registry: ChainRegistry, address: Address | null) {
	return Promise.all(
		sponsoringChains(registry).map(async (chain) => {
			let registered: boolean | null = null;
			if (address && chain.status === "ready") {
				try {
					registered = await chain.paymaster.isSigner(address);
				} catch {
					registered = null;
				}
			}
			return {
				chain,
				view: {
					chainId: chain.chainId,
					name: chain.descriptor.name,
					paymaster: chain.paymaster.address,
					registered,
				},
			};
		}),
	);
}

export default async function platformSponsorshipSignerRoutes(
	instance: FastifyInstance,
	opts: {
		config: AppConfig;
		registry: ChainRegistry;
		store: SponsorshipSignerStore;
	},
) {
	const app = instance.withTypeProvider<ZodTypeProvider>();
	const { registry, store } = opts;
	app.addHook("onRequest", app.requirePlatformAdmin);

	const route = {
		config: {
			rateLimit: {
				max: opts.config.PLATFORM_RATE_LIMIT_PER_MINUTE,
				timeWindow: "1 minute",
				keyGenerator: (request: FastifyRequest) =>
					`platform-session:${request.platformAdmin?.sessionId ?? "none"}`,
			},
		},
	};
	const docs = { tags: ["platform"], security: [{ platformSession: [] }] };

	async function view(): Promise<SignerView> {
		const resolved = await store.active();
		const active = resolved.source === "none" ? undefined : resolved;
		const row = active?.source === "stored" ? active.row : undefined;
		const [health, chains, previous] = await Promise.all([
			store.health(),
			registrations(
				registry,
				active ? (active.snapshot.address as Address) : null,
			),
			active ? store.previous(active.snapshot.address) : undefined,
		]);
		return {
			environmentChoosesSigner: store.environmentChooses,
			version: row?.version ?? 0,
			signer: active
				? {
						...active.snapshot,
						source: active.source,
						updatedAt: row ? row.updatedAt.toISOString() : null,
						updatedBy: row ? row.updatedBy : null,
					}
				: null,
			signerMissing: resolved.source === "none" ? resolved.missing : null,
			health,
			chains: chains.map(({ view }) => view),
			local: {
				available: store.localAddress !== undefined,
				address: store.localAddress?.toLowerCase() ?? null,
			},
			previous: previous
				? {
						kind: previous.kind,
						keyRef: previous.keyRef,
						address: previous.address,
						switchedAt: previous.switchedAt.toISOString(),
						removableAfter: previous.removableAfter.toISOString(),
					}
				: null,
		};
	}

	/** The switch's checks on the key and the chains (design D5, rules 3 and 4). Stores nothing. */
	async function check(body: SwitchBody) {
		const probe = await store.probe(body);
		const chains = await registrations(registry, probe.address);
		return { probe, chains };
	}

	const noLocalKey = {
		error: "no-local-key",
		message:
			"this wallet-api has no local key, so it cannot sign with a local signer. Choose a KMS key",
	};

	/** In a TEE, the refusal of a check and of a switch, for every key. */
	const environmentChoosesSigner = {
		error: "environment-chooses-signer",
		message:
			"wallet-api runs in a TEE (GIANO_KEY_CUSTODY=tee), where the environment chooses the sponsorship signer, so a key cannot be checked or switched here: set SPONSORSHIP_SIGNER_KEY_REF and restart wallet-api",
	};

	app.get(
		"/v1/platform/sponsorship-signer",
		{
			...route,
			schema: {
				...docs,
				summary:
					"The active sponsorship signer, its health, its registration on each chain, and the previous signer",
				response: { 200: viewSchema, ...errors },
			},
		},
		async (_request, reply) => {
			const signer = await view();
			return reply.header("etag", `"${signer.version}"`).send(signer);
		},
	);

	app.post(
		"/v1/platform/sponsorship-signer/check",
		{
			...route,
			schema: {
				...docs,
				summary:
					"Run a switch's checks on a key: its address, the signing probe and its registration on each chain. Stores nothing",
				body: switchBody,
				response: { 200: checkSchema, ...errors },
			},
		},
		async (request, reply) => {
			// Before any call to KMS or a chain: a check only prepares a switch, and a TEE refuses every switch.
			if (store.environmentChooses)
				return reply.code(409).send(environmentChoosesSigner);
			if (request.body.kind === "local" && !store.localAddress)
				return reply.code(400).send(noLocalKey);
			const { probe, chains } = await check(request.body);
			return {
				kind: request.body.kind,
				keyRef: request.body.kind === "hsm" ? request.body.keyRef : null,
				address: probe.address?.toLowerCase() ?? null,
				probe: { passed: probe.passed, message: probe.message },
				chains: chains.map(({ view }) => view),
			};
		},
	);

	app.put(
		"/v1/platform/sponsorship-signer",
		{
			...route,
			schema: {
				...docs,
				summary:
					"Switch the sponsorship signer; requires If-Match with the current version",
				body: switchBody,
				response: {
					200: viewSchema.extend({
						/** Sponsoring chains that did not answer: sponsorship there waits for the signer-set check. */
						unconfirmedChains: z.array(z.number().int()),
					}),
					...errors,
					/** The first switch, while KMS does not give the address of the environment's key. */
					503: errorSchema,
				},
			},
		},
		async (request, reply) => {
			// 0. In a TEE the environment chooses the key: a switch could move it outside the TEE.
			if (store.environmentChooses)
				return reply.code(409).send(environmentChoosesSigner);
			// 1. The version.
			const version = ifMatchVersion(request);
			if (version === undefined)
				return reply.code(428).send({
					error: "precondition-required",
					message:
						"If-Match with the sponsorship signer's version is required (0 when none is stored)",
				});
			if (version === null)
				return reply.code(412).send({
					error: "version-mismatch",
					message:
						'If-Match must carry the sponsorship signer version, e.g. "3"',
				});
			// A stale version is refused before the key and chain checks; the transaction checks it again
			// for a switch that lands meanwhile.
			const current = (await store.read())?.version ?? 0;
			if (current !== version) {
				const mismatch = versionMismatch(current, version);
				return reply.code(mismatch.status).send({
					error: mismatch.code,
					message: mismatch.message,
					...mismatch.detail,
				});
			}
			// 2. The body; the schema refused an unknown field or a value that is not a key ARN.
			const { body } = request;
			if (body.kind === "local" && !store.localAddress)
				return reply.code(400).send(noLocalKey);
			// Each chain's check is numbered before its read, so a newer check of the new version that
			// answers before this switch records its own is not replaced by it (design D4).
			const reserved = new Map(
				registry.signerSet
					? sponsoringChains(registry).map((chain) => [
							chain.chainId,
							registry.signerSet?.reserve(chain) ?? 0,
						])
					: [],
			);
			// 3 and 4. The probe and the signer set, before the transaction: network calls hold no row lock.
			const { probe, chains } = await check(body);
			if (!probe.passed || !probe.address)
				return reply.code(422).send({
					error: "probe-failed",
					message: `the key did not pass the signing probe, so the signer was not switched: ${probe.message ?? "no address"}`,
				});
			const missing = chains.filter(({ view }) => view.registered === false);
			if (body.kind === "hsm" && missing.length > 0)
				return reply.code(422).send({
					error: "not-a-signer",
					message: `the key's address ${probe.address.toLowerCase()} is not a signer on ${missing
						.map(
							({ view }) =>
								`chain ${view.chainId} (paymaster ${view.paymaster})`,
						)
						.join(", ")}: add it in the Paymaster tab first`,
					address: probe.address.toLowerCase(),
					chains: missing.map(({ view }) => ({
						chainId: view.chainId,
						paymaster: view.paymaster,
					})),
				});
			// 5. The row and its history entry, in one transaction that checks the version again.
			const next: SignerSnapshot = {
				kind: body.kind,
				keyRef: body.kind === "hsm" ? body.keyRef : null,
				address: probe.address.toLowerCase(),
			};
			const admin = requirePlatformAdminOf(request);
			let written: Awaited<ReturnType<typeof store.write>>;
			try {
				written = await store.write(next, version, {
					actor: actorOf(admin),
					platformAdminSessionId: admin.sessionId,
				});
			} catch (error) {
				if (!(error instanceof SignerWriteError)) throw error;
				return reply
					.code(error.status)
					.send({ error: error.code, message: error.message, ...error.detail });
			}
			// This replica keeps its own check for the new version, so it sponsors at once (design D4).
			const active = await store.resolve();
			if (active.ok && active.rank === written.row.version)
				for (const { chain, view: registration } of chains) {
					const reservedCheck = reserved.get(chain.chainId);
					if (registration.registered !== null && reservedCheck !== undefined)
						registry.signerSet?.record(
							chain,
							active,
							registration.registered,
							reservedCheck,
						);
				}
			request.log.info(
				{
					actor: actorOf(admin),
					version: written.row.version,
					before: written.before?.address ?? null,
					after: next.address,
					signerKind: next.kind,
					keyRef: next.keyRef,
				},
				"sponsorship signer switched",
			);
			const signer = await view();
			return reply.header("etag", `"${signer.version}"`).send({
				...signer,
				unconfirmedChains: chains
					.filter(({ view }) => view.registered === null)
					.map(({ view }) => view.chainId),
			});
		},
	);

	app.get(
		"/v1/platform/sponsorship-signer/history",
		{
			...route,
			schema: {
				...docs,
				summary:
					"Every change of the sponsorship signer, newest first, 50 per page",
				querystring: z.object({ before: z.string().uuid().optional() }),
				response: {
					200: z.object({
						entries: z.array(
							z.object({
								id: z.string(),
								/** `update`: a platform admin's switch. */
								action: z.string(),
								actor: z.string(),
								platformAdminSessionId: z.string().nullable(),
								before: signerSnapshotSchema.nullable(),
								after: signerSnapshotSchema,
								createdAt: z.string(),
							}),
						),
						next: z.string().nullable(),
					}),
					...errors,
				},
			},
		},
		async (request, reply) => {
			const page = await store.history(request.query.before, HISTORY_PAGE_SIZE);
			if (!page)
				return reply.code(400).send({
					error: "unknown-cursor",
					message:
						"before is not a sponsorship signer history entry: start again without it",
				});
			return {
				next: page.next,
				entries: page.entries.map((entry) => ({
					id: entry.id,
					action: entry.action,
					actor: entry.actor,
					platformAdminSessionId: entry.platformAdminSessionId,
					before: (entry.before as SignerSnapshot | null) ?? null,
					after: entry.after as SignerSnapshot,
					createdAt: entry.createdAt.toISOString(),
				})),
			};
		},
	);
}
