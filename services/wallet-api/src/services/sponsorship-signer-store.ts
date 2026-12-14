import { and, desc, eq, isNotNull, sql } from "drizzle-orm";
import { type Address, getAddress, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { SPONSORSHIP_VALIDITY_SECONDS_MAX } from "../config.js";
import type { Db } from "../db/index.js";
import { sponsorshipSigner, sponsorshipSignerHistory } from "../db/schema.js";
import {
	createHsmSponsorshipSigner,
	createLocalSponsorshipSigner,
	type HsmSignerAdapter,
	type SignerResolution,
	type SignerSource,
	type SponsorshipSigner,
} from "./sponsorship-signer.js";

/**
 * The active sponsorship signer, stored in the database (openspec hsm-signing-keys, design D3).
 *
 * One row holds the kind (`local` or `hsm`), the KMS key ARN for `hsm`, and the address. It is seeded
 * from `SPONSORSHIP_SIGNER_KIND` and `SPONSORSHIP_SIGNER_KEY_REF` at boot when there is none. After
 * that, in an environment with an admin app, the row decides: each sponsorship request reads it once,
 * and a platform admin switches it (routes/platform-sponsorship-signer.ts). Every replica uses a switch
 * from its next request. In an environment with no admin app (`environmentChoosesSigner` in
 * src/environments.ts), each replica signs with the signer its environment names, and the row only
 * records it.
 *
 * No private key is stored: a `local` row signs with the private key from this process's environment,
 * and only when that key has the stored address.
 */

/** A signer as the history and the platform API record it. */
export type SignerSnapshot = {
	kind: "local" | "hsm";
	/** The KMS key ARN; null for `local`. */
	keyRef: string | null;
	/** Lower case. */
	address: string;
};

export type StoredSigner = typeof sponsorshipSigner.$inferSelect;

/** What the environment names: `SPONSORSHIP_SIGNER_KIND` and `SPONSORSHIP_SIGNER_KEY_REF`. */
export type EnvironmentSigner =
	| { kind: "local"; privateKey: Hex }
	| { kind: "hsm"; keyRef?: string };

export const SIGNER_SEED_ACTOR = "system:seed";
export const SIGNER_ENVIRONMENT_ACTOR = "system:environment";

/** Added to a switch time, with the validity limit, before the previous signer can be removed. */
export const REMOVAL_MARGIN_SECONDS = 60;

/** A refused write, with the HTTP status and code the platform API answers with. */
export class SignerWriteError extends Error {
	constructor(
		readonly status: 412,
		readonly code: "version-mismatch",
		message: string,
		readonly detail: Record<string, unknown> = {},
	) {
		super(message);
		this.name = "SignerWriteError";
	}
}

type Logger = {
	info: (obj: object, msg: string) => void;
	warn: (obj: object, msg: string) => void;
	error: (obj: object, msg: string) => void;
};

export const snapshotOf = (row: SignerSnapshot): SignerSnapshot => ({
	kind: row.kind,
	keyRef: row.keyRef,
	address: row.address,
});

const sameSigner = (a: SignerSnapshot, b: SignerSnapshot) =>
	a.kind === b.kind && a.keyRef === b.keyRef && a.address === b.address;

/** An error's message, short enough for a platform API answer. */
const messageOf = (error: unknown) =>
	(error instanceof Error ? error.message : String(error)).slice(0, 300);

export type SponsorshipSignerStoreOptions = {
	db: Db;
	/** The signer the environment names. */
	environment: EnvironmentSigner;
	/** The environment chooses the signer, and the row only records it (design D3). */
	environmentChooses: boolean;
	/** Builds the adapter for a KMS key ARN. Called once for each key ARN; the adapter is kept. */
	adapterFor: (keyRef: string) => HsmSignerAdapter;
	log: Logger;
};

export function createSponsorshipSignerStore({
	db,
	environment,
	environmentChooses,
	adapterFor,
	log,
}: SponsorshipSignerStoreOptions) {
	// The local key, when the environment has one. Its address is the only part ever logged or stored.
	const local =
		environment.kind === "local"
			? {
					signer: createLocalSponsorshipSigner(
						environment.privateKey,
						"local-dev",
					),
					address: privateKeyToAccount(environment.privateKey).address,
				}
			: undefined;

	// One adapter for each key ARN, for the life of the process: it keeps the key's address and its
	// probe result, so a switch back to an earlier key reuses them.
	const hsm = new Map<
		string,
		{ adapter: HsmSignerAdapter; signer: SponsorshipSigner }
	>();
	const hsmFor = (keyRef: string) => {
		let entry = hsm.get(keyRef);
		if (!entry) {
			const adapter = adapterFor(keyRef);
			entry = { adapter, signer: createHsmSponsorshipSigner(adapter) };
			hsm.set(keyRef, entry);
		}
		return entry;
	};

	// A refusal's cause is logged once for each row version, not on every request.
	const logged = new Set<string>();
	const errorOnce = (key: string, obj: object, msg: string) => {
		if (logged.has(key)) return;
		logged.add(key);
		log.error(obj, msg);
	};

	async function read(): Promise<StoredSigner | undefined> {
		const [row] = await db
			.select()
			.from(sponsorshipSigner)
			.where(eq(sponsorshipSigner.id, 1));
		return row;
	}

	/** The environment's signer; reads the key's address from KMS for `hsm`, and throws when KMS fails. */
	async function environmentSnapshot(): Promise<SignerSnapshot | undefined> {
		if (local)
			return {
				kind: "local",
				keyRef: null,
				address: local.address.toLowerCase(),
			};
		if (environment.kind === "hsm" && environment.keyRef) {
			const address = await hsmFor(environment.keyRef).adapter.getAddress();
			return {
				kind: "hsm",
				keyRef: environment.keyRef,
				address: address.toLowerCase(),
			};
		}
		return undefined;
	}

	/** Where the environment chooses: this replica's own signer, kept by its address. */
	async function resolveEnvironment(): Promise<SignerResolution> {
		if (local)
			return {
				ok: true,
				kind: "local",
				signer: local.signer,
				address: local.address,
				setKey: `address:${local.address.toLowerCase()}`,
				rank: 0,
			};
		if (environment.kind === "hsm" && environment.keyRef) {
			const { adapter, signer } = hsmFor(environment.keyRef);
			try {
				const address = await adapter.getAddress();
				return {
					ok: true,
					kind: "hsm",
					signer,
					address,
					setKey: `address:${address.toLowerCase()}`,
					rank: 0,
				};
			} catch {
				return { ok: false, reason: "key-unavailable" };
			}
		}
		return { ok: false, reason: "not-configured" };
	}

	/** Elsewhere: the stored signer, read once for each request. */
	async function resolveStored(): Promise<SignerResolution> {
		const row = await read();
		if (!row) return { ok: false, reason: "not-configured" };
		const identity = {
			address: getAddress(row.address),
			setKey: `version:${row.version}`,
			rank: row.version,
		};
		if (row.kind === "local") {
			if (!local) {
				errorOnce(
					`no-local-key:${row.version}`,
					{ storedAddress: row.address },
					"ALERT: the stored sponsorship signer is local, but this wallet-api has no local key: sponsorship is refused. Switch the signer in the console (Sponsorship signer)",
				);
				return { ok: false, reason: "no-local-key" };
			}
			if (local.address.toLowerCase() !== row.address) {
				errorOnce(
					`local-mismatch:${row.version}`,
					{ storedAddress: row.address, localAddress: local.address },
					"ALERT: the local key's address differs from the stored sponsorship signer's address: sponsorship is refused. Switch the signer in the console (Sponsorship signer)",
				);
				return { ok: false, reason: "address-mismatch" };
			}
			return { ok: true, kind: "local", signer: local.signer, ...identity };
		}
		const { adapter, signer } = hsmFor(row.keyRef ?? "");
		let address: Address;
		try {
			address = await adapter.getAddress();
		} catch {
			// A key-service outage: the health check and the refusal report it.
			return { ok: false, reason: "key-unavailable" };
		}
		if (address.toLowerCase() !== row.address) {
			errorOnce(
				`hsm-mismatch:${row.version}`,
				{ keyRef: row.keyRef, storedAddress: row.address, keyAddress: address },
				"ALERT: the stored sponsorship signer's KMS key has another address than the stored one: sponsorship is refused. Switch the signer in the console (Sponsorship signer)",
			);
			return { ok: false, reason: "address-mismatch" };
		}
		return { ok: true, kind: "hsm", signer, ...identity };
	}

	const resolve: SignerSource = environmentChooses
		? resolveEnvironment
		: resolveStored;

	/** Logs a warning when the environment names another signer than the stored one, which then has no effect. */
	function warnIfEnvironmentDiffers(row: StoredSigner) {
		const named =
			environment.kind === "local"
				? { kind: "local", address: local?.address.toLowerCase() }
				: { kind: "hsm", keyRef: environment.keyRef };
		const differs =
			environment.kind === "local"
				? row.kind !== "local" || row.address !== named.address
				: environment.keyRef !== undefined &&
					(row.kind !== "hsm" || row.keyRef !== environment.keyRef);
		if (!differs) return;
		log.warn(
			{
				environment: named,
				stored: snapshotOf(row),
			},
			"SPONSORSHIP_SIGNER_KIND and SPONSORSHIP_SIGNER_KEY_REF name another signer than the stored one, and have no effect: the stored signer signs. Switch it in the console (Sponsorship signer)",
		);
	}

	let seedPending = false;

	/** Where the environment chooses: writes the row from the environment when it names another signer. */
	async function recordEnvironment(snapshot: SignerSnapshot) {
		const outcome = await db.transaction(async (tx) => {
			const [current] = await tx
				.select()
				.from(sponsorshipSigner)
				.where(eq(sponsorshipSigner.id, 1))
				.for("update");
			if (!current) {
				const [inserted] = await tx
					.insert(sponsorshipSigner)
					.values({ id: 1, ...snapshot, updatedBy: SIGNER_SEED_ACTOR })
					// With no row, FOR UPDATE locked nothing: another replica may have inserted it since.
					.onConflictDoNothing()
					.returning({ id: sponsorshipSigner.id });
				if (!inserted) return "unchanged" as const;
				await tx.insert(sponsorshipSignerHistory).values({
					action: "seed",
					actor: SIGNER_SEED_ACTOR,
					after: snapshot,
				});
				return "seeded" as const;
			}
			if (sameSigner(current, snapshot)) return "unchanged" as const;
			await tx
				.update(sponsorshipSigner)
				.set({
					...snapshot,
					version: current.version + 1,
					updatedAt: new Date(),
					updatedBy: SIGNER_ENVIRONMENT_ACTOR,
				})
				.where(eq(sponsorshipSigner.id, 1));
			await tx.insert(sponsorshipSignerHistory).values({
				action: "environment",
				actor: SIGNER_ENVIRONMENT_ACTOR,
				before: snapshotOf(current),
				after: snapshot,
			});
			return "recorded" as const;
		});
		if (outcome === "seeded")
			log.info(
				{
					signerKind: snapshot.kind,
					keyRef: snapshot.keyRef,
					address: snapshot.address,
				},
				"stored the sponsorship signer from the environment",
			);
		else if (outcome === "recorded")
			log.info(
				{
					signerKind: snapshot.kind,
					keyRef: snapshot.keyRef,
					address: snapshot.address,
				},
				"recorded the environment's sponsorship signer: this environment chooses the signer",
			);
	}

	/**
	 * Seeds the row at boot (design D3). With an admin app: inserts the environment's signer when no row
	 * exists, with a `seed` history entry; safe on concurrent replicas, because an existing row is never
	 * touched. With no admin app: records the environment's signer when it differs from the row. When KMS
	 * does not answer, nothing is written, and {@link seedIfPending} tries again. A database error
	 * propagates.
	 */
	async function seed(): Promise<void> {
		if (!environmentChooses) {
			const row = await read();
			if (row) {
				seedPending = false;
				warnIfEnvironmentDiffers(row);
				return;
			}
		}
		let snapshot: SignerSnapshot | undefined;
		try {
			snapshot = await environmentSnapshot();
		} catch (error) {
			seedPending = true;
			log.warn(
				{
					err: error,
					keyRef: environment.kind === "hsm" ? environment.keyRef : undefined,
				},
				"the sponsorship signer is not stored yet: KMS did not give the key's address. wallet-api tries again on each background pass, and sponsorship is unavailable until then",
			);
			return;
		}
		seedPending = false;
		if (!snapshot) {
			if (!(await read()))
				log.warn(
					{},
					"no sponsorship signer is stored, and SPONSORSHIP_SIGNER_KEY_REF names none: sponsorship is refused until a platform admin sets a key in the console (Sponsorship signer)",
				);
			return;
		}
		if (environmentChooses) return recordEnvironment(snapshot);
		const inserted = await db.transaction(async (tx) => {
			const [row] = await tx
				.insert(sponsorshipSigner)
				.values({ id: 1, ...snapshot, updatedBy: SIGNER_SEED_ACTOR })
				.onConflictDoNothing()
				.returning({ id: sponsorshipSigner.id });
			if (!row) return false;
			await tx.insert(sponsorshipSignerHistory).values({
				action: "seed",
				actor: SIGNER_SEED_ACTOR,
				after: snapshot,
			});
			return true;
		});
		if (inserted) {
			log.info(
				{
					signerKind: snapshot.kind,
					keyRef: snapshot.keyRef,
					address: snapshot.address,
				},
				"seeded the stored sponsorship signer from the environment",
			);
			return;
		}
		// Another replica seeded it first.
		const row = await read();
		if (row) warnIfEnvironmentDiffers(row);
	}

	return {
		/** Whether the environment chooses the signer (design D3). */
		environmentChooses,
		/** The signer for one request; see {@link SignerSource}. */
		resolve,
		/** The active signer's health: its signing probe, or "unavailable" when no signer can sign. */
		async health(): Promise<"ok" | "unavailable"> {
			const resolution = await resolve();
			return resolution.ok ? resolution.signer.health() : "unavailable";
		},
		seed,
		/** Runs the seed again when KMS did not answer before; the background prober calls it. */
		async seedIfPending() {
			if (seedPending) await seed();
		},
		get seedPending() {
			return seedPending;
		},
		/** The stored row, read by primary key. */
		read,
		/** The local key's address, when this wallet-api has a local key. */
		localAddress: local?.address,

		/**
		 * The checks a switch runs on the key before anything else (design D5, rule 3): its address, and
		 * for `hsm` the signing probe. Stores nothing.
		 */
		async probe(
			choice: { kind: "hsm"; keyRef: string } | { kind: "local" },
		): Promise<{
			address: Address | null;
			passed: boolean;
			message: string | null;
		}> {
			if (choice.kind === "local")
				return local
					? { address: local.address, passed: true, message: null }
					: {
							address: null,
							passed: false,
							message: "this wallet-api has no local key",
						};
			const { adapter } = hsmFor(choice.keyRef);
			let address: Address;
			try {
				address = await adapter.getAddress();
			} catch (error) {
				return {
					address: null,
					passed: false,
					message: `KMS did not give the key's address: ${messageOf(error)}`,
				};
			}
			try {
				if (adapter.ping) await adapter.ping();
				else await adapter.signDigest(`0x${"00".repeat(32)}`);
			} catch (error) {
				return {
					address,
					passed: false,
					message: `the key did not sign the probe: ${messageOf(error)}`,
				};
			}
			return { address, passed: true, message: null };
		},

		/**
		 * Replaces the row with `next`, guarded by its version, and adds an `update` history entry, in one
		 * transaction (design D5, rule 5). Throws a {@link SignerWriteError} for another version.
		 */
		async write(
			next: SignerSnapshot,
			expectedVersion: number,
			actor: { actor: string; platformAdminSessionId: string },
		): Promise<{ row: StoredSigner; before: SignerSnapshot | null }> {
			return db.transaction(async (tx) => {
				const [current] = await tx
					.select()
					.from(sponsorshipSigner)
					.where(eq(sponsorshipSigner.id, 1))
					.for("update");
				const mismatch = (version: number) =>
					new SignerWriteError(
						412,
						"version-mismatch",
						`the sponsorship signer is at version ${version}, not ${expectedVersion}: someone else changed it. Reload and try again`,
						{ version },
					);
				const currentVersion = current?.version ?? 0;
				if (currentVersion !== expectedVersion) throw mismatch(currentVersion);
				const [written] = current
					? await tx
							.update(sponsorshipSigner)
							.set({
								...next,
								version: currentVersion + 1,
								updatedAt: new Date(),
								updatedBy: actor.actor,
							})
							.where(eq(sponsorshipSigner.id, 1))
							.returning()
					: await tx
							.insert(sponsorshipSigner)
							.values({ id: 1, ...next, updatedBy: actor.actor })
							// With no row, FOR UPDATE locked nothing: a replica's seed may have inserted it since.
							.onConflictDoNothing()
							.returning();
				if (!written) {
					const [winner] = await tx
						.select({ version: sponsorshipSigner.version })
						.from(sponsorshipSigner)
						.where(eq(sponsorshipSigner.id, 1));
					throw mismatch(winner?.version ?? 0);
				}
				const before = current ? snapshotOf(current) : null;
				await tx.insert(sponsorshipSignerHistory).values({
					action: "update",
					actor: actor.actor,
					platformAdminSessionId: actor.platformAdminSessionId,
					before,
					after: snapshotOf(written),
				});
				return { row: written, before };
			});
		},

		/**
		 * The changes, newest first, `limit` per page; `before` is the last entry's id. Returns null when
		 * `before` is not an entry: an empty page would read as the end.
		 */
		async history(before: string | undefined, limit: number) {
			if (before) {
				const [anchor] = await db
					.select({ id: sponsorshipSignerHistory.id })
					.from(sponsorshipSignerHistory)
					.where(eq(sponsorshipSignerHistory.id, before));
				if (!anchor) return null;
			}
			// A (created_at, id) cursor compared in SQL, as the relay policy history does.
			const cursor = before
				? sql`(${sponsorshipSignerHistory.createdAt}, ${sponsorshipSignerHistory.id}) < (SELECT created_at, id FROM sponsorship_signer_history WHERE id = ${before})`
				: undefined;
			const entries = await db
				.select()
				.from(sponsorshipSignerHistory)
				.where(cursor)
				.orderBy(
					desc(sponsorshipSignerHistory.createdAt),
					desc(sponsorshipSignerHistory.id),
				)
				.limit(limit + 1);
			return {
				entries: entries.slice(0, limit),
				next: entries.length > limit ? (entries[limit - 1]?.id ?? null) : null,
			};
		},

		/**
		 * The signer that the last switch replaced (design D5, "Previous signer"): the newest history entry
		 * whose `before` address differs from the active address, so the active address is never given.
		 * `removableAfter` adds the largest allowed SPONSORSHIP_VALIDITY_SECONDS and a minute to its time,
		 * whatever value the replicas use now.
		 */
		async previous(activeAddress: string) {
			const [entry] = await db
				.select()
				.from(sponsorshipSignerHistory)
				.where(
					and(
						isNotNull(sponsorshipSignerHistory.before),
						sql`lower(${sponsorshipSignerHistory.before} ->> 'address') <> ${activeAddress.toLowerCase()}`,
					),
				)
				.orderBy(
					desc(sponsorshipSignerHistory.createdAt),
					desc(sponsorshipSignerHistory.id),
				)
				.limit(1);
			if (!entry) return undefined;
			const before = entry.before as SignerSnapshot;
			return {
				kind: before.kind,
				keyRef: before.keyRef ?? null,
				address: before.address,
				switchedAt: entry.createdAt,
				removableAfter: new Date(
					entry.createdAt.getTime() +
						(SPONSORSHIP_VALIDITY_SECONDS_MAX + REMOVAL_MARGIN_SECONDS) * 1000,
				),
			};
		},
	};
}

export type SponsorshipSignerStore = ReturnType<
	typeof createSponsorshipSignerStore
>;
