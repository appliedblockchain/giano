import { and, desc, eq, isNotNull, sql } from "drizzle-orm";
import { type Address, getAddress } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { SPONSORSHIP_VALIDITY_SECONDS_MAX } from "../config.js";
import type { Db } from "../db/index.js";
import { sponsorshipSigner, sponsorshipSignerHistory } from "../db/schema.js";
import { ApiError } from "../errors.js";
import type { EnvironmentSigner } from "./signer-key-ref.js";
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
 * One row holds the kind (`local` or `hsm`), the KMS key ARN for `hsm`, and the address. Only a
 * platform admin's switch writes it (routes/platform-sponsorship-signer.ts); nothing is written at boot.
 * Each sponsorship request takes the row when one exists, otherwise the signer that
 * `SPONSORSHIP_SIGNER_KEY_REF` names, otherwise none. Every replica uses a switch from its next request.
 * In a TEE (`GIANO_KEY_CUSTODY=tee`), each replica signs with the signer its environment names, and the row is never used or written (openspec sponsorship-signer-self-hosted,
 * design D1).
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

/** Why no signer is active: the environment names none, or KMS does not give its key's address. */
export type SignerMissing = "not-configured" | "environment-key-unavailable";

/**
 * Added to a switch time, with the validity limit, before the previous signer can be removed. It covers
 * the switch transaction's length (the switch time is `now()` at its start, on the database's clock) and
 * the clock difference between the replicas, which count `validUntil`, and the database (design D5).
 */
export const REMOVAL_MARGIN_SECONDS = 60;

/** A refused write, with the HTTP status and code the platform API answers with. */
export class SignerWriteError extends ApiError {
	declare readonly statusCode: 412 | 503;
	declare readonly code: "version-mismatch" | "environment-signer-unavailable";

	constructor(
		status: 412 | 503,
		code: "version-mismatch" | "environment-signer-unavailable",
		message: string,
		detail: Record<string, unknown> = {},
	) {
		super(status, code, message, detail);
		this.name = "SignerWriteError";
	}

	override get status(): 412 | 503 {
		return this.statusCode;
	}
}

/** The refusal of a switch that names another version than the stored one. */
export const versionMismatch = (version: number, expectedVersion: number) =>
	new SignerWriteError(
		412,
		"version-mismatch",
		`the sponsorship signer is at version ${version}, not ${expectedVersion}: someone else changed it. Reload and try again`,
		{ version },
	);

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

/** An error's message, short enough for a platform API answer. */
const messageOf = (error: unknown) =>
	(error instanceof Error ? error.message : String(error)).slice(0, 300);

/**
 * How to recover when a stored local signer has no matching key in the environment: the end of each such
 * message, after "set the stored signer's local key". A production deployment outside a TEE does not
 * start with a local key (config.ts), so there only a switch to a KMS key helps.
 */
const RESTART_OR_SWITCH =
	"restart wallet-api, or switch the signer in the console (Sponsorship signer). A production deployment outside a TEE does not start with a local key: there, switch to a KMS key";

export type SponsorshipSignerStoreOptions = {
	db: Db;
	/** The signer the environment names; undefined when it names none. */
	environment: EnvironmentSigner | undefined;
	/** The environment chooses the signer, and the row is not used: true in a TEE only. */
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
		environment?.kind === "local"
			? {
					signer: createLocalSponsorshipSigner(
						environment.privateKey,
						"local-dev",
					),
					address: privateKeyToAccount(environment.privateKey).address,
				}
			: undefined;

	// One adapter for each key ARN that is stored or that the environment names, for the life of the
	// process: it keeps the key's address and its probe result, so a switch back to an earlier key reuses
	// them. `probe()` keeps no adapter, so a mistyped or refused key ARN holds no KMS client. Building an
	// adapter throws when the value is not a key ARN.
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
		if (environment?.kind === "hsm") {
			const address = await hsmFor(environment.keyRef).adapter.getAddress();
			return {
				kind: "hsm",
				keyRef: environment.keyRef,
				address: address.toLowerCase(),
			};
		}
		return undefined;
	}

	/** The environment's signer, kept by its address: where the environment chooses, or with no row. */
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
		if (environment?.kind === "hsm") {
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

	/**
	 * Elsewhere: the stored signer, read once for each request, or with no row the environment's. Never
	 * throws: a failed read of the row (a database failover, a pool timeout) makes the signer unavailable
	 * for this request, so a request is refused with `temporarily-unavailable`, `/readyz` answers 503, and
	 * the signer-set check keeps its values. A stored `key_ref` that is not a key ARN does the same, and
	 * logs an alert once for the row version.
	 */
	async function resolveStored(): Promise<SignerResolution> {
		let row: StoredSigner | undefined;
		try {
			row = await read();
		} catch (error) {
			log.warn(
				{ error: messageOf(error) },
				"the stored sponsorship signer could not be read: the signer is unavailable until the database answers",
			);
			return { ok: false, reason: "store-unavailable" };
		}
		if (!row) return resolveEnvironment();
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
					`ALERT: the stored sponsorship signer is local, but this wallet-api has no local key: sponsorship is refused. Set the stored signer's local key in SPONSORSHIP_SIGNER_KEY_REF and ${RESTART_OR_SWITCH}`,
				);
				return { ok: false, reason: "no-local-key" };
			}
			if (local.address.toLowerCase() !== row.address) {
				errorOnce(
					`local-mismatch:${row.version}`,
					{ storedAddress: row.address, localAddress: local.address },
					"ALERT: the local key's address differs from the stored sponsorship signer's address: sponsorship is refused. Set the stored signer's local key in SPONSORSHIP_SIGNER_KEY_REF and restart wallet-api, or switch the signer in the console (Sponsorship signer)",
				);
				return { ok: false, reason: "address-mismatch" };
			}
			return { ok: true, kind: "local", signer: local.signer, ...identity };
		}
		// The table only requires key_ref to be set: a row edited by hand may hold a value that is not a
		// key ARN, and building its adapter throws. Refuse, and keep the view and the switch working.
		let key: ReturnType<typeof hsmFor>;
		try {
			key = hsmFor(row.keyRef ?? "");
		} catch (error) {
			errorOnce(
				`invalid-key-ref:${row.version}`,
				{ keyRef: row.keyRef, error: messageOf(error) },
				"ALERT: the stored sponsorship signer's key_ref is not a KMS key ARN: sponsorship is refused. Switch the signer in the console (Sponsorship signer)",
			);
			return { ok: false, reason: "key-unavailable" };
		}
		const { adapter, signer } = key;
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

	/**
	 * Logs a warning when the environment names another signer than the stored one: which of the two signs,
	 * and which has no effect. A stored local signer takes its key from the environment, so outside a TEE
	 * neither signs then: `resolveStored` refuses until the key is restored or the signer is switched. The
	 * same holds when the environment names no key.
	 */
	function warnIfEnvironmentDiffers(row: StoredSigner) {
		if (!environment) {
			if (row.kind === "local")
				log.warn(
					{ stored: snapshotOf(row) },
					`the stored sponsorship signer is a local key, and SPONSORSHIP_SIGNER_KEY_REF names no key: sponsorship is refused. Set the stored signer's local key there again and ${RESTART_OR_SWITCH}`,
				);
			return;
		}
		const named =
			environment.kind === "local"
				? { kind: "local", address: local?.address.toLowerCase() }
				: { kind: "hsm", keyRef: environment.keyRef };
		const differs =
			environment.kind === "local"
				? row.kind !== "local" || row.address !== named.address
				: row.kind !== "hsm" || row.keyRef !== environment.keyRef;
		if (!differs) return;
		log.warn(
			{
				environment: named,
				stored: snapshotOf(row),
			},
			environmentChooses
				? "a sponsorship signer is stored, but in a TEE (GIANO_KEY_CUSTODY=tee) it is not used: the signer from SPONSORSHIP_SIGNER_KEY_REF signs. Its address must be a signer on every paymaster"
				: row.kind === "local"
					? `the stored sponsorship signer is a local key, and SPONSORSHIP_SIGNER_KEY_REF names another key: sponsorship is refused. Set the stored signer's local key there again and ${RESTART_OR_SWITCH}`
					: "SPONSORSHIP_SIGNER_KEY_REF names another signer than the stored one, and has no effect: the stored signer signs. Switch it in the console (Sponsorship signer)",
		);
	}

	/**
	 * Logs at boot what signs, and writes nothing (design D3). A warning when the environment names another
	 * signer than the stored one: in a TEE the stored one has no effect, elsewhere the environment's, or
	 * with a stored local signer sponsorship is refused. With no row, which signer signs; in a TEE nothing
	 * then, because the signer-set check logs the signer. Reads no key service. A database error propagates.
	 */
	async function logAtBoot(): Promise<void> {
		const row = await read();
		if (row) {
			warnIfEnvironmentDiffers(row);
			return;
		}
		if (environmentChooses) return;
		if (!environment)
			log.warn(
				{},
				"no sponsorship signer is stored, and SPONSORSHIP_SIGNER_KEY_REF names none: sponsorship is refused until a platform admin sets a key in the console (Sponsorship signer), or the environment names one and wallet-api restarts",
			);
		else
			log.info(
				{
					signerKind: environment.kind,
					keyRef: environment.kind === "hsm" ? environment.keyRef : undefined,
					address: local?.address.toLowerCase(),
				},
				"no sponsorship signer is stored: the signer from SPONSORSHIP_SIGNER_KEY_REF signs until a platform admin switches it",
			);
	}

	/**
	 * The active signer as the platform view shows it: the row, or with no row (and always where the
	 * environment chooses) the environment's signer. With neither, `none` says why: the environment names
	 * no signer (`not-configured`), or KMS does not give the environment key's address
	 * (`environment-key-unavailable`).
	 */
	async function active(): Promise<
		| { source: "stored"; row: StoredSigner; snapshot: SignerSnapshot }
		| { source: "environment"; snapshot: SignerSnapshot }
		| { source: "none"; missing: SignerMissing }
	> {
		const row = environmentChooses ? undefined : await read();
		if (row) return { source: "stored", row, snapshot: snapshotOf(row) };
		let snapshot: SignerSnapshot | undefined;
		try {
			snapshot = await environmentSnapshot();
		} catch {
			return { source: "none", missing: "environment-key-unavailable" };
		}
		return snapshot
			? { source: "environment", snapshot }
			: { source: "none", missing: "not-configured" };
	}

	return {
		/** Whether the environment chooses the signer: true in a TEE only. */
		environmentChooses,
		/** The signer for one request; see {@link SignerSource}. */
		resolve,
		/** The active signer's health: its signing probe, or "unavailable" when no signer can sign. */
		async health(): Promise<"ok" | "unavailable"> {
			const resolution = await resolve();
			return resolution.ok ? resolution.signer.health() : "unavailable";
		},
		logAtBoot,
		active,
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
			// Reuse a kept adapter, but keep none for a key that is only checked.
			let adapter: HsmSignerAdapter;
			try {
				adapter = hsm.get(choice.keyRef)?.adapter ?? adapterFor(choice.keyRef);
			} catch (error) {
				return {
					address: null,
					passed: false,
					message: `the key ARN is not valid: ${messageOf(error)}`,
				};
			}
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
		 * transaction (design D5, rule 5). The first switch inserts the row, and its entry's `before` is the
		 * environment's signer, which signed until then, or null when the environment names none. Throws a
		 * {@link SignerWriteError} for another version, and on the first switch when KMS does not give the
		 * address of the environment's key: the history must not lose the key that signed until then.
		 */
		async write(
			next: SignerSnapshot,
			expectedVersion: number,
			actor: { actor: string; platformAdminSessionId: string },
		): Promise<{ row: StoredSigner; before: SignerSnapshot | null }> {
			// Read before the transaction: a KMS call holds no row lock. Used only when no row exists.
			let fromEnvironment: SignerSnapshot | undefined;
			if (expectedVersion === 0) {
				try {
					fromEnvironment = await environmentSnapshot();
				} catch (error) {
					log.warn(
						{ error: messageOf(error) },
						"the first sponsorship signer switch was refused: KMS did not give the address of the environment's key",
					);
					throw new SignerWriteError(
						503,
						"environment-signer-unavailable",
						"KMS did not give the address of the environment's key (SPONSORSHIP_SIGNER_KEY_REF), which signs until the first switch, so the switch was not stored. Try again",
					);
				}
			}
			return db.transaction(async (tx) => {
				const [current] = await tx
					.select()
					.from(sponsorshipSigner)
					.where(eq(sponsorshipSigner.id, 1))
					.for("update");
				const mismatch = (version: number) =>
					versionMismatch(version, expectedVersion);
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
							// With no row, FOR UPDATE locked nothing: another switch may have inserted it since.
							.onConflictDoNothing()
							.returning();
				if (!written) {
					const [winner] = await tx
						.select({ version: sponsorshipSigner.version })
						.from(sponsorshipSigner)
						.where(eq(sponsorshipSigner.id, 1));
					throw mismatch(winner?.version ?? 0);
				}
				const before = current
					? snapshotOf(current)
					: (fromEnvironment ?? null);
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
