import {
	PostgreSqlContainer,
	type StartedPostgreSqlContainer,
} from "@testcontainers/postgresql";
import { eq } from "drizzle-orm";
import type { Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";
import { createDb, type Db } from "../src/db/index.js";
import {
	platformAdminSessions,
	sponsorshipSigner,
	sponsorshipSignerHistory,
} from "../src/db/schema.js";
import { runMigrations } from "../src/migrate.js";
import { createKmsSignerAdapter } from "../src/services/kms-signer-adapter.js";
import type { EnvironmentSigner } from "../src/services/signer-key-ref.js";
import {
	createSponsorshipSignerStore,
	SignerWriteError,
} from "../src/services/sponsorship-signer-store.js";
import {
	type FakeKmsOptions,
	fakeKms,
	KEY,
	KEY_ARN,
	OTHER_KEY,
} from "./fake-kms.js";
import { stopPostgres } from "./postgres.js";

/**
 * The stored sponsorship signer (openspec hsm-signing-keys, design D3, spec sponsorship-signer): the
 * stored signer first, then the environment's, with nothing written at boot; a TEE, where the
 * environment chooses; the signer each request resolves; and the previous signer the platform view gives.
 * Over a real database, with a fake KMS.
 */

const OTHER_ARN =
	"arn:aws:kms:eu-west-2:111122223333:key/0000aaaa-12ab-34cd-56ef-1234567890ab";
const LOCAL_KEY =
	"0x0000000000000000000000000000000000000000000000000000000000005160" as Hex;
const SECOND_LOCAL_KEY =
	"0x0000000000000000000000000000000000000000000000000000000000005161" as Hex;
const address = (key: Hex) => privateKeyToAccount(key).address.toLowerCase();

type Logged = { level: "info" | "warn" | "error"; obj: object; msg: string };

function fakeLog() {
	const lines: Logged[] = [];
	const at =
		(level: Logged["level"]) =>
		(obj: object, msg: string): void => {
			lines.push({ level, obj, msg });
		};
	return {
		lines,
		log: { info: at("info"), warn: at("warn"), error: at("error") },
	};
}

describe("the stored sponsorship signer", () => {
	let container: StartedPostgreSqlContainer;
	let db: Db;
	let pool: { end: () => Promise<void> };
	let sessionId: string;
	/** What the fake KMS does for each key ARN; KEY_ARN holds KEY, OTHER_ARN holds OTHER_KEY. */
	const kms: Record<string, FakeKmsOptions> = {};

	beforeAll(async () => {
		container = await new PostgreSqlContainer("postgres:17-alpine").start();
		await runMigrations(container.getConnectionUri());
		({ db, pool } = createDb(container.getConnectionUri()));
		const [session] = await db
			.insert(platformAdminSessions)
			.values({
				tokenHash: "hash",
				adminId: "admin-test",
				address: "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
				chainId: 31337,
				expiresAt: new Date(Date.now() + 3_600_000),
			})
			.returning({ id: platformAdminSessions.id });
		sessionId = session?.id ?? "";
	}, 120_000);

	afterAll(async () => {
		await pool?.end();
		if (container) await stopPostgres(container);
	});

	beforeEach(async () => {
		await db.delete(sponsorshipSignerHistory);
		await db.delete(sponsorshipSigner);
		kms[KEY_ARN] = { key: KEY };
		kms[OTHER_ARN] = { key: OTHER_KEY };
	});

	/** One replica's store, with its environment's signer. */
	function store(
		environment: EnvironmentSigner | undefined,
		options: { environmentChooses?: boolean } = {},
	) {
		const { lines, log } = fakeLog();
		const built = createSponsorshipSignerStore({
			db,
			environment,
			environmentChooses: options.environmentChooses ?? false,
			adapterFor: (keyRef) =>
				createKmsSignerAdapter({
					keyRef,
					client: fakeKms(kms[keyRef] ?? {}).client,
					deadlineMs: 300,
					pingCacheMs: 0,
				}),
			log,
		});
		return { store: built, lines };
	}

	const rows = () => db.select().from(sponsorshipSigner);
	const history = () =>
		db
			.select()
			.from(sponsorshipSignerHistory)
			.orderBy(sponsorshipSignerHistory.createdAt);

	/** A signer as a platform admin's switch stores it, written directly. */
	const storeRow = (row: {
		kind: "local" | "hsm";
		keyRef: string | null;
		address: string;
	}) =>
		db.insert(sponsorshipSigner).values({
			...row,
			updatedBy: "platform-admin:admin-test:0xf39f",
		});
	const switchActor = () => ({
		actor: "platform-admin:admin-test:0xf39f",
		platformAdminSessionId: sessionId,
	});

	describe("with no stored signer, the environment's signer", () => {
		it("signs with the local key as before, and writes nothing", async () => {
			const { store: replica, lines } = store({
				kind: "local",
				privateKey: LOCAL_KEY,
			});
			await replica.logAtBoot();
			const active = await replica.resolve();
			expect(active).toMatchObject({
				ok: true,
				kind: "local",
				setKey: `address:${address(LOCAL_KEY)}`,
				rank: 0,
			});
			expect(active.ok && active.address.toLowerCase()).toBe(
				address(LOCAL_KEY),
			);
			expect(await rows()).toEqual([]);
			expect(await history()).toEqual([]);
			expect(lines).toContainEqual(
				expect.objectContaining({
					level: "info",
					obj: {
						signerKind: "local",
						keyRef: undefined,
						address: address(LOCAL_KEY),
					},
				}),
			);
		});

		it("signs with a KMS key from its key ARN, with the address from KMS, and writes nothing", async () => {
			const { store: replica, lines } = store({ kind: "hsm", keyRef: KEY_ARN });
			await replica.logAtBoot();
			const active = await replica.resolve();
			expect(active).toMatchObject({ ok: true, kind: "hsm", rank: 0 });
			expect(active.ok && active.address.toLowerCase()).toBe(address(KEY));
			expect(await replica.health()).toBe("ok");
			expect(await rows()).toEqual([]);
			expect(lines).toContainEqual(
				expect.objectContaining({
					level: "info",
					obj: expect.objectContaining({ signerKind: "hsm", keyRef: KEY_ARN }),
				}),
			);
		});

		it("lets two replicas that start together both sign, and stores nothing", async () => {
			const first = store({ kind: "local", privateKey: LOCAL_KEY }).store;
			const second = store({ kind: "local", privateKey: LOCAL_KEY }).store;
			await Promise.all([first.logAtBoot(), second.logAtBoot()]);
			const answers = await Promise.all([first.resolve(), second.resolve()]);
			expect(answers.map((answer) => answer.ok)).toEqual([true, true]);
			expect(await rows()).toEqual([]);
			expect(await history()).toEqual([]);
		});

		it("is none when the environment names no key: the signer is unavailable until a platform admin sets a key", async () => {
			const { store: replica, lines } = store(undefined);
			await replica.logAtBoot();
			expect(await rows()).toEqual([]);
			expect(await replica.resolve()).toEqual({
				ok: false,
				reason: "not-configured",
			});
			expect(await replica.health()).toBe("unavailable");
			expect(lines.map((line) => line.level)).toEqual(["warn"]);
		});

		it("is unavailable while KMS does not answer, and signs once it answers, with no restart", async () => {
			kms[KEY_ARN] = { key: KEY, failGetPublicKey: true, failSign: true };
			const { store: replica } = store({ kind: "hsm", keyRef: KEY_ARN });
			expect(await replica.resolve()).toEqual({
				ok: false,
				reason: "key-unavailable",
			});
			expect(await replica.health()).toBe("unavailable");
			(kms[KEY_ARN] as FakeKmsOptions).failGetPublicKey = false;
			(kms[KEY_ARN] as FakeKmsOptions).failSign = false;
			expect(await replica.resolve()).toMatchObject({ ok: true, kind: "hsm" });
			expect(await replica.health()).toBe("ok");
			expect(await rows()).toEqual([]);
		});

		it("is recorded as the signer before the first switch", async () => {
			const { store: replica } = store({ kind: "hsm", keyRef: KEY_ARN });
			const written = await replica.write(
				{ kind: "hsm", keyRef: OTHER_ARN, address: address(OTHER_KEY) },
				0,
				switchActor(),
			);
			expect(written.row).toMatchObject({ version: 1, keyRef: OTHER_ARN });
			expect(await history()).toMatchObject([
				{
					action: "update",
					before: { kind: "hsm", keyRef: KEY_ARN, address: address(KEY) },
					after: {
						kind: "hsm",
						keyRef: OTHER_ARN,
						address: address(OTHER_KEY),
					},
				},
			]);
			// From then on, the row decides.
			const active = await replica.resolve();
			expect(active).toMatchObject({ ok: true, setKey: "version:1", rank: 1 });
			expect(active.ok && active.address.toLowerCase()).toBe(
				address(OTHER_KEY),
			);
		});

		it("records no signer before the first switch when the environment names none", async () => {
			const { store: replica } = store(undefined);
			await replica.write(
				{ kind: "hsm", keyRef: KEY_ARN, address: address(KEY) },
				0,
				switchActor(),
			);
			expect(await history()).toMatchObject([{ before: null }]);
		});

		it("refuses the first switch while KMS does not give the environment key's address, and stores nothing", async () => {
			kms[KEY_ARN] = { key: KEY, failGetPublicKey: true };
			const { store: replica, lines } = store({ kind: "hsm", keyRef: KEY_ARN });
			const refused = await replica
				.write(
					{ kind: "hsm", keyRef: OTHER_ARN, address: address(OTHER_KEY) },
					0,
					switchActor(),
				)
				.catch((error: unknown) => error);
			expect(refused).toBeInstanceOf(SignerWriteError);
			expect(refused).toMatchObject({
				status: 503,
				code: "environment-signer-unavailable",
			});
			expect(await rows()).toEqual([]);
			expect(await history()).toEqual([]);
			expect(lines).toContainEqual(
				expect.objectContaining({
					level: "warn",
					msg: expect.stringContaining("the first sponsorship signer switch"),
				}),
			);
			// Once KMS answers, the switch records the environment's key as the signer before.
			(kms[KEY_ARN] as FakeKmsOptions).failGetPublicKey = false;
			await replica.write(
				{ kind: "hsm", keyRef: OTHER_ARN, address: address(OTHER_KEY) },
				0,
				switchActor(),
			);
			expect(await history()).toMatchObject([
				{ before: { kind: "hsm", keyRef: KEY_ARN, address: address(KEY) } },
			]);
		});

		it("signs with a local key changed in a local stack, and writes nothing", async () => {
			const { store: replica } = store({
				kind: "local",
				privateKey: SECOND_LOCAL_KEY,
			});
			await replica.logAtBoot();
			const active = await replica.resolve();
			expect(active.ok && active.address.toLowerCase()).toBe(
				address(SECOND_LOCAL_KEY),
			);
			expect(await rows()).toEqual([]);
		});

		it("rotates a self-hosted deployment by its environment: each replica signs with its own key", async () => {
			const old = store({ kind: "hsm", keyRef: KEY_ARN }).store;
			const next = store({ kind: "hsm", keyRef: OTHER_ARN }).store;
			await Promise.all([old.logAtBoot(), next.logAtBoot()]);
			// The old replica signs with its own key until it stops; results are kept by address.
			const oldActive = await old.resolve();
			const nextActive = await next.resolve();
			expect(oldActive.ok && oldActive.address.toLowerCase()).toBe(
				address(KEY),
			);
			expect(nextActive).toMatchObject({
				ok: true,
				setKey: `address:${address(OTHER_KEY)}`,
				rank: 0,
			});
			expect(await rows()).toEqual([]);
			expect(await history()).toEqual([]);
		});
	});

	describe("once a signer is stored", () => {
		it("keeps the stored signer when the environment names another key, and logs a warning naming both", async () => {
			await storeRow({ kind: "hsm", keyRef: KEY_ARN, address: address(KEY) });
			const { store: replica, lines } = store({
				kind: "hsm",
				keyRef: OTHER_ARN,
			});
			await replica.logAtBoot();
			expect(await rows()).toMatchObject([{ keyRef: KEY_ARN, version: 1 }]);
			expect(await history()).toEqual([]);
			expect(lines).toContainEqual(
				expect.objectContaining({
					level: "warn",
					obj: {
						environment: { kind: "hsm", keyRef: OTHER_ARN },
						stored: { kind: "hsm", keyRef: KEY_ARN, address: address(KEY) },
					},
					msg: expect.stringMatching(/the stored signer signs/),
				}),
			);
			// The stored signer signs, as in every install outside a TEE, a self-hosted one included.
			const active = await replica.resolve();
			expect(active.ok && active.address.toLowerCase()).toBe(address(KEY));
		});

		it("warns at boot that sponsorship is refused when the stored signer is local and the environment names another key", async () => {
			await storeRow({
				kind: "local",
				keyRef: null,
				address: address(LOCAL_KEY),
			});
			for (const [environment, named, reason] of [
				[
					{ kind: "local", privateKey: SECOND_LOCAL_KEY },
					{ kind: "local", address: address(SECOND_LOCAL_KEY) },
					"address-mismatch",
				],
				[
					{ kind: "hsm", keyRef: KEY_ARN },
					{ kind: "hsm", keyRef: KEY_ARN },
					"no-local-key",
				],
			] as const) {
				const { store: replica, lines } = store(environment);
				await replica.logAtBoot();
				expect(lines).toEqual([
					{
						level: "warn",
						obj: {
							environment: named,
							stored: {
								kind: "local",
								keyRef: null,
								address: address(LOCAL_KEY),
							},
						},
						msg: expect.stringMatching(
							/sponsorship is refused.*local key there again.*or switch the signer.*production deployment outside a TEE.*switch to a KMS key/,
						),
					},
				]);
				expect(await replica.resolve()).toEqual({ ok: false, reason });
			}
			// The stored signer's own key: it signs, and there is nothing to warn about.
			const { store: replica, lines } = store({
				kind: "local",
				privateKey: LOCAL_KEY,
			});
			await replica.logAtBoot();
			expect(lines).toEqual([]);
			expect(await replica.resolve()).toMatchObject({ ok: true });
		});

		it("warns at boot when the stored signer is local and the environment names no key, and not for a stored KMS key", async () => {
			const restoreOrSwitch =
				/sponsorship is refused.*local key.*restart wallet-api, or switch the signer.*production deployment outside a TEE.*switch to a KMS key/;
			await storeRow({
				kind: "local",
				keyRef: null,
				address: address(LOCAL_KEY),
			});
			const { store: replica, lines } = store(undefined);
			await replica.logAtBoot();
			expect(lines).toEqual([
				{
					level: "warn",
					obj: {
						stored: {
							kind: "local",
							keyRef: null,
							address: address(LOCAL_KEY),
						},
					},
					msg: expect.stringMatching(restoreOrSwitch),
				},
			]);
			// The alert of the first refused request gives both ways out too.
			expect(await replica.resolve()).toEqual({
				ok: false,
				reason: "no-local-key",
			});
			expect(lines.at(-1)).toMatchObject({
				level: "error",
				msg: expect.stringMatching(restoreOrSwitch),
			});

			// A stored KMS key needs no key in the environment.
			await db.delete(sponsorshipSigner);
			await storeRow({ kind: "hsm", keyRef: KEY_ARN, address: address(KEY) });
			const kmsReplica = store(undefined);
			await kmsReplica.store.logAtBoot();
			expect(kmsReplica.lines).toEqual([]);
			expect(await kmsReplica.store.resolve()).toMatchObject({ ok: true });
		});

		it("never logs or stores a local private key", async () => {
			await storeRow({ kind: "hsm", keyRef: KEY_ARN, address: address(KEY) });
			const { store: replica, lines } = store({
				kind: "local",
				privateKey: LOCAL_KEY,
			});
			await replica.logAtBoot();
			await replica.write(
				{ kind: "local", keyRef: null, address: address(LOCAL_KEY) },
				1,
				switchActor(),
			);
			expect(JSON.stringify(lines)).not.toContain(LOCAL_KEY.slice(2));
			expect(JSON.stringify(await rows())).not.toContain(LOCAL_KEY.slice(2));
			expect(JSON.stringify(await history())).not.toContain(LOCAL_KEY.slice(2));
		});
	});

	describe("in a TEE, where the environment chooses", () => {
		it("signs with its environment's signer, never uses or writes the stored one, and warns that it is not used", async () => {
			// A switch is refused there; even a row left in the database is not used.
			await storeRow({ kind: "hsm", keyRef: KEY_ARN, address: address(KEY) });
			const { store: replica, lines } = store(
				{ kind: "local", privateKey: LOCAL_KEY },
				{ environmentChooses: true },
			);
			await replica.logAtBoot();
			const active = await replica.resolve();
			expect(active.ok && active.address.toLowerCase()).toBe(
				address(LOCAL_KEY),
			);
			expect(await rows()).toMatchObject([{ keyRef: KEY_ARN, version: 1 }]);
			expect(await history()).toEqual([]);
			expect(lines).toEqual([
				{
					level: "warn",
					obj: {
						environment: { kind: "local", address: address(LOCAL_KEY) },
						stored: { kind: "hsm", keyRef: KEY_ARN, address: address(KEY) },
					},
					msg: expect.stringContaining("in a TEE"),
				},
			]);
			expect(JSON.stringify(lines)).not.toContain(LOCAL_KEY.slice(2));
		});

		it("logs no warning when the stored signer is the environment's, or none is stored", async () => {
			const { store: replica, lines } = store(
				{ kind: "local", privateKey: LOCAL_KEY },
				{ environmentChooses: true },
			);
			await replica.logAtBoot();
			await storeRow({
				kind: "local",
				keyRef: null,
				address: address(LOCAL_KEY),
			});
			await replica.logAtBoot();
			expect(lines).toEqual([]);
		});

		it("signs with a production TEE install's local key, and stores nothing", async () => {
			const config = loadConfig({
				NODE_ENV: "production",
				GIANO_DEPLOYMENT_CLASS: "production",
				GIANO_ENVIRONMENT: "reference",
				GIANO_KEY_CUSTODY: "tee",
				LOG_LEVEL: "error",
				DATABASE_URL: "postgres://u:p@localhost:5432/db",
				CHAIN_ID: "31337",
				RPC_URL: "http://localhost:8545",
				BUNDLER_URL: "http://localhost:4337",
				ENTRYPOINT_ADDRESS: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
				FACTORY_ADDRESS: "0x2222222222222222222222222222222222222222",
				SPONSORSHIP_ENABLED: "true",
				SPONSORSHIP_PAYMASTER_ADDRESS:
					"0x15a2075f2407427C5dd0BDe9d1966c48BD70E2f2",
				SPONSORSHIP_SIGNER_KEY_REF: LOCAL_KEY,
				METRICS_BEARER_TOKEN: "test-metrics-token-0123456789",
			} as NodeJS.ProcessEnv);
			expect(config.GIANO_KEY_CUSTODY).toBe("tee");
			const { store: replica } = store(
				{ kind: "local", privateKey: LOCAL_KEY },
				{ environmentChooses: true },
			);
			await replica.logAtBoot();
			const active = await replica.resolve();
			expect(active).toMatchObject({ ok: true, kind: "local" });
			expect(await rows()).toEqual([]);
		});
	});

	describe("the signer for a request", () => {
		it("refuses a stored local signer when this wallet-api has no local key, and logs the stored address", async () => {
			await storeRow({
				kind: "local",
				keyRef: null,
				address: address(LOCAL_KEY),
			});
			const { store: replica, lines } = store({ kind: "hsm", keyRef: KEY_ARN });
			expect(await replica.resolve()).toEqual({
				ok: false,
				reason: "no-local-key",
			});
			expect(await replica.health()).toBe("unavailable");
			expect(lines).toContainEqual(
				expect.objectContaining({
					level: "error",
					obj: { storedAddress: address(LOCAL_KEY) },
				}),
			);
		});

		it("refuses a stored local signer when the local key has another address, and logs both", async () => {
			await storeRow({
				kind: "local",
				keyRef: null,
				address: address(LOCAL_KEY),
			});
			const { store: replica, lines } = store({
				kind: "local",
				privateKey: SECOND_LOCAL_KEY,
			});
			expect(await replica.resolve()).toEqual({
				ok: false,
				reason: "address-mismatch",
			});
			const logged = lines.find((line) => line.level === "error");
			expect(logged?.obj).toMatchObject({ storedAddress: address(LOCAL_KEY) });
			const { localAddress } = (logged?.obj ?? {}) as { localAddress?: string };
			expect(localAddress?.toLowerCase()).toBe(address(SECOND_LOCAL_KEY));
			// Logged once, not on every request.
			await replica.resolve();
			expect(lines.filter((line) => line.level === "error")).toHaveLength(1);
		});

		it("refuses a stored KMS key whose address differs from the stored one, and logs both", async () => {
			await storeRow({ kind: "hsm", keyRef: KEY_ARN, address: address(KEY) });
			await db
				.update(sponsorshipSigner)
				.set({ address: address(OTHER_KEY) })
				.where(eq(sponsorshipSigner.id, 1));
			const { store: replica, lines } = store(undefined);
			expect(await replica.resolve()).toEqual({
				ok: false,
				reason: "address-mismatch",
			});
			expect(lines).toContainEqual(
				expect.objectContaining({
					level: "error",
					obj: expect.objectContaining({
						storedAddress: address(OTHER_KEY),
						keyRef: KEY_ARN,
					}),
				}),
			);
		});

		it("reports a key-service outage as unavailable, and recovers with no restart", async () => {
			kms[KEY_ARN] = { key: KEY, failGetPublicKey: true, failSign: true };
			await storeRow({ kind: "hsm", keyRef: KEY_ARN, address: address(KEY) });
			const { store: replica } = store(undefined);
			expect(await replica.resolve()).toEqual({
				ok: false,
				reason: "key-unavailable",
			});
			(kms[KEY_ARN] as FakeKmsOptions).failGetPublicKey = false;
			(kms[KEY_ARN] as FakeKmsOptions).failSign = false;
			expect(await replica.resolve()).toMatchObject({ ok: true, kind: "hsm" });
		});

		it("refuses a stored key_ref that is not a key ARN, never throws, and logs it once", async () => {
			// A row edited by hand: the table only requires key_ref to be set.
			await storeRow({
				kind: "hsm",
				keyRef: "not-a-key-arn",
				address: address(KEY),
			});
			const { store: replica, lines } = store(undefined);
			expect(await replica.resolve()).toEqual({
				ok: false,
				reason: "key-unavailable",
			});
			expect(await replica.health()).toBe("unavailable");
			const alerts = lines.filter(
				(line) =>
					line.level === "error" && line.msg.includes("is not a KMS key ARN"),
			);
			expect(alerts).toEqual([
				expect.objectContaining({
					obj: expect.objectContaining({ keyRef: "not-a-key-arn" }),
				}),
			]);
		});

		it("keeps no adapter for a key that is only checked, and keeps the stored key's", async () => {
			let built = 0;
			const replica = createSponsorshipSignerStore({
				db,
				environment: undefined,
				environmentChooses: false,
				adapterFor: (keyRef) => {
					built += 1;
					return createKmsSignerAdapter({
						keyRef,
						client: fakeKms(kms[keyRef] ?? {}).client,
						deadlineMs: 300,
						pingCacheMs: 0,
					});
				},
				log: fakeLog().log,
			});
			expect(
				await replica.probe({ kind: "hsm", keyRef: OTHER_ARN }),
			).toMatchObject({ passed: true });
			await replica.probe({ kind: "hsm", keyRef: OTHER_ARN });
			expect(built).toBe(2);
			expect(
				await replica.probe({ kind: "hsm", keyRef: "not-a-key-arn" }),
			).toMatchObject({
				address: null,
				passed: false,
				message: expect.stringContaining("the key ARN is not valid"),
			});

			await storeRow({ kind: "hsm", keyRef: KEY_ARN, address: address(KEY) });
			built = 0;
			await replica.resolve();
			await replica.resolve();
			await replica.probe({ kind: "hsm", keyRef: KEY_ARN });
			expect(built).toBe(1);
		});

		it("reports a failed read of the stored signer as unavailable, and never throws", async () => {
			await storeRow({ kind: "hsm", keyRef: KEY_ARN, address: address(KEY) });
			// A database that does not answer: its pool is closed, so every query rejects.
			const down = createDb(container.getConnectionUri());
			await down.pool.end();
			const { lines, log } = fakeLog();
			const replica = createSponsorshipSignerStore({
				db: down.db,
				environment: { kind: "hsm", keyRef: KEY_ARN },
				environmentChooses: false,
				adapterFor: (keyRef) =>
					createKmsSignerAdapter({
						keyRef,
						client: fakeKms(kms[keyRef] ?? {}).client,
						deadlineMs: 300,
						pingCacheMs: 0,
					}),
				log,
			});
			expect(await replica.resolve()).toEqual({
				ok: false,
				reason: "store-unavailable",
			});
			expect(await replica.health()).toBe("unavailable");
			expect(lines).toContainEqual(
				expect.objectContaining({
					level: "warn",
					msg: expect.stringContaining(
						"the stored sponsorship signer could not be read",
					),
				}),
			);
		});
	});

	describe("a switch", () => {
		const actor = switchActor;
		const hsmAt = (key: Hex, keyRef: string) => ({
			kind: "hsm" as const,
			keyRef,
			address: address(key),
		});

		it("refuses a second write with the same version", async () => {
			const { store: replica } = store({ kind: "hsm", keyRef: KEY_ARN });
			await storeRow(hsmAt(KEY, KEY_ARN));
			const results = await Promise.allSettled([
				replica.write(hsmAt(OTHER_KEY, OTHER_ARN), 1, actor()),
				replica.write(hsmAt(KEY, KEY_ARN), 1, actor()),
			]);
			expect(results.map((result) => result.status).sort()).toEqual([
				"fulfilled",
				"rejected",
			]);
			const refused = results.find((result) => result.status === "rejected");
			expect((refused as PromiseRejectedResult).reason).toBeInstanceOf(
				SignerWriteError,
			);
			expect(await rows()).toMatchObject([{ version: 2 }]);
		});

		it("reaches a replica's next request, with no restart", async () => {
			const first = store({ kind: "hsm", keyRef: KEY_ARN }).store;
			const second = store({ kind: "hsm", keyRef: KEY_ARN }).store;
			await storeRow(hsmAt(KEY, KEY_ARN));
			const before = await second.resolve();
			expect(before.ok && before.address.toLowerCase()).toBe(address(KEY));
			await first.write(hsmAt(OTHER_KEY, OTHER_ARN), 1, actor());
			const after = await second.resolve();
			expect(after).toMatchObject({ ok: true, setKey: "version:2", rank: 2 });
			expect(after.ok && after.address.toLowerCase()).toBe(address(OTHER_KEY));
			// The signature and the address come from the same key.
			expect(after.ok && after.signer.keyId).toBe(OTHER_ARN);
			expect(after.ok && (await after.signer.address()).toLowerCase()).toBe(
				address(OTHER_KEY),
			);
		});

		/** Writes a switch and moves its history entry to `at`. */
		async function switchAt(
			replica: ReturnType<typeof store>["store"],
			next: ReturnType<typeof hsmAt>,
			version: number,
			at: string,
		) {
			await replica.write(next, version, actor());
			const [latest] = await db
				.select()
				.from(sponsorshipSignerHistory)
				.orderBy(sponsorshipSignerHistory.createdAt)
				.then((entries) => entries.slice(-1));
			await db
				.update(sponsorshipSignerHistory)
				.set({ createdAt: new Date(at) })
				.where(eq(sponsorshipSignerHistory.id, latest?.id ?? ""));
		}

		it("gives the previous signer and 31 minutes after the switch, whatever the replicas' validity now", async () => {
			// The first switch: the environment's key signed until then.
			const { store: replica } = store({ kind: "hsm", keyRef: KEY_ARN });
			await switchAt(
				replica,
				hsmAt(OTHER_KEY, OTHER_ARN),
				0,
				"2026-12-14T12:00:00Z",
			);
			const previous = await replica.previous(address(OTHER_KEY));
			expect(previous).toMatchObject({
				kind: "hsm",
				keyRef: KEY_ARN,
				address: address(KEY),
			});
			expect(previous?.switchedAt.toISOString()).toBe(
				"2026-12-14T12:00:00.000Z",
			);
			// 1800 seconds, the largest SPONSORSHIP_VALIDITY_SECONDS, and one minute: never the replica's own value.
			expect(previous?.removableAfter.toISOString()).toBe(
				"2026-12-14T12:31:00.000Z",
			);
		});

		it("skips a switch that kept the active address, and never gives the active address", async () => {
			const { store: replica } = store({ kind: "hsm", keyRef: KEY_ARN });
			await switchAt(
				replica,
				hsmAt(OTHER_KEY, OTHER_ARN),
				0,
				"2026-12-14T12:00:00Z",
			);
			// The same key saved again at 13:00.
			await switchAt(
				replica,
				hsmAt(OTHER_KEY, OTHER_ARN),
				1,
				"2026-12-14T13:00:00Z",
			);
			const previous = await replica.previous(address(OTHER_KEY));
			expect(previous?.address).toBe(address(KEY));
			expect(previous?.removableAfter.toISOString()).toBe(
				"2026-12-14T12:31:00.000Z",
			);
		});

		it("gives no previous signer when every switch kept the address it replaced", async () => {
			// The first switch kept the environment's key.
			const { store: replica } = store({ kind: "hsm", keyRef: KEY_ARN });
			await replica.write(hsmAt(KEY, KEY_ARN), 0, actor());
			await replica.write(hsmAt(KEY, KEY_ARN), 1, actor());
			expect(await replica.previous(address(KEY))).toBeUndefined();
		});
	});
});
