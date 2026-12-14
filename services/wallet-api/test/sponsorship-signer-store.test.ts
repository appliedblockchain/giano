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
import { ENVIRONMENTS, resolveEnvironment } from "../src/environments.js";
import { runMigrations } from "../src/migrate.js";
import { createKmsSignerAdapter } from "../src/services/kms-signer-adapter.js";
import {
	createSponsorshipSignerStore,
	type EnvironmentSigner,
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
 * The stored sponsorship signer (openspec hsm-signing-keys, design D3, spec sponsorship-signer): the seed
 * at boot, the environments with no admin app, the signer each request resolves, and the previous signer
 * the platform view gives. Over a real database, with a fake KMS.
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
		environment: EnvironmentSigner,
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

	describe("the seed", () => {
		it("stores the local signer with its address and a seed history entry, and signs as before", async () => {
			const { store: replica } = store({
				kind: "local",
				privateKey: LOCAL_KEY,
			});
			await replica.seed();
			expect(await rows()).toMatchObject([
				{
					kind: "local",
					keyRef: null,
					address: address(LOCAL_KEY),
					version: 1,
					updatedBy: "system:seed",
				},
			]);
			expect(await history()).toMatchObject([
				{
					action: "seed",
					actor: "system:seed",
					before: null,
					after: { kind: "local", keyRef: null, address: address(LOCAL_KEY) },
				},
			]);
			const active = await replica.resolve();
			expect(active).toMatchObject({
				ok: true,
				kind: "local",
				setKey: "version:1",
			});
			expect(active.ok && active.address.toLowerCase()).toBe(
				address(LOCAL_KEY),
			);
		});

		it("stores a KMS key from its key ARN, with the address from KMS, and logs the kind, the key and the address", async () => {
			const { store: replica, lines } = store({ kind: "hsm", keyRef: KEY_ARN });
			await replica.seed();
			expect(await rows()).toMatchObject([
				{ kind: "hsm", keyRef: KEY_ARN, address: address(KEY) },
			]);
			expect(lines).toContainEqual({
				level: "info",
				obj: { signerKind: "hsm", keyRef: KEY_ARN, address: address(KEY) },
				msg: "seeded the stored sponsorship signer from the environment",
			});
		});

		it("stores exactly one signer and one seed entry when two replicas start at once", async () => {
			const first = store({ kind: "local", privateKey: LOCAL_KEY }).store;
			const second = store({ kind: "local", privateKey: LOCAL_KEY }).store;
			await Promise.all([first.seed(), second.seed()]);
			expect(await rows()).toHaveLength(1);
			expect(await history()).toHaveLength(1);
		});

		it("stores nothing for hsm with no key ARN: the signer is unavailable until a platform admin sets a key", async () => {
			const { store: replica, lines } = store({ kind: "hsm" });
			await replica.seed();
			expect(await rows()).toEqual([]);
			expect(await replica.resolve()).toEqual({
				ok: false,
				reason: "not-configured",
			});
			expect(await replica.health()).toBe("unavailable");
			expect(lines.map((line) => line.level)).toEqual(["warn"]);
		});

		it("starts with no signer while KMS does not answer, and stores it once KMS answers, with no restart", async () => {
			kms[KEY_ARN] = { key: KEY, failGetPublicKey: true };
			const { store: replica } = store({ kind: "hsm", keyRef: KEY_ARN });
			await replica.seed();
			expect(replica.seedPending).toBe(true);
			expect(await rows()).toEqual([]);
			expect(await replica.health()).toBe("unavailable");
			// The prober's pass while KMS is still down changes nothing.
			await replica.seedIfPending();
			expect(await rows()).toEqual([]);
			(kms[KEY_ARN] as FakeKmsOptions).failGetPublicKey = false;
			await replica.seedIfPending();
			expect(replica.seedPending).toBe(false);
			expect(await rows()).toMatchObject([
				{ kind: "hsm", keyRef: KEY_ARN, address: address(KEY) },
			]);
			expect(await replica.health()).toBe("ok");
		});

		it("keeps the stored signer when the environment names another key, and logs a warning naming both", async () => {
			await store({ kind: "hsm", keyRef: KEY_ARN }).store.seed();
			const { store: replica, lines } = store({
				kind: "hsm",
				keyRef: OTHER_ARN,
			});
			await replica.seed();
			expect(await rows()).toMatchObject([{ keyRef: KEY_ARN, version: 1 }]);
			expect(await history()).toHaveLength(1);
			expect(lines).toContainEqual(
				expect.objectContaining({
					level: "warn",
					obj: {
						environment: { kind: "hsm", keyRef: OTHER_ARN },
						stored: { kind: "hsm", keyRef: KEY_ARN, address: address(KEY) },
					},
				}),
			);
			// The stored signer signs, as in an environment with an admin app such as dev or e2e.
			const active = await replica.resolve();
			expect(active.ok && active.address.toLowerCase()).toBe(address(KEY));
		});

		it("never logs or stores a local private key", async () => {
			await store({ kind: "hsm", keyRef: KEY_ARN }).store.seed();
			const { store: replica, lines } = store({
				kind: "local",
				privateKey: LOCAL_KEY,
			});
			await replica.seed();
			expect(JSON.stringify(lines)).not.toContain(LOCAL_KEY.slice(2));
			expect(JSON.stringify(await history())).not.toContain(LOCAL_KEY.slice(2));
		});
	});

	describe("an environment with no admin app", () => {
		it("writes no history entry when it restarts with the same signer", async () => {
			const local = { kind: "local", privateKey: LOCAL_KEY } as const;
			await store(local, { environmentChooses: true }).store.seed();
			await store(local, { environmentChooses: true }).store.seed();
			expect(await rows()).toMatchObject([{ version: 1 }]);
			expect((await history()).map((entry) => entry.action)).toEqual(["seed"]);
		});

		it("signs with a local key changed after the seed, and records its address", async () => {
			await store(
				{ kind: "local", privateKey: LOCAL_KEY },
				{ environmentChooses: true },
			).store.seed();
			const { store: replica } = store(
				{ kind: "local", privateKey: SECOND_LOCAL_KEY },
				{ environmentChooses: true },
			);
			await replica.seed();
			expect(await rows()).toMatchObject([
				{
					address: address(SECOND_LOCAL_KEY),
					version: 2,
					updatedBy: "system:environment",
				},
			]);
			expect((await history()).at(-1)).toMatchObject({
				action: "environment",
				actor: "system:environment",
				before: { address: address(LOCAL_KEY) },
				after: { address: address(SECOND_LOCAL_KEY) },
			});
			const active = await replica.resolve();
			expect(active.ok && active.address.toLowerCase()).toBe(
				address(SECOND_LOCAL_KEY),
			);
		});

		it("rotates a self-hosted deployment by its environment: each replica signs with its own key", async () => {
			const old = store(
				{ kind: "hsm", keyRef: KEY_ARN },
				{ environmentChooses: true },
			).store;
			await old.seed();
			const next = store(
				{ kind: "hsm", keyRef: OTHER_ARN },
				{ environmentChooses: true },
			).store;
			await next.seed();
			expect(await rows()).toMatchObject([
				{ keyRef: OTHER_ARN, address: address(OTHER_KEY) },
			]);
			expect((await history()).at(-1)).toMatchObject({
				action: "environment",
			});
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
		});

		it("stores a production TEE install's local signer, and signs with the local key", async () => {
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
				SPONSORSHIP_SIGNER_KIND: "local",
				SPONSORSHIP_SIGNER_KEY_REF: LOCAL_KEY,
				METRICS_BEARER_TOKEN: "test-metrics-token-0123456789",
			} as NodeJS.ProcessEnv);
			expect(config.ENVIRONMENT.environmentChoosesSigner).toBe(true);
			const { store: replica } = store(
				{ kind: "local", privateKey: LOCAL_KEY },
				{ environmentChooses: true },
			);
			await replica.seed();
			expect(await rows()).toMatchObject([
				{ kind: "local", address: address(LOCAL_KEY) },
			]);
			const active = await replica.resolve();
			expect(active).toMatchObject({ ok: true, kind: "local" });
		});
	});

	it("marks only reference, local-dev and local-sepolia as environments that choose the signer", () => {
		const marked = Object.entries(ENVIRONMENTS)
			.filter(
				([, environment]) =>
					(environment as { environmentChoosesSigner?: true })
						.environmentChoosesSigner,
			)
			.map(([name]) => name);
		expect(marked.sort()).toEqual(["local-dev", "local-sepolia", "reference"]);
		// A self-hosted install with a console keeps the mark: its console cannot switch the key either.
		expect(
			resolveEnvironment("reference", { consoleDomain: "console.example.com" })
				.environmentChoosesSigner,
		).toBe(true);
	});

	describe("the signer for a request", () => {
		it("refuses a stored local signer when this wallet-api has no local key, and logs the stored address", async () => {
			await store({ kind: "local", privateKey: LOCAL_KEY }).store.seed();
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
			await store({ kind: "local", privateKey: LOCAL_KEY }).store.seed();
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
			await store({ kind: "hsm", keyRef: KEY_ARN }).store.seed();
			await db
				.update(sponsorshipSigner)
				.set({ address: address(OTHER_KEY) })
				.where(eq(sponsorshipSigner.id, 1));
			const { store: replica, lines } = store({ kind: "hsm" });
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
			await db.insert(sponsorshipSigner).values({
				kind: "hsm",
				keyRef: KEY_ARN,
				address: address(KEY),
				updatedBy: "system:seed",
			});
			const { store: replica } = store({ kind: "hsm" });
			expect(await replica.resolve()).toEqual({
				ok: false,
				reason: "key-unavailable",
			});
			(kms[KEY_ARN] as FakeKmsOptions).failGetPublicKey = false;
			(kms[KEY_ARN] as FakeKmsOptions).failSign = false;
			expect(await replica.resolve()).toMatchObject({ ok: true, kind: "hsm" });
		});
	});

	describe("a switch", () => {
		const actor = () => ({
			actor: "platform-admin:admin-test:0xf39f",
			platformAdminSessionId: sessionId,
		});
		const hsmAt = (key: Hex, keyRef: string) => ({
			kind: "hsm" as const,
			keyRef,
			address: address(key),
		});

		it("refuses a second write with the same version", async () => {
			const { store: replica } = store({ kind: "hsm", keyRef: KEY_ARN });
			await replica.seed();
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
			await first.seed();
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
			const { store: replica } = store({ kind: "hsm", keyRef: KEY_ARN });
			await replica.seed();
			await switchAt(
				replica,
				hsmAt(OTHER_KEY, OTHER_ARN),
				1,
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
			await replica.seed();
			await switchAt(
				replica,
				hsmAt(OTHER_KEY, OTHER_ARN),
				1,
				"2026-12-14T12:00:00Z",
			);
			// The same key saved again at 13:00.
			await switchAt(
				replica,
				hsmAt(OTHER_KEY, OTHER_ARN),
				2,
				"2026-12-14T13:00:00Z",
			);
			const previous = await replica.previous(address(OTHER_KEY));
			expect(previous?.address).toBe(address(KEY));
			expect(previous?.removableAfter.toISOString()).toBe(
				"2026-12-14T12:31:00.000Z",
			);
		});

		it("gives no previous signer when every switch kept the address it replaced", async () => {
			const { store: replica } = store({ kind: "hsm", keyRef: KEY_ARN });
			await replica.seed();
			await replica.write(hsmAt(KEY, KEY_ARN), 1, actor());
			expect(await replica.previous(address(KEY))).toBeUndefined();
		});
	});
});
