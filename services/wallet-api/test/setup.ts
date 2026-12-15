import { createHash } from "node:crypto";
import * as http from "node:http";
import { GAS_PRICE_ORACLE } from "@appliedblockchain/giano-contracts";
import {
	PostgreSqlContainer,
	type StartedPostgreSqlContainer,
} from "@testcontainers/postgresql";
import { privateKeyToAccount } from "viem/accounts";
import { buildApp } from "../src/app.js";
import { type AppConfig, loadConfig } from "../src/config.js";
import { createDb, type Db } from "../src/db/index.js";
import { runMigrations } from "../src/migrate.js";
import { GIANO_PROXY_RUNTIME_CODE } from "../src/services/import-check.js";
import { bootstrapAdmins } from "../src/services/platform-admins.js";
import {
	loadTenantFixtures,
	parseTenantFixtures,
} from "../src/services/tenant-fixtures.js";
import { stopPostgres } from "./postgres.js";

/**
 * Two tenants for the tests. Tenant A keeps the pre-tenancy test values (origin
 * localhost:4000, rpId localhost) so the webauthn fixtures and most assertions carry
 * over; tenant B exists to prove isolation and runs with closed registration.
 */
export const TENANT_A = {
	slug: "alpha",
	walletOrigin: "http://localhost:4000",
	rpId: "localhost",
	rpName: "Giano Test A",
	adminKey: "test-admin-key-alpha",
	openRegistration: true,
};
export const TENANT_B = {
	slug: "beta",
	walletOrigin: "http://wallet-b.localhost:4100",
	rpId: "wallet-b.localhost",
	rpName: "Giano Test B",
	adminKey: "test-admin-key-beta1",
	openRegistration: false,
};

export const TEST_ORIGIN = TENANT_A.walletOrigin;
export const TEST_RP_ID = TENANT_A.rpId;
export const ADMIN_KEY = TENANT_A.adminKey;

/**
 * Mutable owner-set state for the mock chain, standing in for what the account contract
 * would report. Wallet-management endpoints refuse to update the registry unless the chain
 * confirms the change (WM-15, WM-31) — tests move this state to play the chain's part.
 */
export type MockChainState = {
	/** lowercased addresses that have code (the account deploys lazily). */
	contracts: Set<string>;
	/** lowercased `${x}:${y}` 32-byte-hex pairs currently in the owner set. */
	ownerKeys: Set<string>;
	/** lowercased Ethereum-address owners. */
	ownerAddresses: Set<string>;
	/** How long an owner read waits before it answers, so a test can hold two requests mid-flight. */
	ownerReadDelayMs?: number;
	/** The latest block's base fee. 0 stands in for a gasless chain; null for legacy gas pricing. */
	baseFeePerGas: bigint | null;
	/** What eth_gasPrice answers. */
	gasPrice: bigint;
	/** The OP Stack GasPriceOracle's L1 fee; undefined when the chain is not OP Stack. */
	l1Fee?: bigint;
	/**
	 * Giano ERC-1967 proxies, by lowercased address: what a wallet import reads. Each answers
	 * `eth_getCode` with the proxy runtime code, its implementation slot, and `entryPoint()`.
	 */
	proxies: Map<string, { implementation: string; entryPoint: string }>;
	/** What the factory's `implementation()` answers. */
	factoryImplementation: string;
	/** When set, every RPC call fails, standing in for an unreachable node. */
	unreachable?: boolean;
};

export function createMockChainState(): MockChainState {
	return {
		contracts: new Set(),
		ownerKeys: new Set(),
		ownerAddresses: new Set(),
		baseFeePerGas: 1_000_000_000n,
		gasPrice: 1_000_000_000n,
		proxies: new Map(),
		factoryImplementation: MOCK_NEXT_GEN_IMPLEMENTATION,
	};
}

/** The Next Gen implementation the mock factory clones. */
export const MOCK_NEXT_GEN_IMPLEMENTATION =
	"0x44EF48A4BEaD5571B3B13b81400EA7930e5810D6";
/** A first-generation implementation, for an account not yet upgraded. */
export const MOCK_LEGACY_IMPLEMENTATION =
	"0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512";
export const MOCK_ENTRY_POINT_V09 =
	"0x433709009B8330FDa32311DF1C2AFA402eD8D009";
export const MOCK_ENTRY_POINT_V07 =
	"0x0000000071727De22E5E9d8BAf0edAc6f37da032";

const word = (address: string) =>
	`0x${"0".repeat(24)}${address.slice(2).toLowerCase()}`;

export const ownerKeyOf = (x: string, y: string) =>
	`${x.toLowerCase()}:${y.toLowerCase()}`;

const BOOL_TRUE = `0x${"0".repeat(63)}1`;
const BOOL_FALSE = `0x${"0".repeat(64)}`;
// keccak-derived 4-byte selectors for the MultiOwnable views the backend reads
const SEL_IS_OWNER_PUBLIC_KEY = "0x066a1eb7"; // isOwnerPublicKey(bytes32,bytes32)
const SEL_IS_OWNER_ADDRESS = "0xa2e1a8d8"; // isOwnerAddress(address)
const SEL_IMPLEMENTATION = "0x5c60da1b"; // implementation()
const SEL_ENTRY_POINT = "0xb0d691fe"; // entryPoint()

/**
 * Tiny JSON-RPC stub standing in for the chain RPC. factory.getAddress → an address
 * DERIVED from the call data (which encodes the owner public key), so distinct
 * credentials get distinct wallet addresses — and the same credential registered on
 * two tenants gets the SAME address, mirroring the real tenant-agnostic derivation.
 * With a `MockChainState` it also answers the owner-set reads (isOwnerPublicKey,
 * isOwnerAddress, eth_getCode) the wallet-management endpoints verify against.
 */
export function startMockRpc(
	chainState?: MockChainState,
	/** The head block the node reports; genesis unless a test needs a chain with history. */
	options: { head?: bigint } = {},
): Promise<{ url: string; close: () => Promise<void> }> {
	const head = `0x${(options.head ?? 0n).toString(16)}`;
	const server = http.createServer((req, res) => {
		let body = "";
		req.on("data", (chunk) => (body += chunk));
		req.on("end", () => {
			const { id, method, params } = JSON.parse(body) as {
				id: number;
				method: string;
				params?: [{ data?: string; to?: string }, ...unknown[]];
			};
			let result: unknown = "0x0";
			if (chainState?.unreachable) {
				res.setHeader("content-type", "application/json");
				res.end(
					JSON.stringify({
						jsonrpc: "2.0",
						id,
						error: { code: -32603, message: "node unavailable" },
					}),
				);
				return;
			}
			const proxy = chainState?.proxies.get(
				String(
					method === "eth_call"
						? (params?.[0]?.to ?? "")
						: ((params as unknown as [string])?.[0] ?? ""),
				).toLowerCase(),
			);
			if (method === "eth_call") {
				const data = params?.[0]?.data ?? "0x";
				const selector = data.slice(0, 10).toLowerCase();
				if (
					chainState?.l1Fee !== undefined &&
					params?.[0]?.to?.toLowerCase() === GAS_PRICE_ORACLE.toLowerCase()
				) {
					result = `0x${chainState.l1Fee.toString(16).padStart(64, "0")}`;
				} else if (chainState && selector === SEL_IS_OWNER_PUBLIC_KEY) {
					const x = `0x${data.slice(10, 74)}`;
					const y = `0x${data.slice(74, 138)}`;
					result = chainState.ownerKeys.has(ownerKeyOf(x, y))
						? BOOL_TRUE
						: BOOL_FALSE;
				} else if (chainState && selector === SEL_IMPLEMENTATION) {
					result = word(chainState.factoryImplementation);
				} else if (proxy && selector === SEL_ENTRY_POINT) {
					result = word(proxy.entryPoint);
				} else if (chainState && selector === SEL_IS_OWNER_ADDRESS) {
					const owner = `0x${data.slice(34, 74)}`.toLowerCase();
					result = chainState.ownerAddresses.has(owner)
						? BOOL_TRUE
						: BOOL_FALSE;
				} else {
					const digest = createHash("sha256").update(data).digest("hex");
					result = `0x${"0".repeat(24)}${digest.slice(0, 40)}`; // abi-encoded address
				}
			} else if (method === "eth_getStorageAt") {
				result = proxy ? word(proxy.implementation) : `0x${"0".repeat(64)}`;
			} else if (method === "eth_getCode" && proxy) {
				result = GIANO_PROXY_RUNTIME_CODE;
			} else if (method === "eth_getCode") {
				const address = String(
					(params as unknown as [string])?.[0] ?? "",
				).toLowerCase();
				result =
					chainState?.contracts.has(address) ||
					(chainState?.l1Fee !== undefined &&
						address === GAS_PRICE_ORACLE.toLowerCase())
						? "0x6080"
						: "0x";
			} else if (method === "eth_gasPrice") {
				result = `0x${(chainState?.gasPrice ?? 0n).toString(16)}`;
			} else if (method === "eth_chainId") {
				result = "0x7a69";
			} else if (method === "eth_blockNumber") {
				result = head;
			} else if (method === "eth_getBlockByNumber") {
				// the head, two seconds old: what GET /v1/platform/chains reads for head and head age
				result = {
					number: head,
					timestamp: `0x${(Math.floor(Date.now() / 1000) - 2).toString(16)}`,
					hash: `0x${"11".repeat(32)}`,
					parentHash: `0x${"22".repeat(32)}`,
					transactions: [],
					...(chainState && chainState.baseFeePerGas !== null
						? { baseFeePerGas: `0x${chainState.baseFeePerGas.toString(16)}` }
						: {}),
				};
			}
			const answer = () => {
				res.setHeader("content-type", "application/json");
				res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
			};
			const ownerRead =
				method === "eth_call" &&
				(params?.[0]?.data ?? "").slice(0, 10).toLowerCase() ===
					SEL_IS_OWNER_PUBLIC_KEY;
			if (ownerRead && chainState?.ownerReadDelayMs) {
				setTimeout(answer, chainState.ownerReadDelayMs);
			} else {
				answer();
			}
		});
	});
	return new Promise((resolve) => {
		server.listen(0, "127.0.0.1", () => {
			const address = server.address() as { port: number };
			resolve({
				url: `http://127.0.0.1:${address.port}`,
				close: () => new Promise((r) => server.close(() => r())),
			});
		});
	});
}

export type BundlerCall = { method: string; params: unknown[]; url: string };

/** What the mock bundler reports for `giano_executors`: one funded lane in flight, one empty. */
export const MOCK_EXECUTORS = {
	gasPriceWei: "0x3b9aca00",
	laneStuckAfterSeconds: "0x10e",
	executors: [
		{
			address: "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
			balanceWei: "0xde0b6b3a7640000",
			busy: true,
			busySince: "0x6b49d200",
			heldSeconds: "0x5a",
			latestNonce: "0x29",
			pendingNonce: "0x2a",
		},
		{
			address: "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
			balanceWei: "0x0",
			busy: false,
			busySince: null,
			heldSeconds: null,
			latestNonce: "0x0",
			pendingNonce: "0x0",
		},
	],
};

/** Fetch stub for the bundler URL, recording calls (with the URL — per-chain routing is
 *  observable, MC-113) and answering with canned results. */

export function createMockBundlerFetch(results: Record<string, unknown> = {}) {
	const calls: BundlerCall[] = [];
	const fetchImpl: typeof fetch = async (url, init) => {
		const { id, method, params } = JSON.parse(String(init?.body)) as {
			id: number;
			method: string;
			params: unknown[];
		};
		calls.push({ method, params, url: String(url) });
		const result =
			method in results
				? results[method]
				: method === "eth_sendUserOperation"
					? `0x${"ab".repeat(32)}`
					: method === "eth_supportedEntryPoints"
						? ["0x433709009B8330FDa32311DF1C2AFA402eD8D009"]
						: method === "giano_executors"
							? MOCK_EXECUTORS
							: method === "eth_estimateUserOperationGas"
								? {
										preVerificationGas: "0x10000",
										verificationGasLimit: "0xc3500",
										callGasLimit: "0x30000",
									}
								: null;
		return new Response(JSON.stringify({ jsonrpc: "2.0", id, result }), {
			headers: { "content-type": "application/json" },
		});
	};
	return { fetchImpl, calls };
}

export type TestContext = {
	container: StartedPostgreSqlContainer;
	db: Db;
	pool: { end: () => Promise<void> };
	rpc: { url: string; close: () => Promise<void> };
	config: AppConfig;
	app: Awaited<ReturnType<typeof buildApp>>;
	bundlerCalls: BundlerCall[];
	/** The mock chain's owner-set state — what wallet-management verification reads. */
	chainState: MockChainState;
};

const tenantFixtures = parseTenantFixtures(
	JSON.stringify([
		{
			slug: TENANT_A.slug,
			walletOrigin: TENANT_A.walletOrigin,
			rpId: TENANT_A.rpId,
			rpName: TENANT_A.rpName,
			openRegistration: TENANT_A.openRegistration,
			adminKeys: [TENANT_A.adminKey],
			corsOrigins: ["http://dapp-a.localhost:4000"],
			allowedDappOrigins: ["http://dapp-a.localhost:4000"],
		},
		{
			slug: TENANT_B.slug,
			walletOrigin: TENANT_B.walletOrigin,
			rpId: TENANT_B.rpId,
			rpName: TENANT_B.rpName,
			openRegistration: TENANT_B.openRegistration,
			adminKeys: [TENANT_B.adminKey],
		},
	]),
);

export async function startTestStack(
	envOverrides: Record<string, string> = {},
): Promise<TestContext> {
	const container = await new PostgreSqlContainer("postgres:17-alpine").start();
	const databaseUrl = container.getConnectionUri();
	await runMigrations(databaseUrl);

	const chainState = createMockChainState();
	const rpc = await startMockRpc(chainState);
	const { fetchImpl, calls } = createMockBundlerFetch();

	const baseEnv: Record<string, string> = {
		NODE_ENV: "test",
		GIANO_DEPLOYMENT_CLASS: "development",
		GIANO_ENVIRONMENT: "test",
		LOG_LEVEL: "error",
		DATABASE_URL: databaseUrl,
		CHAIN_ID: "31337",
		RPC_URL: rpc.url,
		BUNDLER_URL: "http://bundler.test",
		ENTRYPOINT_ADDRESS: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
		FACTORY_ADDRESS: "0x2222222222222222222222222222222222222222",
		CEREMONY_RATE_LIMIT_PER_MINUTE: "1000",
		USEROP_RATE_LIMIT_PER_MINUTE: "1000",
	};
	// GIANO_CHAINS and the scalar shorthand are mutually exclusive by design: a test that
	// supplies the list gets the scalars dropped rather than a config error.
	if (envOverrides.GIANO_CHAINS) {
		for (const key of [
			"CHAIN_ID",
			"RPC_URL",
			"BUNDLER_URL",
			"ENTRYPOINT_ADDRESS",
			"FACTORY_ADDRESS",
		])
			delete baseEnv[key];
	}
	const config = loadConfig({
		...baseEnv,
		...envOverrides,
	} as NodeJS.ProcessEnv);

	const { db, pool } = createDb(databaseUrl);
	// the local stacks' write path — the same validation and origin-claim checks as a platform admin create
	await loadTenantFixtures(db, tenantFixtures);
	await bootstrapAdmins(db, "test", TEST_ADMINS);
	const app = await buildApp({ config, db, fetchImpl });
	return {
		container,
		db,
		pool,
		rpc,
		config,
		app,
		bundlerCalls: calls,
		chainState,
	};
}

export async function stopTestStack(ctx: TestContext): Promise<void> {
	await ctx.app.close();
	await ctx.pool.end();
	await ctx.rpc.close();
	await stopPostgres(ctx.container);
}

// ── Sponsorship fixtures ───────────────────────────────────────────────────────

/**
 * A deterministic key for the sponsorship signer in tests. `loadConfig` refuses a local key when
 * `GIANO_DEPLOYMENT_CLASS=production`, so this can only ever be a test key.
 */
export const TEST_SPONSORSHIP_SIGNER_KEY =
	"0x0000000000000000000000000000000000000000000000000000000000005160";
export const TEST_PAYMASTER_ADDRESS =
	"0x15a2075f2407427C5dd0BDe9d1966c48BD70E2f2";

/** On-chain values the fake reader reports. Mutable, so a test can move the fee or the balance. */
export type FakePaymasterState = {
	postOpGasAllowance: bigint;
	penaltyBps: bigint;
	defaultFeeWei: bigint;
	feeOverrides: Map<string, bigint>;
	tenantBalances: Map<string, bigint>;
	tenantDeficits: Map<string, bigint>;
	registered: Set<string>;
	/** Registered tenants that are disabled on chain; every other registered one is enabled. */
	disabled: Set<string>;
	/** A tenant's withdrawal address where it is not {@link FAKE_WITHDRAW_ADDRESS}. */
	withdrawAddresses: Map<string, `0x${string}`>;
	treasuryWei: bigint;
	depositWei: bigint;
	paused: boolean;
	/** Set to make every read throw, standing in for an unreachable chain. */
	unreachable: boolean;
};

export function createFakePaymasterState(): FakePaymasterState {
	return {
		postOpGasAllowance: 40_000n,
		penaltyBps: 1000n,
		defaultFeeWei: 100_000_000_000_000n,
		feeOverrides: new Map(),
		tenantBalances: new Map(),
		tenantDeficits: new Map(),
		registered: new Set(),
		disabled: new Set(),
		withdrawAddresses: new Map(),
		treasuryWei: 0n,
		depositWei: 0n,
		paused: false,
		unreachable: false,
	};
}

/**
 * A `PaymasterReader` backed by a plain object rather than a chain.
 *
 * Deliberately not a mock of the *contract* — the contract's own behaviour is covered by the
 * Foundry suite, and the TypeScript↔Solidity boundary by `scripts/verify-authorisation.ts`. What
 * this stands in for is the *chain*, so that service and ledger tests can move a balance or a fee
 * without mining a block.
 */
export const FAKE_WITHDRAW_ADDRESS =
	"0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC" as `0x${string}`;

export function createFakePaymasterReader(state: FakePaymasterState) {
	const guard = () => {
		if (state.unreachable) throw new Error("chain unreachable");
	};
	const tenantState = (tenantId: string) => ({
		registered: state.registered.has(tenantId),
		enabled: state.registered.has(tenantId) && !state.disabled.has(tenantId),
		withdrawAddress:
			state.withdrawAddresses.get(tenantId) ?? FAKE_WITHDRAW_ADDRESS,
		balanceWei: state.tenantBalances.get(tenantId) ?? 0n,
		deficitWei: state.tenantDeficits.get(tenantId) ?? 0n,
	});
	return {
		address: TEST_PAYMASTER_ADDRESS as `0x${string}`,
		async params() {
			guard();
			return {
				postOpGasAllowance: state.postOpGasAllowance,
				penaltyBps: state.penaltyBps,
				defaultFeeWei: state.defaultFeeWei,
			};
		},
		async feeFor(tenantId: string) {
			guard();
			return state.feeOverrides.get(tenantId) ?? state.defaultFeeWei;
		},
		async tenant(tenantId: string) {
			guard();
			return {
				...tenantState(tenantId),
				feeWei: state.feeOverrides.get(tenantId) ?? state.defaultFeeWei,
			};
		},
		/** The fake keeps no history: a read at any block is the current state. */
		async tenantAt(tenantId: string) {
			guard();
			return tenantState(tenantId);
		},
		async roster() {
			guard();
			return [...state.registered].map((tenantId) => ({
				tenantId: tenantId as `0x${string}`,
				...tenantState(tenantId),
			}));
		},
		async treasury() {
			guard();
			return state.treasuryWei;
		},
		async deposit() {
			guard();
			return state.depositWei;
		},
		async isSigner() {
			guard();
			return true;
		},
		async paused() {
			guard();
			return state.paused;
		},
		async blockNumber() {
			return 100n;
		},
	};
}

export type SponsorshipTestContext = TestContext & {
	paymasterState: FakePaymasterState;
};

/** A stack with gas sponsorship enabled and the chain faked out. */
export async function startSponsorshipStack(
	envOverrides: Record<string, string> = {},
): Promise<SponsorshipTestContext> {
	const container = await new PostgreSqlContainer("postgres:17-alpine").start();
	const databaseUrl = container.getConnectionUri();
	await runMigrations(databaseUrl);

	const chainState = createMockChainState();
	const rpc = await startMockRpc(chainState);
	const { fetchImpl, calls } = createMockBundlerFetch();
	const paymasterState = createFakePaymasterState();

	const config = loadConfig({
		NODE_ENV: "test",
		GIANO_DEPLOYMENT_CLASS: "development",
		GIANO_ENVIRONMENT: "test",
		LOG_LEVEL: "error",
		DATABASE_URL: databaseUrl,
		CHAIN_ID: "31337",
		RPC_URL: rpc.url,
		BUNDLER_URL: "http://bundler.test",
		ENTRYPOINT_ADDRESS: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
		FACTORY_ADDRESS: "0x2222222222222222222222222222222222222222",
		CEREMONY_RATE_LIMIT_PER_MINUTE: "1000",
		USEROP_RATE_LIMIT_PER_MINUTE: "1000",
		SPONSORSHIP_ENABLED: "true",
		SPONSORSHIP_PAYMASTER_ADDRESS: TEST_PAYMASTER_ADDRESS,
		SPONSORSHIP_SIGNER_KIND: "local",
		SPONSORSHIP_SIGNER_KEY_REF: TEST_SPONSORSHIP_SIGNER_KEY,
		SPONSORSHIP_RATE_LIMIT_PER_MINUTE: "10000",
		...envOverrides,
	} as NodeJS.ProcessEnv);

	const { db, pool } = createDb(databaseUrl);
	await loadTenantFixtures(db, tenantFixtures);
	await bootstrapAdmins(db, "test", TEST_ADMINS);
	const app = await buildApp({
		config,
		db,
		fetchImpl,
		paymasterReader: createFakePaymasterReader(paymasterState),
	});
	return {
		container,
		db,
		pool,
		rpc,
		config,
		app,
		bundlerCalls: calls,
		chainState,
		paymasterState,
	};
}

// ── Platform admin fixtures ──────────────────────────────────────────────────────────

/** anvil's default accounts 0–2: two listed platform admins and one stranger. */
export const ADMIN = privateKeyToAccount(
	"0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
);
export const SECOND_ADMIN = privateKeyToAccount(
	"0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
);
export const STRANGER = privateKeyToAccount(
	"0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
);
export type AdminAccount = typeof ADMIN;

/** Platform admin limits high enough not to trip in a suite. Every test stack has the two platform admins below. */
export const PLATFORM_ENV = {
	PLATFORM_RATE_LIMIT_PER_MINUTE: "1000",
};

/** The suite's platform admins, written the way the init step writes an environment's bootstrap list. */
export const TEST_ADMINS = [
	{ id: "admin-test", address: ADMIN.address },
	{ id: "admin-second", address: SECOND_ADMIN.address },
];

/** Signs in the way the console does: challenge, personal_sign, verify. Returns the session token. */
export async function platformSignIn(
	app: TestContext["app"],
	account: AdminAccount = ADMIN,
): Promise<string> {
	const challenge = await app.inject({
		method: "POST",
		url: "/v1/platform/auth/challenge",
		payload: { address: account.address, chainId: 31337 },
	});
	const { message } = challenge.json() as { message: string };
	const verify = await app.inject({
		method: "POST",
		url: "/v1/platform/auth/verify",
		payload: { message, signature: await account.signMessage({ message }) },
	});
	if (verify.statusCode !== 200)
		throw new Error(
			`admin sign-in failed: ${verify.statusCode} ${verify.body}`,
		);
	return (verify.json() as { token: string }).token;
}
