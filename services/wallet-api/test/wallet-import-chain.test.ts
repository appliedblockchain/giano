import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import {
	type Address,
	concat,
	createPublicClient,
	createWalletClient,
	encodeAbiParameters,
	encodeFunctionData,
	getAddress,
	type Hex,
	http,
	type PublicClient,
	parseAbi,
	parseEther,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { foundry } from "viem/chains";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
	accountCodeOf,
	checkImportable,
	checkImportComplete,
	entryPointOf,
	factoryImplementationOf,
	GIANO_PROXY_RUNTIME_CODE,
	implementationOf,
} from "../src/services/import-check.js";
import {
	startTestStack,
	stopTestStack,
	TENANT_A,
	type TestContext,
} from "./setup.js";
import {
	createAuthenticator,
	makeAuthenticationResponse,
	makeRegistrationResponse,
} from "./webauthn-fixtures.js";

/**
 * The wallet-import chain checks against a real chain: the committed devnet state (Next Gen
 * factory, implementation and EntryPoint v0.9) plus the first-generation factory and
 * implementation (e2e/devnet/legacy), deployed here at their committed addresses. The legacy account is owned by an
 * Ethereum address rather than a passkey, so the owner can run the B2 batch itself
 * (`executeBatch` is open to owners), with no EntryPoint v0.7 involved: what is under test is how
 * wallet-api reads an account before and after the upgrade, not the v0.7 path, which the B2 demo
 * and the e2e migration spec cover.
 */

const repoRoot = path.resolve(import.meta.dirname, "..", "..", "..");
const STATE_PATH = path.join(repoRoot, "e2e", "devnet", "state.json");
const LEGACY_CONTRACTS = path.join(
	repoRoot,
	"e2e",
	"devnet",
	"legacy",
	"contracts.json",
);
const ANVIL_PORT = 8549;
/** The pinned foundry image the devnet state is generated with (see paymaster-chain.test.ts). */
const ANVIL_IMAGE =
	"ghcr.io/foundry-rs/foundry@sha256:8347b728d5d393dac1c018691b36f506d23b9dcd78341d40ea0fcb11c3a19cdd"; // v1.7.1
const ANVIL_CONTAINER = "giano-wallet-import-chain-test";
export const IMPORT_CHAIN_RPC_URL = `http://127.0.0.1:${ANVIL_PORT}`;
const CHAIN_ID = 31337;

/** Anvil account 0, the deployer. */
const DEPLOYER = privateKeyToAccount(
	"0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
);
/** Anvil account 6: the legacy account's owner, unused by anything in the baked state. */
const LEGACY_OWNER = privateKeyToAccount(
	"0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
);

type DevnetAddresses = {
	factory: Address;
	implementation: Address;
	entryPoint: Address;
};

const walletAbi = parseAbi([
	"function executeBatch((address target, uint256 value, bytes data)[] calls)",
	"function addOwnerPublicKey(bytes32 x, bytes32 y)",
	"function upgradeToAndCall(address newImplementation, bytes data) payable",
]);
const factoryAbi = parseAbi([
	"function createAccount(bytes[] owners, uint256 nonce) payable returns (address)",
	"function getAddress(bytes[] owners, uint256 nonce) view returns (address)",
]);

const hasState = fs.existsSync(STATE_PATH);
if (!hasState)
	console.warn(
		`SKIPPING the wallet-import chain suite: ${STATE_PATH} is missing.\n` +
			"Generate it with `pnpm --filter @appliedblockchain/giano-e2e devnet:generate`.",
	);

export type ImportChain = {
	client: PublicClient;
	devnet: DevnetAddresses;
	legacy: { implementation: Address; factory: Address };
	/** Deploys an account owned by `LEGACY_OWNER` through `factory`, with a fresh nonce. */
	createAccount: (factory: Address) => Promise<Address>;
	/** The B2 batch, sent by the legacy owner: add `key` (optional) and upgrade to Next Gen. */
	migrate: (
		account: Address,
		key: { x: Hex; y: Hex } | null,
		upgrade?: boolean,
	) => Promise<void>;
};

let nonce = 0n;

/** Starts the pinned anvil on the committed devnet state and adds the legacy contracts. */
export async function startImportChain(): Promise<ImportChain> {
	spawnSync("docker", ["rm", "-f", ANVIL_CONTAINER], { stdio: "ignore" });
	const started = spawnSync(
		"docker",
		[
			"run",
			"-d",
			"--name",
			ANVIL_CONTAINER,
			"-p",
			`${ANVIL_PORT}:8545`,
			"-v",
			`${STATE_PATH}:/devnet/state.json:ro`,
			"--entrypoint",
			"anvil",
			ANVIL_IMAGE,
			"--host",
			"0.0.0.0",
			"--chain-id",
			String(CHAIN_ID),
			"--load-state",
			"/devnet/state.json",
			"--silent",
		],
		{ encoding: "utf8" },
	);
	if (started.status !== 0)
		throw new Error(
			`could not start the pinned anvil (is Docker running?):\n${started.stderr ?? ""}`,
		);

	const chain = { ...foundry, id: CHAIN_ID };
	const client = createPublicClient({
		chain,
		transport: http(IMPORT_CHAIN_RPC_URL),
		pollingInterval: 50,
	}) as PublicClient;
	for (let i = 0; i < 120; i++) {
		try {
			await client.getBlockNumber();
			break;
		} catch {
			await new Promise((resolve) => setTimeout(resolve, 250));
		}
	}

	const devnet = JSON.parse(
		fs.readFileSync(STATE_PATH.replace("state.json", "addresses.json"), "utf8"),
	) as DevnetAddresses;
	const deployer = createWalletClient({
		account: DEPLOYER,
		chain,
		transport: http(IMPORT_CHAIN_RPC_URL),
	});
	const owner = createWalletClient({
		account: LEGACY_OWNER,
		chain,
		transport: http(IMPORT_CHAIN_RPC_URL),
	});
	await client.request({
		method: "anvil_setBalance" as never,
		params: [
			LEGACY_OWNER.address,
			`0x${parseEther("10").toString(16)}`,
		] as never,
	});

	// The first-generation contracts, through the deterministic-deployment proxy, exactly as the
	// e2e stack's `legacy` profile deploys them (e2e/devnet/legacy/deploy.mjs).
	const legacy = JSON.parse(fs.readFileSync(LEGACY_CONTRACTS, "utf8")) as {
		deploymentProxy: Address;
		contracts: Record<string, { address: Address; salt: Hex; initCode: Hex }>;
	};
	const proxyCode = await client.getCode({ address: legacy.deploymentProxy });
	if (!proxyCode || proxyCode === "0x")
		await client.request({
			method: "anvil_setCode" as never,
			params: [
				legacy.deploymentProxy,
				"0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3",
			] as never,
		});
	const deploy = async (name: string) => {
		const { address, salt, initCode } = legacy.contracts[name];
		const hash = await deployer.sendTransaction({
			to: legacy.deploymentProxy,
			data: concat([salt, initCode]),
		});
		await client.waitForTransactionReceipt({ hash });
		const code = await client.getCode({ address });
		if (!code || code === "0x") throw new Error(`${name} not at ${address}`);
		return getAddress(address);
	};
	const legacyImplementation = await deploy("legacyWalletImplementation");
	const legacyFactory = await deploy("legacyFactory");

	const ownerBytes = encodeAbiParameters(
		[{ type: "address" }],
		[LEGACY_OWNER.address],
	);
	const send = async (to: Address, data: Hex) => {
		const hash = await owner.sendTransaction({ to, data });
		const receipt = await client.waitForTransactionReceipt({ hash });
		if (receipt.status !== "success") throw new Error(`reverted: ${hash}`);
	};

	return {
		client,
		devnet,
		legacy: { implementation: legacyImplementation, factory: legacyFactory },
		async createAccount(factory) {
			nonce += 1n;
			const address = await client.readContract({
				address: factory,
				abi: factoryAbi,
				functionName: "getAddress",
				args: [[ownerBytes], nonce],
			});
			await send(
				factory,
				encodeFunctionData({
					abi: factoryAbi,
					functionName: "createAccount",
					args: [[ownerBytes], nonce],
				}),
			);
			return address;
		},
		async migrate(account, key, upgrade = true) {
			const calls: { target: Address; value: bigint; data: Hex }[] = [];
			if (key)
				calls.push({
					target: account,
					value: 0n,
					data: encodeFunctionData({
						abi: walletAbi,
						functionName: "addOwnerPublicKey",
						args: [key.x, key.y],
					}),
				});
			if (upgrade)
				calls.push({
					target: account,
					value: 0n,
					data: encodeFunctionData({
						abi: walletAbi,
						functionName: "upgradeToAndCall",
						args: [devnet.implementation, "0x"],
					}),
				});
			await send(
				account,
				encodeFunctionData({
					abi: walletAbi,
					functionName: "executeBatch",
					args: [calls],
				}),
			);
		},
	};
}

export function stopImportChain() {
	spawnSync("docker", ["rm", "-f", ANVIL_CONTAINER], { stdio: "ignore" });
}

/** A P-256 key as two 32-byte words, the way an owner public key is stored. */
export const keyFrom = (x: Buffer, y: Buffer) => ({
	x: `0x${x.toString("hex")}` as Hex,
	y: `0x${y.toString("hex")}` as Hex,
});

describe.skipIf(!hasState)("wallet-import chain checks", () => {
	let chain: ImportChain;

	beforeAll(async () => {
		chain = await startImportChain();
	}, 120_000);

	afterAll(() => stopImportChain());

	it("both factories deploy the same ERC-1967 proxy, which is the constant wallet-api compares with", async () => {
		const legacyAccount = await chain.createAccount(chain.legacy.factory);
		const nextGenAccount = await chain.createAccount(chain.devnet.factory);
		for (const account of [legacyAccount, nextGenAccount]) {
			expect(
				(await chain.client.getCode({ address: account }))?.toLowerCase(),
			).toBe(GIANO_PROXY_RUNTIME_CODE);
			expect(await accountCodeOf(chain.client, account)).toBe("giano-proxy");
		}
	});

	it("reads code, implementation and EntryPoint", async () => {
		const account = await chain.createAccount(chain.legacy.factory);
		expect(await accountCodeOf(chain.client, LEGACY_OWNER.address)).toBe(
			"none",
		);
		expect(await accountCodeOf(chain.client, chain.devnet.factory)).toBe(
			"other",
		);
		expect(await implementationOf(chain.client, account)).toBe(
			chain.legacy.implementation,
		);
		expect(
			await factoryImplementationOf(chain.client, chain.devnet.factory),
		).toBe(chain.devnet.implementation);
		// Legacy Giano accepts operations from EntryPoint v0.7 only.
		expect(await entryPointOf(chain.client, account)).toBe(
			"0x0000000071727De22E5E9d8BAf0edAc6f37da032",
		);
	});

	it("an import opens only for a deployed Giano proxy", async () => {
		const account = await chain.createAccount(chain.legacy.factory);
		expect(await checkImportable(chain.client, account)).toEqual({ ok: true });
		expect(await checkImportable(chain.client, LEGACY_OWNER.address)).toEqual({
			ok: false,
			reason: "import-not-deployed",
		});
		expect(await checkImportable(chain.client, chain.devnet.factory)).toEqual({
			ok: false,
			reason: "import-not-giano-proxy",
		});
	});

	it("completion passes only after the upgrade and the key's addition", async () => {
		const account = await chain.createAccount(chain.legacy.factory);
		const key = {
			x: `0x${"11".repeat(32)}` as Hex,
			y: `0x${"22".repeat(32)}` as Hex,
		};
		const check = () =>
			checkImportComplete(chain.client, {
				address: account,
				factory: chain.devnet.factory,
				entryPoint: chain.devnet.entryPoint,
				publicKeyX: key.x,
				publicKeyY: key.y,
			});

		expect(await check()).toEqual({ ok: false, reason: "import-not-upgraded" });
		await chain.migrate(account, null);
		expect(await implementationOf(chain.client, account)).toBe(
			chain.devnet.implementation,
		);
		expect(await check()).toEqual({
			ok: false,
			reason: "import-key-not-owner",
		});
		// The Next Gen implementation accepts owner calls the same way, so the key can follow.
		await chain.migrate(account, key, false);
		expect(await check()).toEqual({ ok: true });
	});

	it("an unreachable chain is unknown, not a refusal", async () => {
		const offline = createPublicClient({
			transport: http("http://127.0.0.1:9"),
		}) as PublicClient;
		const account = `0x${"11".repeat(20)}` as Address;
		expect(await checkImportable(offline, account)).toEqual({
			ok: false,
			reason: "chain-unavailable",
		});
	});
});

/**
 * The whole import through wallet-api's routes, with the real chain behind it: a first-generation
 * account, the slot, the passkey deposit, the refusal before the upgrade, the B2 batch, completion,
 * sign-in, and an operation from the imported address through the relay. Sponsorship needs the
 * real paymaster and bundler, so the e2e migration spec covers it.
 */
describe.skipIf(!hasState)(
	"wallet import through the API on a real chain",
	() => {
		let chain: ImportChain;
		let ctx: TestContext;
		const ORIGIN = TENANT_A.walletOrigin;
		const admin = { authorization: `Bearer ${TENANT_A.adminKey}` };

		beforeAll(async () => {
			chain = await startImportChain();
			ctx = await startTestStack({
				RPC_URL: IMPORT_CHAIN_RPC_URL,
				FACTORY_ADDRESS: chain.devnet.factory,
				ENTRYPOINT_ADDRESS: chain.devnet.entryPoint,
			});
		}, 180_000);

		afterAll(async () => {
			if (ctx) await stopTestStack(ctx);
			stopImportChain();
		});

		it("a legacy account upgraded in place becomes the user's Giano wallet", async () => {
			const address = await chain.createAccount(chain.legacy.factory);
			const externalUserId = "client-alice";

			const opened = await ctx.app.inject({
				method: "POST",
				url: "/v1/admin/wallet-imports",
				headers: admin,
				payload: {
					externalUserId,
					walletAddress: address,
					chainId: CHAIN_ID,
					returnOrigin: "http://dapp-a.localhost:4000",
				},
			});
			expect(opened.statusCode).toBe(201);
			const { id, claimCode } = opened.json() as {
				id: string;
				claimCode: string;
			};

			const claimed = await ctx.app.inject({
				method: "POST",
				url: "/v1/wallet-imports/claim",
				headers: { origin: ORIGIN },
				payload: { claimCode },
			});
			expect(claimed.statusCode).toBe(200);
			const auth = createAuthenticator();
			const filled = await ctx.app.inject({
				method: "POST",
				url: "/v1/wallet-imports/claim/fill",
				headers: { origin: ORIGIN },
				payload: {
					claimCode,
					response: makeRegistrationResponse(auth, {
						challenge: (claimed.json() as { challenge: string }).challenge,
						origin: ORIGIN,
						rpId: TENANT_A.rpId,
					}),
				},
			});
			expect(filled.statusCode).toBe(200);
			const key = keyFrom(auth.publicKeyX, auth.publicKeyY);

			const complete = () =>
				ctx.app.inject({
					method: "POST",
					url: `/v1/admin/wallet-imports/${id}/complete`,
					headers: admin,
					payload: {},
				});
			const early = await complete();
			expect(early.statusCode).toBe(409);
			expect(early.json().error).toBe("import-not-upgraded");

			// The B2 batch, signed by the legacy owner: add the Giano passkey, upgrade to Next Gen.
			await chain.migrate(address, key);
			const done = await complete();
			expect(done.statusCode).toBe(200);
			expect(done.json().walletAddress).toBe(address);

			const options = await ctx.app.inject({
				method: "POST",
				url: "/v1/webauthn/options",
				headers: { origin: ORIGIN },
				payload: { externalUserId, kind: "authentication" },
			});
			const verified = await ctx.app.inject({
				method: "POST",
				url: "/v1/webauthn/authentication/verify",
				headers: { origin: ORIGIN },
				payload: {
					response: makeAuthenticationResponse(auth, {
						challenge: (options.json() as { challenge: string }).challenge,
						origin: ORIGIN,
						rpId: TENANT_A.rpId,
					}),
				},
			});
			expect(verified.statusCode).toBe(200);
			const token = (verified.json() as { session: { token: string } }).session
				.token;
			const session = { origin: ORIGIN, authorization: `Bearer ${token}` };
			const me = await ctx.app.inject({
				method: "GET",
				url: "/v1/me",
				headers: session,
			});
			expect(me.json().walletAddress).toBe(address);

			// The relay binds an operation's sender to the session's wallet: the imported address.
			const relayed = await ctx.app.inject({
				method: "POST",
				url: "/v1/userops",
				headers: session,
				payload: {
					userOperation: {
						sender: address,
						nonce: "0x0",
						callData: encodeFunctionData({
							abi: gianoSmartWalletAbi,
							functionName: "execute",
							args: ["0x3333333333333333333333333333333333333333", 0n, "0x"],
						}),
						callGasLimit: "0x30000",
						verificationGasLimit: "0x30000",
						preVerificationGas: "0x10000",
						maxFeePerGas: "0x3b9aca00",
						maxPriorityFeePerGas: "0x3b9aca00",
						signature: "0x1234",
					},
				},
			});
			expect(relayed.statusCode).toBe(200);
			const sent = ctx.bundlerCalls.find(
				(call) => call.method === "eth_sendUserOperation",
			);
			expect(sent?.params[0]).toMatchObject({ sender: address });
		});
	},
);
