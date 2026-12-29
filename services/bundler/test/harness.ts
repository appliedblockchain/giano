import assert from "node:assert";
import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import type { Server } from "node:http";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import { pino } from "pino";
import {
	type Abi,
	type Address,
	createPublicClient,
	createTestClient,
	createWalletClient,
	encodeFunctionData,
	getAddress,
	type Hex,
	http,
	type PublicClient,
	parseEther,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { foundry as anvilChain } from "viem/chains";
import { type ChainConfig, DEFAULT_ENTRYPOINT } from "../src/config.js";
import { createMetrics } from "../src/metrics.js";
import { type ChainRegistry, createChainRegistry } from "../src/registry.js";
import { createRpcServer } from "../src/rpc.js";
import type { Submitter } from "../src/submitter.js";

const require = createRequire(import.meta.url);
const artifact = (name: string) =>
	require(`@account-abstraction/contracts/artifacts/${name}.json`) as {
		abi: Abi;
		bytecode: Hex;
	};

/** Anvil's deterministic accounts: 0 deploys, 1 executes, 2 signs sponsorships, 3 owns the test accounts. */
export const KEYS = {
	deployer:
		"0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
	executor:
		"0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
	sponsor: "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
	owner: "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
} as const satisfies Record<string, Hex>;

export const anvilAvailable = spawnSync("anvil", ["--version"]).status === 0;

export type Devnet = {
	chainId: number;
	rpcUrl: string;
	client: PublicClient;
	test: ReturnType<typeof createTestClient>;
	wallet: ReturnType<typeof createWalletClient>;
	entryPoint: Address;
	factory: Address;
	paymaster: Address;
	stop: () => void;
};

export async function startDevnet(chainId = 31337): Promise<Devnet> {
	const port = 20_000 + Math.floor(Math.random() * 20_000);
	const anvil: ChildProcess = spawn(
		"anvil",
		["--port", String(port), "--silent", "--chain-id", String(chainId)],
		{ stdio: "ignore" },
	);
	const rpcUrl = `http://127.0.0.1:${port}`;
	const foundry = { ...anvilChain, id: chainId };
	const client = createPublicClient({
		chain: foundry,
		transport: http(rpcUrl),
	}) as PublicClient;
	for (let i = 0; ; i++) {
		try {
			await client.getChainId();
			break;
		} catch (error) {
			if (i > 100) throw error;
			await new Promise((resolve) => setTimeout(resolve, 100));
		}
	}
	const deployer = privateKeyToAccount(KEYS.deployer);
	const wallet = createWalletClient({
		account: deployer,
		chain: foundry,
		transport: http(rpcUrl),
	});
	const test = createTestClient({
		mode: "anvil",
		chain: foundry,
		transport: http(rpcUrl),
	});

	const deploy = async (name: string, args: unknown[] = []) => {
		const { abi, bytecode } = artifact(name);
		const hash = await wallet.deployContract({
			abi,
			bytecode,
			args,
			account: deployer,
			chain: foundry,
		});
		const receipt = await client.waitForTransactionReceipt({ hash });
		assert(receipt.contractAddress, `${name} deployment created no contract`);
		return getAddress(receipt.contractAddress);
	};

	// Deploy canonically: v0.9 SenderCreator authenticates its EntryPoint via an immutable.
	const deploymentModule = new URL(
		"../../../packages/contracts/deploy/local.ts",
		import.meta.url,
	).href;
	const { installEntryPoint } = await import(deploymentModule);
	await installEntryPoint(client, test, deployer.address, () => {});

	const entryPoint = DEFAULT_ENTRYPOINT;

	const factory = await deploy("SimpleAccountFactory", [entryPoint]);
	const paymaster = await deploy("VerifyingPaymaster", [
		entryPoint,
		privateKeyToAccount(KEYS.sponsor).address,
	]);
	const { abi: paymasterAbi } = artifact("VerifyingPaymaster");
	await client.waitForTransactionReceipt({
		hash: await wallet.writeContract({
			address: paymaster,
			abi: paymasterAbi,
			functionName: "deposit",
			args: [],
			value: parseEther("10"),
			account: deployer,
			chain: foundry,
		}),
	});

	return {
		chainId,
		rpcUrl,
		client,
		test,
		wallet,
		entryPoint,
		factory,
		paymaster,
		stop: () => anvil.kill(),
	};
}

export type Bundler = {
	/** The first chain's endpoint, `<base>/<chainId>`. */
	url: string;
	base: string;
	/** The first chain's submitter. */
	submitter: Submitter;
	registry: ChainRegistry;
	stop: () => Promise<void>;
};

/**
 * One bundler process serving every devnet given, plus any extra chain configs (to test a chain
 * that never becomes ready). Resolves once the devnets' chains are ready.
 */
export async function startBundler(
	devnets: Devnet | Devnet[],
	options: {
		resubmitTimeoutMs?: number;
		maxReplacements?: number;
		extraChains?: ChainConfig[];
		/** `bundler.lookupRpcUrl` for every devnet chain. Absent: the lookups read the devnet itself. */
		lookupRpcUrl?: string;
		/** BUNDLER_AUTH_TOKEN. Absent: the JSON-RPC surface is open, as when the variable is unset. */
		authToken?: string;
	} = {},
): Promise<Bundler> {
	const list = Array.isArray(devnets) ? devnets : [devnets];
	const log = pino({ level: process.env.BUNDLER_TEST_LOG ?? "silent" });
	const metrics = createMetrics();
	const registry = createChainRegistry({
		chains: [
			...list.map((devnet) => ({
				chainId: devnet.chainId,
				name: `devnet ${devnet.chainId}`,
				rpcUrl: devnet.rpcUrl,
				entryPoint: devnet.entryPoint,
				chainType: "default" as const,
				maxBlockRange: 2000n,
				lookupRpcUrl: options.lookupRpcUrl,
				// As a deployment's chain document resolves it: the chain's own factory, and no other.
				trustedFactories: [devnet.factory],
			})),
			...(options.extraChains ?? []),
		],
		executors: [privateKeyToAccount(KEYS.executor)],
		resubmitTimeoutMs: options.resubmitTimeoutMs ?? 60_000,
		maxReplacements: options.maxReplacements ?? 3,
		minPriorityFeePercent: 50,
		pollIntervalMs: 50,
		retryMs: 100,
		log,
		metrics,
	});
	registry.start();
	for (const devnet of list) {
		for (let i = 0; !registry.get(devnet.chainId)?.services; i++) {
			if (i > 200)
				throw new Error(`chain ${devnet.chainId} never became ready`);
			await new Promise((resolve) => setTimeout(resolve, 25));
		}
	}
	const server: Server = createRpcServer({
		registry,
		metrics,
		log,
		authToken: options.authToken,
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const { port } = server.address() as AddressInfo;
	const base = `http://127.0.0.1:${port}`;
	const services = registry.get(list[0].chainId)?.services;
	assert(services, `chain ${list[0].chainId} has no services`);
	return {
		url: `${base}/${list[0].chainId}`,
		base,
		submitter: services.submitter,
		registry,
		stop: () =>
			new Promise((resolve) => {
				registry.stop();
				server.close(() => resolve());
			}),
	};
}

let rpcId = 0;
export async function rpc<T = unknown>(
	url: string,
	method: string,
	params: unknown[] = [],
	headers: Record<string, string> = {},
): Promise<{ result?: T; error?: { code: number; message: string } }> {
	const response = await fetch(url, {
		method: "POST",
		headers: { "content-type": "application/json", ...headers },
		body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params }),
	});
	return response.json() as never;
}

export const simpleAccountAbi = artifact("SimpleAccount").abi;
export const simpleAccountFactoryAbi = artifact("SimpleAccountFactory").abi;
export const verifyingPaymasterAbi = artifact("VerifyingPaymaster").abi;

export const executeCall = (to: Address, value: bigint, data: Hex = "0x") =>
	encodeFunctionData({
		abi: simpleAccountAbi,
		functionName: "execute",
		args: [to, value, data],
	});
