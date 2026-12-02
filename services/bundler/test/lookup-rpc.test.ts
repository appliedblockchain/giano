import { type Address, parseEther } from "viem";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
	anvilAvailable,
	type Bundler,
	type Devnet,
	executeCall,
	rpc,
	startBundler,
	startDevnet,
} from "./harness.js";
import { createOps } from "./ops.js";

/**
 * `bundler.lookupRpcUrl`: the receipt and by-hash lookups read through their own RPC, while
 * submission and estimation keep the chain's. Here the lookup RPC is a second node of the same chain
 * ID that never sees the bundler's transactions, so a lookup finds nothing while everything else
 * works: proof that the lookups use it and nothing else does. A lookup RPC that is unreachable or
 * serves another chain keeps the chain from going ready.
 */

const UNKNOWN = `0x${"cd".repeat(32)}`;
const recipient: Address = "0x000000000000000000000000000000000000dEaD";

/** The chain's reason for waiting, once its first connection attempt has finished. */
async function waitingFor(bundler: Bundler, chainId: number) {
	for (let i = 0; !bundler.registry.get(chainId)?.waitingFor; i++) {
		if (i > 200) throw new Error(`chain ${chainId} never reported a reason`);
		await new Promise((resolve) => setTimeout(resolve, 25));
	}
	return bundler.registry.get(chainId);
}

describe.skipIf(!anvilAvailable)("lookups on their own RPC", () => {
	let devnet: Devnet;
	let lookupNode: Devnet;
	let otherChain: Devnet;
	let unreachableLookup: Devnet;
	let bundler: Bundler;

	beforeAll(async () => {
		[devnet, lookupNode, otherChain, unreachableLookup] = await Promise.all([
			startDevnet(31339),
			startDevnet(31339),
			startDevnet(31338),
			startDevnet(31337),
		]);
		bundler = await startBundler(devnet, {
			lookupRpcUrl: lookupNode.rpcUrl,
			extraChains: [
				{
					chainId: otherChain.chainId,
					name: "lookup RPC on another chain",
					rpcUrl: otherChain.rpcUrl,
					entryPoint: otherChain.entryPoint,
					chainType: "default",
					maxBlockRange: 2000n,
					lookupRpcUrl: devnet.rpcUrl,
				},
				{
					chainId: unreachableLookup.chainId,
					name: "lookup RPC unreachable",
					rpcUrl: unreachableLookup.rpcUrl,
					entryPoint: unreachableLookup.entryPoint,
					chainType: "default",
					maxBlockRange: 2000n,
					lookupRpcUrl: "http://127.0.0.1:1",
				},
			],
		});
	});
	afterAll(async () => {
		await bundler?.stop();
		for (const node of [devnet, lookupNode, otherChain, unreachableLookup])
			node?.stop();
	});

	it("estimates and submits through the chain's RPC, and looks up through bundler.lookupRpcUrl", async () => {
		const ops = createOps(devnet, bundler.url);
		const sender = (await ops.draft(3n, "0x", false)).sender as Address;
		await devnet.test.setBalance({ address: sender, value: parseEther("1") });
		const { op, hash } = await ops.prepare(3n, executeCall(recipient, 1n));
		expect(
			(await rpc(bundler.url, "eth_sendUserOperation", [op, devnet.entryPoint]))
				.result,
		).toBe(hash);
		for (let i = 0; bundler.submitter.get(hash)?.status !== "included"; i++) {
			if (i > 200) throw new Error("the operation was never included");
			await new Promise((resolve) => setTimeout(resolve, 25));
		}
		// Included on the chain, yet the lookup node never saw it.
		for (const method of [
			"eth_getUserOperationReceipt",
			"eth_getUserOperationByHash",
		]) {
			const response = await rpc(bundler.url, method, [hash]);
			expect(response.error).toBeUndefined();
			expect(response.result).toBeNull();
		}
		expect(
			(await rpc(bundler.url, "eth_getUserOperationReceipt", [UNKNOWN])).result,
		).toBeNull();
	});

	it("keeps a chain waiting while its lookup RPC serves another chain", async () => {
		const entry = await waitingFor(bundler, otherChain.chainId);
		expect(entry?.status).toBe("connecting");
		expect(entry?.waitingFor).toBe(
			`the lookup RPC reports chain ${devnet.chainId}`,
		);
	});

	it("keeps a chain waiting while its lookup RPC is unreachable", async () => {
		const entry = await waitingFor(bundler, unreachableLookup.chainId);
		expect(entry?.status).toBe("connecting");
		expect(entry?.waitingFor).toBe("the lookup RPC is unreachable");
	});
});
