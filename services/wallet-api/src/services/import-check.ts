import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import {
	type Address,
	getAddress,
	type Hex,
	type PublicClient,
	parseAbi,
} from "viem";
import { isOwnerPublicKeyOnChain } from "./owner-check.js";

/**
 * On-chain reads for a wallet import: is an existing account a Giano wallet, which implementation
 * does it run, and does it list a given key as an owner. The import binds an address wallet-api
 * did not derive, so these reads are the whole of the evidence that the address is a Next Gen Giano
 * wallet the imported key controls. Nothing is taken from the caller.
 *
 * Each read returns `null` when the chain cannot answer, as owner-check does. Callers treat null
 * as "unknown", never as "no".
 */

/**
 * The runtime code of every account a Giano factory deploys: Solady's `LibClone` ERC-1967 proxy
 * (`createDeterministicERC1967`). It delegates to the implementation in the standard ERC-1967
 * slot and embeds no address, so it is the same bytes for every account. A first-generation
 * factory and the Next Gen factory deploy identical code; a test checks both
 * (test/wallet-import-chain.test.ts).
 */
export const GIANO_PROXY_RUNTIME_CODE: Hex =
	"0x363d3d373d3d363d7f360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc545af43d6000803e6038573d6000fd5b3d6000f3";

/** `bytes32(uint256(keccak256("eip1967.proxy.implementation")) - 1)`. */
export const ERC1967_IMPLEMENTATION_SLOT: Hex =
	"0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

const factoryAbi = parseAbi([
	"function implementation() view returns (address)",
]);

export type AccountCode = "none" | "giano-proxy" | "other";

/** What the account's code is: nothing, the Giano ERC-1967 proxy, or anything else. */
export async function accountCodeOf(
	client: PublicClient,
	address: Address,
): Promise<AccountCode | null> {
	try {
		const code = await client.getCode({ address });
		if (!code || code === "0x") return "none";
		return code.toLowerCase() === GIANO_PROXY_RUNTIME_CODE
			? "giano-proxy"
			: "other";
	} catch {
		return null;
	}
}

/** The implementation an ERC-1967 proxy delegates to, read from its storage slot. */
export async function implementationOf(
	client: PublicClient,
	address: Address,
): Promise<Address | null> {
	try {
		const word = await client.getStorageAt({
			address,
			slot: ERC1967_IMPLEMENTATION_SLOT,
		});
		if (!word) return null;
		return getAddress(`0x${word.slice(-40)}`);
	} catch {
		return null;
	}
}

/** The implementation a Giano factory clones for new accounts. */
export async function factoryImplementationOf(
	client: PublicClient,
	factory: Address,
): Promise<Address | null> {
	try {
		return await client.readContract({
			address: factory,
			abi: factoryAbi,
			functionName: "implementation",
		});
	} catch {
		return null;
	}
}

/** The EntryPoint a Giano wallet accepts operations from. */
export async function entryPointOf(
	client: PublicClient,
	address: Address,
): Promise<Address | null> {
	try {
		return await client.readContract({
			address,
			abi: gianoSmartWalletAbi,
			functionName: "entryPoint",
		});
	} catch {
		return null;
	}
}

/** Why an account cannot be bound yet. Each maps to an API error code of the same name. */
export type ImportRefusal =
	| "import-not-deployed"
	| "import-not-giano-proxy"
	| "import-not-upgraded"
	| "import-wrong-entry-point"
	| "import-key-not-owner";

export type ImportCheck =
	| { ok: true }
	| { ok: false; reason: ImportRefusal }
	| { ok: false; reason: "chain-unavailable" };

/** The open-time check: the address holds a Giano proxy on this chain. */
export async function checkImportable(
	client: PublicClient,
	address: Address,
): Promise<ImportCheck> {
	const code = await accountCodeOf(client, address);
	if (code === null) return { ok: false, reason: "chain-unavailable" };
	if (code === "none") return { ok: false, reason: "import-not-deployed" };
	if (code === "other") return { ok: false, reason: "import-not-giano-proxy" };
	return { ok: true };
}

/**
 * The completion check: the account is a Giano proxy running this chain's Next Gen
 * implementation, on this chain's EntryPoint, and lists the imported key as an owner. The
 * implementation is compared with the factory's own `implementation()`, which boot verification
 * already ties to the configured implementation when one is set.
 */
export async function checkImportComplete(
	client: PublicClient,
	params: {
		address: Address;
		factory: Address;
		entryPoint: Address;
		publicKeyX: Hex;
		publicKeyY: Hex;
	},
): Promise<ImportCheck> {
	const importable = await checkImportable(client, params.address);
	if (!importable.ok) return importable;

	const [implementation, expected, entryPoint] = await Promise.all([
		implementationOf(client, params.address),
		factoryImplementationOf(client, params.factory),
		entryPointOf(client, params.address),
	]);
	if (implementation === null || expected === null)
		return { ok: false, reason: "chain-unavailable" };
	if (implementation.toLowerCase() !== expected.toLowerCase())
		return { ok: false, reason: "import-not-upgraded" };
	if (entryPoint === null) return { ok: false, reason: "chain-unavailable" };
	if (entryPoint.toLowerCase() !== params.entryPoint.toLowerCase())
		return { ok: false, reason: "import-wrong-entry-point" };

	const isOwner = await isOwnerPublicKeyOnChain(
		client,
		params.address,
		params.publicKeyX,
		params.publicKeyY,
	);
	if (isOwner === null) return { ok: false, reason: "chain-unavailable" };
	if (!isOwner) return { ok: false, reason: "import-key-not-owner" };
	return { ok: true };
}
