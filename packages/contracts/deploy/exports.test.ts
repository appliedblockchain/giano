import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import * as addresses from "../addresses";
import * as chains from "../chains";
import * as abis from "../generated";
import * as root from "../index";
import packageJson from "../package.json" with { type: "json" };
import * as timelock from "../timelock";

/**
 * The names a source file exports, sorted, a type written "type Name". The root entry point holds
 * export lists only: `export *` would make every export of another file public without anyone
 * deciding so, and is refused.
 */
function exportedNames(file: string): string[] {
	const code = readFileSync(new URL(file, import.meta.url), "utf8")
		.replace(/\/\*[\s\S]*?\*\//g, "")
		.replace(/^\s*\/\/.*$/gm, "");
	if (/^export\s+\*/m.test(code))
		throw new Error(`${file} must list its exports by name, not \`export *\``);
	const names: string[] = [];
	for (const [, typeOnly, list] of code.matchAll(
		/^export\s+(type\s+)?\{([^}]*)\}/gm,
	)) {
		for (const item of list.split(",").map((part) => part.trim())) {
			if (!item) continue;
			const name = item
				.replace(/^type\s+/, "")
				.split(/\s+as\s+/)
				.pop();
			names.push(
				typeOnly || item.startsWith("type ") ? `type ${name}` : `${name}`,
			);
		}
	}
	for (const [, kind, name] of code.matchAll(
		/^export\s+(?:declare\s+)?(?:async\s+)?(function|const|class|type|interface|enum)\s+(\w+)/gm,
	))
		names.push(kind === "type" || kind === "interface" ? `type ${name}` : name);
	// An overloaded function is declared once per signature.
	return [...new Set(names)].sort();
}

/** The names of `names` that exist when the code runs: all but the types. */
const values = (names: string[]) =>
	names.filter((name) => !name.startsWith("type "));

/**
 * The public API of this package, pinned per entry point (B2). A name is public once an entry point
 * exports it, and removing or renaming one breaks whoever imports it: both are decisions. When a
 * test here fails, either undo the change of the entry point, or change its list here in the same
 * commit, with a changeset that says so.
 */
const ROOT_API = [
	"ENTRYPOINT_V09_ADDRESS",
	"ENTRY_POINT_ADDRESS",
	"GAS_PRICE_ORACLE",
	"IMPLEMENTATION_SLOT",
	"PAYMASTER_LOW_DEPOSIT_WEI",
	"PAYMASTER_MIN_POST_OP_GAS_LIMIT",
	"PAYMASTER_MIN_STAKE_WEI",
	"RELEASE_FINGERPRINTS",
	"TIMELOCKED_FUNCTION_NAMES",
	"TIMELOCKED_OPERATIONS",
	"TIMELOCKED_ROLES",
	"UPGRADED_LOG_CHUNK",
	"UPGRADED_LOG_MAX_CHUNKS",
	"UPGRADED_TOPIC",
	"UpgradedLogWalkLimitError",
	"bundlerChainSchema",
	"bundlerChainSectionSchema",
	"chargesNoGas",
	"defaultChainName",
	"delayPolicyProblems",
	"delayShortfalls",
	"encodeTimelockProposal",
	"entryPointRuntimeCode",
	"erc20Abi",
	"formatDuration",
	"gasPriceOracleAbi",
	"getGianoDeployment",
	"gianoAddresses",
	"gianoPaymasterAbi",
	"gianoSmartWalletAbi",
	"gianoSmartWalletFactoryAbi",
	"gianoTimelockAbi",
	"iEntryPointAbi",
	"implementationFromSlot",
	"implementationFromUpgradedLogs",
	"isCanonicalEntryPointCode",
	"isEntryPointAddress",
	"isMethodRefusedError",
	"isTenantIdHex",
	"isTenantUuid",
	"isUpgradedLogWalkLimitError",
	"parseDelayList",
	"parseDuration",
	"paymasterAdminChainSectionSchema",
	"paymasterSelector",
	"proxyDeployBlock",
	"proxyImplementation",
	"proxyImplementationWithSource",
	"releaseOf",
	"resolveChainType",
	"safeTransactionBatch",
	"timelockedRoleProblems",
	"toTenantId",
	"toTenantUuid",
	"type BundlerChain",
	"type BundlerChainSection",
	"type ChainDescriptor",
	"type ChainPolicy",
	"type ChainType",
	"type DelayShortfall",
	"type FunctionDelay",
	"type GasPriceReader",
	"type GianoDeployment",
	"type NativeCurrency",
	"type ReleaseContractName",
	"type ReleaseFingerprint",
	"type SafeTransactionBatch",
	"type TenantIdHex",
	"type TimelockCall",
	"type TimelockDelays",
	"type TimelockProposal",
	"type TimelockedFunctionName",
	"type TimelockedOperation",
	"type TimelockedRoleProblem",
	"type UpgradedLogWalkOptions",
	"type WaitForReceiptParameters",
	"type WalletApiChain",
	"type WalletApiChainSection",
	"type WalletChainDescriptor",
	"validateChainList",
	"waitForReceipt",
	"walletApiChainSchema",
];

const ABIS_API = [
	"accessControlAbi",
	"accessControlEnumerableUpgradeableAbi",
	"accessControlUpgradeableAbi",
	"addressAbi",
	"authenticatedStaticCallerAbi",
	"basePaymasterAbi",
	"callContextCheckerAbi",
	"clonesAbi",
	"contextUpgradeableAbi",
	"create2Abi",
	"ecdsaAbi",
	"eip712UpgradeableAbi",
	"erc1155HolderAbi",
	"erc1271Abi",
	"erc1271InputGeneratorAbi",
	"erc165Abi",
	"erc165UpgradeableAbi",
	"erc1967ProxyAbi",
	"erc1967UtilsAbi",
	"erc20Abi",
	"erc721HolderAbi",
	"errorsAbi",
	"gianoPaymasterAbi",
	"gianoSmartWalletAbi",
	"gianoSmartWalletFactoryAbi",
	"gianoTestEscrowAbi",
	"gianoTestEscrowFactoryAbi",
	"gianoTestPrivateErc20Abi",
	"gianoTimelockAbi",
	"iAccessControlAbi",
	"iAccessControlEnumerableAbi",
	"iAccountAbi",
	"iAggregatorAbi",
	"iBeaconAbi",
	"iEntryPointAbi",
	"iNonceManagerAbi",
	"iPaymasterAbi",
	"iSenderCreatorAbi",
	"iStakeManagerAbi",
	"ierc1155ErrorsAbi",
	"ierc1155ReceiverAbi",
	"ierc1271Abi",
	"ierc165Abi",
	"ierc1822ProxiableAbi",
	"ierc1967Abi",
	"ierc20Abi",
	"ierc20ErrorsAbi",
	"ierc20MetadataAbi",
	"ierc5267Abi",
	"ierc721ErrorsAbi",
	"ierc721ReceiverAbi",
	"initializableAbi",
	"libCloneAbi",
	"libStringAbi",
	"multiOwnableAbi",
	"ownable2StepAbi",
	"ownableAbi",
	"pausableUpgradeableAbi",
	"permissivePaymasterAbi",
	"privateErc20Abi",
	"privateEventEmitterAbi",
	"proxyAbi",
	"receiverAbi",
	"safeCastAbi",
	"stakeableAbi",
	"stringsAbi",
	"timelockControllerAbi",
	"ucefAbi",
	"ucefOwnedAbi",
	"userOperationLibAbi",
	"uupsUpgradeableAbi",
];

const ADDRESSES_API = [
	"ENTRYPOINT_V09_ADDRESS",
	"getGianoDeployment",
	"gianoAddresses",
	"type GianoDeployment",
];

const CHAINS_API = [
	"DEFAULT_NATIVE_CURRENCY",
	"LOCAL_CHAIN_IDS",
	"bundlerChainSchema",
	"bundlerChainSectionSchema",
	"chainAddressSchema",
	"chainDescriptorSchema",
	"chainPolicySchema",
	"defaultChainName",
	"hasRegistryEntry",
	"paymasterAdminChainSectionSchema",
	"type BundlerChain",
	"type BundlerChainSection",
	"type ChainDescriptor",
	"type ChainPolicy",
	"type NativeCurrency",
	"type WalletApiChain",
	"type WalletApiChainSection",
	"type WalletChainDescriptor",
	"validateChainList",
	"walletApiChainSchema",
	"walletApiChainSectionSchema",
	"walletChainDescriptorSchema",
];

const TIMELOCK_API = [
	"IMMEDIATE_ROLES",
	"TIMELOCKED_FUNCTION_NAMES",
	"TIMELOCKED_OPERATIONS",
	"TIMELOCKED_ROLES",
	"delayPolicyProblems",
	"delayShortfalls",
	"encodeTimelockProposal",
	"formatDuration",
	"parseDelayList",
	"parseDuration",
	"paymasterFunctionDelays",
	"paymasterSelector",
	"safeTransactionBatch",
	"timelockedRoleProblems",
	"type DelayShortfall",
	"type FunctionDelay",
	"type SafeTransactionBatch",
	"type TimelockCall",
	"type TimelockDelays",
	"type TimelockProposal",
	"type TimelockedFunctionName",
	"type TimelockedOperation",
	"type TimelockedRoleProblem",
];

const ENTRY_POINTS = [
	{
		subpath: ".",
		source: "../index.ts",
		bundle: "index",
		module: root,
		api: ROOT_API,
	},
	{
		subpath: "./abis",
		source: "../generated.ts",
		bundle: "abis",
		module: abis,
		api: ABIS_API,
	},
	{
		subpath: "./addresses",
		source: "../addresses.ts",
		bundle: "addresses",
		module: addresses,
		api: ADDRESSES_API,
	},
	{
		subpath: "./chains",
		source: "../chains.ts",
		bundle: "chains",
		module: chains,
		api: CHAINS_API,
	},
	{
		subpath: "./timelock",
		source: "../timelock.ts",
		bundle: "timelock",
		module: timelock,
		api: TIMELOCK_API,
	},
];

for (const { subpath, source, module, api } of ENTRY_POINTS) {
	test(`the entry point "${subpath}" exports exactly its pinned names, types included`, () => {
		assert.deepEqual(exportedNames(source), api);
		assert.deepEqual(Object.keys(module).sort(), values(api));
	});
}

test("package.json offers every entry point, each built from its source file", () => {
	assert.deepEqual(
		Object.keys(packageJson.exports),
		ENTRY_POINTS.map((entry) => entry.subpath),
	);
	// The build's entries, read as text: the config imports the build tool, which a test run need
	// not have.
	const [, entries = ""] =
		readFileSync(
			new URL("../tsdown.config.mts", import.meta.url),
			"utf8",
		).match(/entry:\s*\{([^}]*)\}/) ?? [];
	assert.deepEqual(
		[...entries.matchAll(/(\w+):\s*"([^"]+)"/g)].map(([, bundle, file]) => [
			bundle,
			file,
		]),
		ENTRY_POINTS.map((entry) => [entry.bundle, entry.source.slice(3)]),
	);
	for (const { subpath, bundle } of ENTRY_POINTS) {
		assert.deepEqual(
			(packageJson.exports as Record<string, unknown>)[subpath],
			{
				import: {
					types: `./dist/${bundle}.d.mts`,
					default: `./dist/${bundle}.mjs`,
				},
				require: {
					types: `./dist/${bundle}.d.ts`,
					default: `./dist/${bundle}.js`,
				},
			},
		);
	}
});

test("the addresses and the chain schemas load no ABI", () => {
	// What `./addresses` and `./chains` promise: neither source file, nor a file it imports, imports
	// the generated ABIs.
	const imports = (file: string): string[] =>
		[
			...readFileSync(new URL(file, import.meta.url), "utf8").matchAll(
				/from\s+"(\.\/[\w-]+)"/g,
			),
		].map(([, specifier]) => `.${specifier}.ts`);
	const reach = (file: string, seen = new Set<string>()): Set<string> => {
		if (seen.has(file)) return seen;
		seen.add(file);
		for (const next of imports(file)) reach(next, seen);
		return seen;
	};
	for (const source of ["../addresses.ts", "../chains.ts"]) {
		assert.equal(reach(source).has("../generated.ts"), false, source);
	}
	// The check can fail: the timelock helpers do load the ABI of the timelock.
	assert.equal(reach("../timelock.ts").has("../generated.ts"), true);
});
