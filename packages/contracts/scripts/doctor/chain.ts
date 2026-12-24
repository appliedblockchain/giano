/** `doctor chain`: every check of one deployment, in the order an operator reads them. */
import { Contract, formatEther, getAddress, keccak256 } from "ethers";
import { createPublicClient, http, type PublicClient } from "viem";
import { forbidsPermissivePaymaster } from "../../deploy/config";
import { p256Report } from "../../deploy/p256";
import { chainPrerequisites } from "../../deploy/preflight";
import { activateRecordedSelfHosted, readRecord } from "../../deploy/records";
import { entryPointRuntimeCode } from "../../entrypoint";
import {
	gianoSmartWalletAbi,
	gianoSmartWalletFactoryAbi,
	iEntryPointAbi,
} from "../../generated";
import { PAYMASTER_LOW_DEPOSIT_WEI as LOW_DEPOSIT_WEI } from "../../paymaster";
import { checkP256, hasCode, inUse, reportReleaseCode } from "./contracts";
import { checkDrift } from "./drift";
import { checkSponsorshipPaymaster } from "./paymaster";
import { reportPlacement } from "./placement";
import { report, section } from "./report";
import {
	connect,
	requireAddress,
	resolveDeployment,
	selectedProfile,
} from "./resolve";
import { checkTimelock } from "./timelock";

export async function doctorChain(flags: Record<string, string>) {
	const profile = selectedProfile(flags);
	const { provider, chainId } = await connect(flags, profile);
	// A chain whose record `core --self-hosted` marked: its own deployer stands in for the class's
	// canonical deployer, so reportPlacement compares with it (records.ts activateRecordedSelfHosted).
	// After connect, which turns a rehearsal on: a marked record is refused during one.
	const selfHosted = activateRecordedSelfHosted(readRecord(chainId));
	if (selfHosted)
		report(
			"info",
			"self-hosted",
			`the deployment record names ${selfHosted} as this chain's own deployer`,
		);
	const deployment = resolveDeployment(chainId, flags);

	section("Contracts");
	const entryPoint = requireAddress(deployment.entryPoint, "entryPoint");
	const entryPointCode = await provider.getCode(entryPoint);
	report(
		entryPointCode && entryPointCode !== "0x" ? "ok" : "fail",
		"EntryPoint v0.9 deployed",
		entryPoint,
	);
	if (entryPointCode && entryPointCode !== "0x") {
		const hash = keccak256(entryPointCode);
		const expectedCodehash = keccak256(entryPointRuntimeCode(chainId));
		report(
			hash === expectedCodehash ? "ok" : "fail",
			"EntryPoint runs the canonical v0.9 code",
			hash === expectedCodehash
				? hash
				: `${hash}, expected ${expectedCodehash} — not the canonical deployment; account creation may fail (MC-141)`,
		);
	}

	if (!deployment.factory) {
		report(
			"fail",
			"factory address",
			"unknown — pass --factory or set FACTORY_ADDRESS (chain not in the registry)",
		);
	} else {
		const factoryAddr = requireAddress(deployment.factory, "factory");
		const factoryHasCode = await hasCode(provider, factoryAddr);
		report(
			factoryHasCode ? "ok" : "fail",
			"GianoSmartWalletFactory deployed",
			factoryAddr,
		);

		if (factoryHasCode) {
			inUse.factory = factoryAddr;
			await reportReleaseCode(
				provider,
				factoryAddr,
				"GianoSmartWalletFactory",
				"factory",
			);
		}

		if (factoryHasCode) {
			try {
				const factory = new Contract(
					factoryAddr,
					gianoSmartWalletFactoryAbi,
					provider,
				);
				const impl: string = await factory.implementation();
				const implHasCode = await hasCode(provider, impl);
				report(
					implHasCode ? "ok" : "fail",
					"GianoSmartWallet implementation deployed",
					impl,
				);
				inUse.walletImplementation = getAddress(impl) as `0x${string}`;
				// The factory's implementation is an immutable the fingerprint masks: it must be the
				// chain's registered wallet implementation, where the registry has one.
				if (deployment.implementation)
					report(
						getAddress(impl) === getAddress(deployment.implementation)
							? "ok"
							: "fail",
						"factory clones the registered wallet implementation",
						getAddress(impl) === getAddress(deployment.implementation)
							? impl
							: `${impl}, registered ${deployment.implementation}`,
					);
				await reportReleaseCode(
					provider,
					impl,
					"GianoSmartWallet",
					"implementation",
				);

				// Each release hardcodes its own EntryPoint: an earlier release is release code and
				// still rejects every v0.9 op.
				const boundEntryPoint: string = await new Contract(
					impl,
					gianoSmartWalletAbi,
					provider,
				).entryPoint();
				report(
					getAddress(boundEntryPoint) === getAddress(entryPoint)
						? "ok"
						: "fail",
					"implementation is bound to the configured EntryPoint",
					getAddress(boundEntryPoint) === getAddress(entryPoint)
						? boundEntryPoint
						: `${boundEntryPoint}, expected ${entryPoint} — the chain runs an earlier release; upgrade it before serving`,
				);

				// MC-22: the live cross-check. A factory at the right address running different code
				// would pass every address comparison — asking it to derive an account address for a
				// fixed probe owner is what catches that. The probe owner is a well-known 64-byte
				// value that is never a real credential; the expected address is the same on every
				// served chain because the derivation has no chain-dependent term (MC-18).
				const probeOwner = `0x${"11".repeat(64)}`;
				const probeAddress: string = await factory.getFunction("getAddress")(
					[probeOwner],
					0,
				);
				report(
					"info",
					"probe account address (factory.getAddress, nonce 0)",
					probeAddress,
				);
				report(
					"info",
					"cross-check",
					"run this against every served chain — the probe address must be identical on all of them (MC-22)",
				);
			} catch (error) {
				report(
					"fail",
					"read factory.implementation()",
					(error as Error).message,
				);
			}
		}
	}

	const testPaymaster = deployment.testPaymaster;
	if (testPaymaster) {
		section("Permissive test paymaster (development only)");
		const addr = requireAddress(testPaymaster, "test-paymaster");
		const pmHasCode = await hasCode(provider, addr);
		report(pmHasCode ? "ok" : "fail", "test paymaster deployed", addr);
		// R-29: the fixed list, a served Silent Data testnet, or a chain whose profile declares mainnet.
		if (forbidsPermissivePaymaster(chainId, profile?.network)) {
			report(
				"fail",
				"test paymaster on a production chain",
				`chain ${chainId} must never carry a permissive paymaster`,
			);
		}
		if (pmHasCode) {
			try {
				const ep = new Contract(entryPoint, iEntryPointAbi, provider);
				const deposit: bigint = await ep.balanceOf(addr);
				report(
					deposit >= LOW_DEPOSIT_WEI ? "ok" : "warn",
					"test paymaster EntryPoint deposit",
					`${formatEther(deposit)} ETH`,
				);
			} catch (error) {
				report("warn", "read test paymaster deposit", (error as Error).message);
			}
		}
	}

	const sponsorshipPaymaster = deployment.sponsorshipPaymaster
		? requireAddress(deployment.sponsorshipPaymaster, "sponsorship-paymaster")
		: undefined;
	await checkSponsorshipPaymaster(
		provider,
		sponsorshipPaymaster,
		deployment,
		entryPoint,
		flags,
		chainId,
	);
	reportPlacement(chainId, profile);
	if (sponsorshipPaymaster)
		await checkTimelock(
			provider,
			sponsorshipPaymaster,
			flags,
			chainId,
			profile,
		);
	if (sponsorshipPaymaster) await checkDrift(flags, chainId);

	const executor = flags.executor ?? process.env.BUNDLER_EXECUTOR_ADDRESS;
	section("Bundler executor");
	if (!executor)
		report(
			"info",
			"no executor address",
			"pass --executor 0x.. (or set BUNDLER_EXECUTOR_ADDRESS); the executor's balance was not checked",
		);
	else {
		const executorAddr = requireAddress(executor, "executor");
		const balance = await provider.getBalance(executorAddr);
		const eth = formatEther(balance);
		report(
			balance >= 10_000_000_000_000_000n ? "ok" : "warn",
			"executor native balance",
			`${executorAddr} — ${eth} ETH`,
		);
		if (balance < 10_000_000_000_000_000n) {
			report(
				"info",
				"low executor balance",
				"the executor fronts gas for every handleOps transaction — keep it funded",
			);
		}
	}

	section("Passkey (P-256) verification support");
	const p256 = p256Report(await checkP256(provider));
	report(p256.level, p256.name, p256.detail);
	// The chain prerequisites, checked exactly as the deploy tooling checks them before signing:
	// CreateX places every CREATE3 address, and the contracts need Cancun's opcodes.
	section("Chain prerequisites");
	const rpc = flags.rpc ?? process.env.RPC_URL;
	if (rpc) {
		try {
			for (const p of await chainPrerequisites(
				createPublicClient({ transport: http(rpc) }) as PublicClient,
				chainId,
			))
				report(
					p.ok ? "ok" : "fail",
					p.name,
					`${p.detail} (adoption checklist step 1)`,
				);
		} catch (error) {
			// Through report(), which redacts: viem quotes the request URL, provider key and all.
			report(
				"fail",
				"Chain prerequisites could not be read",
				(error as Error).message,
			);
		}
	}
}
