/** `doctor wallet`: one wallet, by passkey or address. */
import { Contract, concat, formatEther, getAddress, toBeHex } from "ethers";
import {
	gianoSmartWalletFactoryAbi,
	iEntryPointAbi,
	multiOwnableAbi,
} from "../../generated";
import { hasCode } from "./contracts";
import { report, section } from "./report";
import {
	connect,
	requireAddress,
	resolveDeployment,
	selectedProfile,
} from "./resolve";

export async function doctorWallet(flags: Record<string, string>) {
	const { provider, chainId } = await connect(flags, selectedProfile(flags));
	const deployment = resolveDeployment(chainId, flags);
	const entryPoint = requireAddress(deployment.entryPoint, "entryPoint");

	section("Wallet");
	let walletAddress: string;
	if (flags.address) {
		walletAddress = requireAddress(flags.address, "address");
		report("info", "target (given address)", walletAddress);
	} else if (flags.pubkey) {
		const factoryAddr = requireAddress(deployment.factory, "factory");
		const [xRaw, yRaw] = flags.pubkey.split(",").map((v) => v.trim());
		if (!xRaw || !yRaw)
			throw new Error(
				'--pubkey must be "<x>,<y>" (each a 32-byte hex or decimal value)',
			);
		const x = toBeHex(BigInt(xRaw), 32);
		const y = toBeHex(BigInt(yRaw), 32);
		const ownerBytes = concat([x, y]); // 64-byte x‖y — the WebAuthn owner encoding
		const nonce = BigInt(flags.nonce ?? "0");
		const factory = new Contract(
			factoryAddr,
			gianoSmartWalletFactoryAbi,
			provider,
		);
		walletAddress = await factory.getFunction("getAddress")(
			[ownerBytes],
			nonce,
		);
		report(
			"info",
			"counterfactual address (factory.getAddress)",
			`${walletAddress} (nonce ${nonce})`,
		);
	} else {
		throw new Error("pass --address <0x..> or --pubkey <x>,<y>");
	}

	const deployed = await hasCode(provider, walletAddress);
	report(
		deployed ? "ok" : "info",
		deployed ? "deployed on-chain" : "not yet deployed (counterfactual)",
	);
	report(
		"info",
		"native balance",
		`${formatEther(await provider.getBalance(walletAddress))} ETH`,
	);

	try {
		const ep = new Contract(entryPoint, iEntryPointAbi, provider);
		const nonce: bigint = await ep.getNonce(walletAddress, 0n);
		report("info", "EntryPoint nonce (key 0)", nonce.toString());
	} catch (error) {
		report("warn", "read EntryPoint nonce", (error as Error).message);
	}

	if (deployed) {
		section("Owners");
		try {
			const wallet = new Contract(walletAddress, multiOwnableAbi, provider);
			const count: bigint = await wallet.ownerCount();
			const next: bigint = await wallet.nextOwnerIndex();
			report("ok", "owner count", count.toString());
			for (let i = 0n; i < next; i++) {
				const owner: string = await wallet.ownerAtIndex(i);
				const bytes = (owner.length - 2) / 2;
				if (bytes === 0) continue; // removed slot
				if (bytes === 32) {
					report(
						"info",
						`owner[${i}] address`,
						getAddress(`0x${owner.slice(-40)}`),
					);
				} else if (bytes === 64) {
					report(
						"info",
						`owner[${i}] P-256 passkey`,
						`x=${owner.slice(0, 66)} y=0x${owner.slice(66)}`,
					);
				} else {
					report("warn", `owner[${i}] unknown encoding`, `${bytes} bytes`);
				}
			}
		} catch (error) {
			report("warn", "read owners", (error as Error).message);
		}
	}
}
