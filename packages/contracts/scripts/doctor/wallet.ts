/** `doctor wallet`: one wallet, by passkey or address. */
import { type Address, concat, type Hex, numberToHex } from "viem";
import {
	gianoSmartWalletFactoryAbi,
	iEntryPointAbi,
	multiOwnableAbi,
} from "../../generated";
import { errorLine, formatEther, getAddress } from "../format";
import { hasCode } from "./contracts";
import { report, section } from "./report";
import {
	connect,
	requireAddress,
	resolveDeployment,
	selectedProfile,
} from "./resolve";

export async function doctorWallet(flags: Record<string, string>) {
	const { client, chainId } = await connect(flags, selectedProfile(flags));
	const deployment = resolveDeployment(chainId, flags);
	const entryPoint = requireAddress(deployment.entryPoint, "entryPoint");

	section("Wallet");
	let walletAddress: Address;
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
		const x = numberToHex(BigInt(xRaw), { size: 32 });
		const y = numberToHex(BigInt(yRaw), { size: 32 });
		const ownerBytes = concat([x, y]); // 64-byte x‖y — the WebAuthn owner encoding
		const nonce = BigInt(flags.nonce ?? "0");
		walletAddress = await client.readContract({
			address: factoryAddr,
			abi: gianoSmartWalletFactoryAbi,
			functionName: "getAddress",
			args: [[ownerBytes], nonce],
		});
		report(
			"info",
			"counterfactual address (factory.getAddress)",
			`${walletAddress} (nonce ${nonce})`,
		);
	} else {
		throw new Error("pass --address <0x..> or --pubkey <x>,<y>");
	}

	const deployed = await hasCode(client, walletAddress);
	report(
		deployed ? "ok" : "info",
		deployed ? "deployed on-chain" : "not yet deployed (counterfactual)",
	);
	report(
		"info",
		"native balance",
		`${formatEther(await client.getBalance({ address: walletAddress }))} ETH`,
	);

	try {
		const nonce = await client.readContract({
			address: entryPoint,
			abi: iEntryPointAbi,
			functionName: "getNonce",
			args: [walletAddress, 0n],
		});
		report("info", "EntryPoint nonce (key 0)", nonce.toString());
	} catch (error) {
		report("warn", "read EntryPoint nonce", errorLine(error));
	}

	if (deployed) {
		section("Owners");
		try {
			const wallet = { address: walletAddress, abi: multiOwnableAbi } as const;
			const count = await client.readContract({
				...wallet,
				functionName: "ownerCount",
			});
			const next = await client.readContract({
				...wallet,
				functionName: "nextOwnerIndex",
			});
			report("ok", "owner count", count.toString());
			for (let i = 0n; i < next; i++) {
				const owner: Hex = await client.readContract({
					...wallet,
					functionName: "ownerAtIndex",
					args: [i],
				});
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
			report("warn", "read owners", errorLine(error));
		}
	}
}
