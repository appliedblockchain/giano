import {
	createGianoWalletProvider,
	type GianoWalletProvider,
} from "@appliedblockchain/giano-connector";
import type { Address, Hex } from "viem";
import type { AppConfig } from "../shared/types";
import { chainOf } from "./chain";

/**
 * Next Gen Giano, exactly as any integration uses it: the connector SDK, pointed at the tenant's
 * wallet origin. Every signature happens in the stock wallet's popup, with the Giano passkey.
 */
let provider: GianoWalletProvider | null = null;

export function gianoProvider(config: AppConfig): GianoWalletProvider {
	provider ??= createGianoWalletProvider({
		walletUrl: config.walletUrl,
		chain: chainOf(config),
		sdkVersion: "escrow-market",
	});
	return provider;
}

export async function connectGiano(config: AppConfig): Promise<Address> {
	const [address] = await gianoProvider(config).request<Address[]>({
		method: "eth_requestAccounts",
	});
	if (!address) throw new Error("the wallet returned no account");
	return address;
}

export type GianoSendResult = {
	userOpHash: Hex;
	transactionHash: Hex;
	success: boolean;
	paymaster: Address | null;
};

/** One `eth_sendTransaction` through the Giano wallet, then its receipt. */
export async function sendWithGiano(
	config: AppConfig,
	from: Address,
	call: { to: Address; data: Hex },
): Promise<GianoSendResult> {
	const p = gianoProvider(config);
	const userOpHash = await p.request<Hex>({
		method: "eth_sendTransaction",
		params: [{ from, to: call.to, data: call.data }],
	});
	const receipt = await p.request<{
		success: boolean;
		paymaster?: Address;
		receipt: { transactionHash: Hex };
	}>({ method: "waitForUserOperationReceipt", params: [userOpHash] });
	return {
		userOpHash,
		transactionHash: receipt.receipt.transactionHash,
		success: receipt.success,
		paymaster: receipt.paymaster ?? null,
	};
}
