import { createPublicClient, defineChain, http } from "viem";
import type { AppConfig } from "../shared/types";

/** The chain, read through the app's own backend (`/api/rpc`). */
export function chainOf(config: AppConfig) {
	return defineChain({
		id: config.chainId,
		name: config.chainName,
		nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
		rpcUrls: { default: { http: [`${location.origin}/api/rpc`] } },
	});
}

export function publicClientOf(config: AppConfig) {
	return createPublicClient({
		chain: chainOf(config),
		transport: http(`${location.origin}/api/rpc`),
		pollingInterval: 250,
	});
}
