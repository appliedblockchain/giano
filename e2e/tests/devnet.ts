import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import {
	type Account,
	type Address,
	type Chain,
	createPublicClient,
	createWalletClient,
	defineChain,
	type HttpTransport,
	http,
	type PublicClient,
	type WalletClient,
} from "viem";

import { CHAINS, ORIGINS } from "../origins.mjs";
import { OPERATOR } from "./console-wallet";

/**
 * The e2e devnet as the specs see it: the constants, the baked addresses and the viem clients that
 * several specs used to declare for themselves. Beside `helpers.ts`, which drives the browser; this
 * file talks to the chain and names the stack.
 */

/** The wallet-api the specs call directly (admin and platform endpoints). */
export const WALLET_API: string = process.env.WALLET_API_URL ?? ORIGINS.api;

/**
 * The chain the admin scenarios run on, named explicitly on every admin call: rules, balances
 * and history are per (tenant, chain) (MC-66), and with two chains served the API refuses
 * to guess (MC-53). No helper hardcodes a bare id inline (MC-130).
 */
export const CHAIN_A: number = Number(process.env.CHAIN_ID ?? 31337);

/** `e2e/devnet/addresses.json`, the addresses baked into the devnet state. */
export const DEVNET_ADDRESSES: {
	entryPoint: Address;
	testErc20: Address;
	sponsorshipPaymaster: Address;
	tenants: Array<{ slug: string; id: string }>;
} = JSON.parse(
	fs.readFileSync(
		path.join(
			path.dirname(fileURLToPath(import.meta.url)),
			"..",
			"devnet",
			"addresses.json",
		),
		"utf8",
	),
);

/** Devnet A as a viem chain. */
export const devnetChain: Chain = defineChain({
	id: CHAINS.a.chainId,
	name: CHAINS.a.name,
	nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
	rpcUrls: { default: { http: [CHAINS.a.rpc] } },
});

/** Reads from devnet A. */
export const devnetReader: PublicClient<HttpTransport, Chain> =
	createPublicClient({
		chain: devnetChain,
		transport: http(CHAINS.a.rpc),
	});

/**
 * Sends on devnet A as the anvil account the console's wallet uses, which is unlocked on the
 * devnet: specs use it to put the shared stack back, or to set a scenario up, without the console.
 */
export const devnetOperator: WalletClient<HttpTransport, Chain, Account> =
	createWalletClient({
		account: OPERATOR,
		chain: devnetChain,
		transport: http(CHAINS.a.rpc),
	});
