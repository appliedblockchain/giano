import * as fs from "node:fs";
import {
	type Address,
	createPublicClient,
	getAbiItem,
	type Hex,
	http,
	type PublicClient,
	toHex,
} from "viem";
import { entryPoint09Abi } from "viem/account-abstraction";

import { CHAINS } from "../origins.mjs";

/** Reads and set-up straight on Devnet A, so a spec never takes the product's word for an outcome. */

export const ADDRESSES = JSON.parse(
	fs.readFileSync(new URL("../devnet/addresses.json", import.meta.url), "utf8"),
) as {
	entryPoint: Address;
	testErc20: Address;
	sponsorshipPaymaster: Address;
	tenants: { slug: string; id: string }[];
};

export const chainA: PublicClient = createPublicClient({
	transport: http(CHAINS.a.rpc),
});

/** Every user operation the chain holds from `sender`, oldest first. */
export const operationsFrom = (sender: string) =>
	chainA.getLogs({
		address: ADDRESSES.entryPoint,
		event: getAbiItem({ abi: entryPoint09Abi, name: "UserOperationEvent" }),
		args: { sender: sender as Address },
		fromBlock: 0n,
		toBlock: "latest",
		strict: true,
	});

/** Gives an account native currency, which only a devnet can. */
export async function setBalance(address: string, wei: bigint): Promise<void> {
	await chainA.request({
		method: "anvil_setBalance" as never,
		params: [address, toHex(wei)] as never,
	});
}

/** An address nothing else uses, so a run finds no balance from the run before. */
export function freshAddress(): Address {
	const random = crypto.getRandomValues(new Uint8Array(20));
	return toHex(random) as Hex;
}
