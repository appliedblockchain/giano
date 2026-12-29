import {
	gianoPaymasterAbi,
	gianoTimelockAbi,
} from "@appliedblockchain/giano-contracts";
import {
	type Address,
	decodeFunctionData,
	type Hex,
	isAddressEqual,
} from "viem";
import type { TimelockCallTargets } from "./calls";
import { summariseCall } from "./calls";
import type { DecodedTimelockCall } from "./types";

/**
 * Decodes a call the timelock would make, against the paymaster or the timelock itself, into the
 * function, its arguments and a sentence. `undefined` for any other target or an unknown selector
 * — an operator should see raw calldata rather than a confident wrong reading of it.
 */
export function decodeTimelockCall(
	target: Address,
	data: Hex,
	{ paymaster, timelock }: TimelockCallTargets,
): DecodedTimelockCall | undefined {
	const contract = isAddressEqual(target, paymaster)
		? "paymaster"
		: isAddressEqual(target, timelock)
			? "timelock"
			: undefined;
	if (!contract) return undefined;
	try {
		const { functionName, args = [] } = decodeFunctionData({
			abi: contract === "paymaster" ? gianoPaymasterAbi : gianoTimelockAbi,
			data,
		}) as { functionName: string; args?: readonly unknown[] };
		return {
			contract,
			functionName,
			args,
			summary: summariseCall(contract, functionName, args, paymaster),
		};
	} catch {
		return undefined;
	}
}
