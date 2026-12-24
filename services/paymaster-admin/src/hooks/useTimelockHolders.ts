import {
	TIMELOCK_ROLE_NAMES,
	type TimelockRoleName,
} from "@appliedblockchain/giano-paymaster-sdk";
import { useCallback, useEffect, useState } from "react";
import { type Address, getAddress } from "viem";
import { describeError } from "../lib/format";
import { useConsole } from "../shell/ConsoleContext";

/**
 * Who holds the timelock's roles among the addresses the console knows. OpenZeppelin's timelock
 * cannot enumerate its role holders, so each candidate is asked with `hasRole`.
 */
export function useTimelockHolders() {
	const { timelock, deployment, wallet, paymaster } = useConsole();
	const [holders, setHolders] = useState<Record<TimelockRoleName, Address[]>>();
	const [candidates, setCandidates] = useState<Address[]>([]);
	const [error, setError] = useState<string>();

	const read = useCallback(async () => {
		if (!timelock) return;
		const unique = new Map<string, Address>();
		for (const address of [
			timelock.address,
			paymaster,
			wallet?.address,
			...Object.keys(deployment.addresses),
		])
			if (address) unique.set(address.toLowerCase(), getAddress(address));
		const list = [...unique.values()];
		try {
			const entries = await Promise.all(
				TIMELOCK_ROLE_NAMES.map(async (role) => {
					const held = await Promise.all(
						list.map((address) => timelock.hasRole(role, address)),
					);
					return [role, list.filter((_, index) => held[index])] as const;
				}),
			);
			setCandidates(list);
			setHolders(
				Object.fromEntries(entries) as Record<TimelockRoleName, Address[]>,
			);
			setError(undefined);
		} catch (cause) {
			setError(describeError(cause));
		}
	}, [timelock, paymaster, wallet, deployment.addresses]);

	useEffect(() => {
		void read();
	}, [read]);

	return { holders, candidates, error, read };
}

export type Holders = ReturnType<typeof useTimelockHolders>;
