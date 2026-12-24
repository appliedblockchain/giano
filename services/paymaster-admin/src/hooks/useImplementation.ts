import type {
	GianoPaymasterClient,
	PaymasterImplementation,
} from "@appliedblockchain/giano-paymaster-sdk";
import { useEffect, useMemo, useSyncExternalStore } from "react";
import { type Address, type Hex, zeroAddress } from "viem";
import { describeError } from "../lib/format";

/**
 * The implementation as last read: the zero address for an empty slot, `code` undefined when there
 * is none there, and `source: "logs"` when the address came from the proxy's Upgraded logs, which
 * Health reports as not verified.
 */
export type ReadImplementation = {
	address: Address;
	code: Hex | undefined;
	source: PaymasterImplementation["source"];
};

export type ImplementationState = {
	/** The last read that succeeded. Undefined until one has. */
	implementation: ReadImplementation | undefined;
	/** Why the last read failed. A failed read keeps the implementation read before it. */
	error: string | undefined;
};

/** What the console shares of the read: the state, and `read` for a Retry button. */
export type ImplementationRead = ImplementationState & {
	read: () => Promise<void>;
};

/** The part of the paymaster client the read needs. */
type ImplementationSource = {
	getImplementation: () => Promise<PaymasterImplementation>;
	publicClient: {
		getCode: (args: { address: Address }) => Promise<Hex | undefined>;
	};
};

const NOT_READ: ImplementationState = {
	implementation: undefined,
	error: undefined,
};

/**
 * The console's one read of the implementation behind a paymaster proxy, outside React so it can be
 * tested without a DOM. The address is read at every `read()`; its code, the size of a contract,
 * only when the address or its source changes. Right after an upgrade an older read can land last:
 * only the latest read's answer is kept.
 */
export function createImplementationReader(client: ImplementationSource) {
	let state = NOT_READ;
	let generation = 0;
	const listeners = new Set<() => void>();
	const set = (next: ImplementationState) => {
		state = next;
		for (const listener of listeners) listener();
	};

	return {
		state: () => state,
		subscribe(listener: () => void) {
			listeners.add(listener);
			return () => {
				listeners.delete(listener);
			};
		},
		async read() {
			const current = ++generation;
			try {
				// The slot as it is: an empty one is a finding (not a UUPS proxy), not a failed read.
				const { address, source } = await client.getImplementation();
				if (generation !== current) return;
				const known = state.implementation;
				if (known && known.address === address && known.source === source) {
					if (state.error !== undefined) set({ ...state, error: undefined });
					return;
				}
				const code =
					address === zeroAddress
						? undefined
						: await client.publicClient.getCode({ address });
				if (generation !== current) return;
				set({ implementation: { address, code, source }, error: undefined });
			} catch (cause) {
				if (generation === current)
					set({ ...state, error: describeError(cause) });
			}
		},
	};
}

const noSubscription = () => () => undefined;
const notRead = () => NOT_READ;

/**
 * The implementation behind the paymaster proxy, from the ERC-1967 slot (or, on an RPC that refuses
 * eth_getStorageAt, the proxy's latest Upgraded event), re-read with every console refresh: an
 * executed upgrade changes it, and nothing else announces that.
 *
 * Called once, by the console, which shares the result (`useConsole().implementation`): Health and
 * the cards that show the address see the same read, and the slot is read once per refresh.
 * Another deployment's implementation is not this one's, so a new client starts from nothing.
 */
export function useImplementation(
	client: GianoPaymasterClient | undefined,
	/** A trigger: a new value re-reads. */
	block: bigint | undefined,
): ImplementationRead {
	const reader = useMemo(
		() => (client ? createImplementationReader(client) : undefined),
		[client],
	);
	const state = useSyncExternalStore(
		reader?.subscribe ?? noSubscription,
		reader?.state ?? notRead,
	);

	// biome-ignore lint/correctness/useExhaustiveDependencies: `block` is a trigger: re-read with every console refresh
	useEffect(() => {
		void reader?.read();
	}, [reader, block]);

	return useMemo(
		() => ({ ...state, read: async () => reader?.read() }),
		[state, reader],
	);
}

/**
 * The read as a card shows it: an address, or an error. There an empty slot is an error, as the
 * card has no implementation to show: the address is not a UUPS proxy.
 */
export function shownImplementation(
	{ implementation, error }: ImplementationState,
	proxy: Address,
): { implementation: Address | undefined; error: string | undefined } {
	if (implementation?.address === zeroAddress)
		return {
			implementation: undefined,
			error:
				error ??
				`${proxy} has no ERC-1967 implementation: it is not a UUPS proxy`,
		};
	return { implementation: implementation?.address, error };
}
