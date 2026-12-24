import type { PaymasterImplementation } from "@appliedblockchain/giano-paymaster-sdk";
import { type Address, type Hex, zeroAddress } from "viem";
import { describe, expect, it } from "vitest";
import {
	createImplementationReader,
	shownImplementation,
} from "./useImplementation";

const PROXY: Address = "0x4Bf0c2F63C4fA20D88B8126298fFFC64710Ece96";
const V1: Address = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const V2: Address = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359";

/** A paymaster client as far as the read uses it, counting what it is asked. */
function client(
	answer: () => Promise<PaymasterImplementation> | PaymasterImplementation,
) {
	const asked = { implementation: 0, code: [] as Address[] };
	return {
		asked,
		source: {
			getImplementation: async () => {
				asked.implementation++;
				return answer();
			},
			publicClient: {
				getCode: async ({ address }: { address: Address }) => {
					asked.code.push(address);
					return `0x60${address.slice(2, 4)}` as Hex;
				},
			},
		},
	};
}

describe("the console's implementation read", () => {
	it("reads the address once per refresh, and the code only when the address changes", async () => {
		let current: PaymasterImplementation = { address: V1, source: "slot" };
		const { asked, source } = client(() => current);
		const reader = createImplementationReader(source);
		expect(reader.state()).toEqual({
			implementation: undefined,
			error: undefined,
		});

		await reader.read();
		await reader.read();
		await reader.read();
		// three refreshes: three slot reads, whoever shows the result, and one code read
		expect(asked.implementation).toBe(3);
		expect(asked.code).toEqual([V1]);
		expect(reader.state()).toEqual({
			implementation: { address: V1, code: "0x605a", source: "slot" },
			error: undefined,
		});

		// an executed upgrade
		current = { address: V2, source: "slot" };
		await reader.read();
		expect(asked.code).toEqual([V1, V2]);
		expect(reader.state().implementation?.address).toBe(V2);

		// the same address, now read from the logs: not the same answer
		current = { address: V2, source: "logs" };
		await reader.read();
		expect(reader.state().implementation?.source).toBe("logs");
	});

	it("keeps the state object while nothing changes, and tells its subscribers when it does", async () => {
		let current: PaymasterImplementation = { address: V1, source: "slot" };
		const reader = createImplementationReader(client(() => current).source);
		let notified = 0;
		const unsubscribe = reader.subscribe(() => {
			notified++;
		});

		await reader.read();
		const first = reader.state();
		expect(notified).toBe(1);
		await reader.read();
		// useSyncExternalStore re-renders on a new object: an unchanged read must not make one
		expect(reader.state()).toBe(first);
		expect(notified).toBe(1);

		current = { address: V2, source: "slot" };
		await reader.read();
		expect(notified).toBe(2);
		unsubscribe();
		current = { address: V1, source: "slot" };
		await reader.read();
		expect(notified).toBe(2);
	});

	it("reports an empty slot as the zero address with no code, not as a failed read", async () => {
		const { asked, source } = client(() => ({
			address: zeroAddress,
			source: "slot",
		}));
		const reader = createImplementationReader(source);
		await reader.read();
		expect(reader.state()).toEqual({
			implementation: { address: zeroAddress, code: undefined, source: "slot" },
			error: undefined,
		});
		expect(asked.code).toEqual([]);
	});

	it("keeps the last implementation when a read fails, and clears the error at the next good one", async () => {
		let fail = false;
		const { asked, source } = client(() => {
			if (fail) throw new Error("fetch failed");
			return { address: V1, source: "slot" };
		});
		const reader = createImplementationReader(source);
		await reader.read();
		fail = true;
		await reader.read();
		expect(reader.state().implementation?.address).toBe(V1);
		expect(reader.state().error).toContain("fetch failed");

		// what a card's Retry calls
		fail = false;
		await reader.read();
		expect(reader.state()).toEqual({
			implementation: { address: V1, code: "0x605a", source: "slot" },
			error: undefined,
		});
		expect(asked.code).toEqual([V1]);
	});

	it("reports a first read that fails as an error with nothing read", async () => {
		const reader = createImplementationReader(
			client(() => {
				throw new Error("no Upgraded event found yet");
			}).source,
		);
		await reader.read();
		expect(reader.state().implementation).toBeUndefined();
		expect(reader.state().error).toContain("no Upgraded event");
	});

	it("keeps only the latest read's answer when an older one lands last", async () => {
		const pending: ((value: PaymasterImplementation) => void)[] = [];
		const reader = createImplementationReader(
			client(
				() =>
					new Promise<PaymasterImplementation>((resolve) => {
						pending.push(resolve);
					}),
			).source,
		);
		const older = reader.read();
		const newer = reader.read();
		pending[1]({ address: V2, source: "slot" });
		await newer;
		pending[0]({ address: V1, source: "slot" });
		await older;
		expect(reader.state().implementation?.address).toBe(V2);
	});
});

describe("shownImplementation", () => {
	it("is the address for a card, with the read's error beside a stale one", () => {
		const implementation = {
			address: V1,
			code: "0x60" as Hex,
			source: "slot" as const,
		};
		expect(
			shownImplementation({ implementation, error: undefined }, PROXY),
		).toEqual({ implementation: V1, error: undefined });
		expect(
			shownImplementation({ implementation, error: "fetch failed" }, PROXY),
		).toEqual({ implementation: V1, error: "fetch failed" });
		expect(
			shownImplementation(
				{ implementation: undefined, error: undefined },
				PROXY,
			),
		).toEqual({ implementation: undefined, error: undefined });
	});

	it("is an error for an empty slot: there is no implementation to show", () => {
		expect(
			shownImplementation(
				{
					implementation: {
						address: zeroAddress,
						code: undefined,
						source: "slot",
					},
					error: undefined,
				},
				PROXY,
			),
		).toEqual({
			implementation: undefined,
			error: `${PROXY} has no ERC-1967 implementation: it is not a UUPS proxy`,
		});
	});
});
