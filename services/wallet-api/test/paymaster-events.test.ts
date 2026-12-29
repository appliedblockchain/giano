import { describe, expect, it } from "vitest";
import { eventArgs, inChainOrder } from "../src/services/paymaster-events.js";

const log = (blockNumber: bigint, logIndex: number, args: unknown = {}) => ({
	blockNumber,
	logIndex,
	args,
});

describe("paymaster events", () => {
	it("orders logs by block, then by position in the block", () => {
		const logs = [log(7n, 2), log(5n, 9), log(7n, 0), log(6n, 1)];
		expect(
			inChainOrder(logs).map((entry) => [entry.blockNumber, entry.logIndex]),
		).toEqual([
			[5n, 9],
			[6n, 1],
			[7n, 0],
			[7n, 2],
		]);
	});

	it("leaves the logs it was given in their own order", () => {
		const logs = [log(2n, 0), log(1n, 0)];
		inChainOrder(logs);
		expect(logs.map((entry) => entry.blockNumber)).toEqual([2n, 1n]);
	});

	it("reads a log's arguments as its event's", () => {
		const entry = log(1n, 0, { tenantId: "0x01", newBalance: 5n });
		expect(eventArgs("funded", entry).newBalance).toBe(5n);
	});
});
