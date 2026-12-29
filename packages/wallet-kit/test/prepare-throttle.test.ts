import { describe, expect, it } from "vitest";
import {
	createPrepareThrottle,
	PREPARE_LIMIT,
	PREPARE_WINDOW_MS,
} from "../src/prepare-throttle";

const DAPP = "https://app.test";
const ACCOUNT = "0x1111111111111111111111111111111111111111";

function memoryStorage() {
	const items = new Map<string, string>();
	return {
		items,
		getItem: (key: string) => items.get(key) ?? null,
		setItem: (key: string, value: string) => void items.set(key, value),
	};
}

const fill = (throttle: ReturnType<typeof createPrepareThrottle>) => {
	for (let taken = 0; taken < PREPARE_LIMIT; taken++)
		expect(throttle.take(DAPP, ACCOUNT)).toBeNull();
};

describe("the eth_prepareUserOperation throttle", () => {
	it("stays under the 16 reservations one sender may hold for 300 s", () => {
		expect(PREPARE_LIMIT).toBeLessThanOrEqual(8);
		expect(PREPARE_WINDOW_MS).toBeGreaterThanOrEqual(300_000);
	});

	it("allows the limit in a window, then says how long to wait", () => {
		let clock = 1_000_000;
		const throttle = createPrepareThrottle(null, () => clock);
		fill(throttle);
		clock += 60_000;
		expect(throttle.take(DAPP, ACCOUNT)).toBe(PREPARE_WINDOW_MS - 60_000);
		// a refused request is not recorded: the wait does not grow
		clock += 60_000;
		expect(throttle.take(DAPP, ACCOUNT)).toBe(PREPARE_WINDOW_MS - 120_000);
	});

	it("slides: a request is allowed again as each earlier one leaves the window", () => {
		let clock = 1_000_000;
		const throttle = createPrepareThrottle(null, () => clock);
		for (let taken = 0; taken < PREPARE_LIMIT; taken++) {
			expect(throttle.take(DAPP, ACCOUNT)).toBeNull();
			clock += 10_000;
		}
		expect(throttle.take(DAPP, ACCOUNT)).not.toBeNull();
		// the first one was taken at 1,000,000 and leaves at 1,300,000
		clock = 1_000_000 + PREPARE_WINDOW_MS;
		expect(throttle.take(DAPP, ACCOUNT)).toBeNull();
		expect(throttle.take(DAPP, ACCOUNT)).not.toBeNull();
	});

	it("counts each origin and each account on its own, whatever the address's case", () => {
		const throttle = createPrepareThrottle(null, () => 1_000_000);
		fill(throttle);
		expect(throttle.take("https://other.test", ACCOUNT)).toBeNull();
		expect(
			throttle.take(DAPP, "0x2222222222222222222222222222222222222222"),
		).toBeNull();
		expect(throttle.take(DAPP, ACCOUNT.toUpperCase())).not.toBeNull();
	});

	it("keeps the count in storage, so a reopened popup does not start again", () => {
		const storage = memoryStorage();
		const clock = () => 1_000_000;
		fill(createPrepareThrottle(storage, clock));
		// another popup: nothing in memory, the same storage
		expect(
			createPrepareThrottle(storage, clock).take(DAPP, ACCOUNT),
		).not.toBeNull();
		expect([...storage.items.keys()]).toEqual([
			`giano:prepare-window:${ACCOUNT}:${DAPP}`,
		]);
	});

	it("still limits in this popup when storage cannot be read or written", () => {
		const broken = {
			getItem: () => {
				throw new Error("site data is blocked");
			},
			setItem: () => {
				throw new Error("site data is blocked");
			},
		};
		const throttle = createPrepareThrottle(broken, () => 1_000_000);
		fill(throttle);
		expect(throttle.take(DAPP, ACCOUNT)).not.toBeNull();
	});

	it("still limits when storage was emptied or corrupted behind it", () => {
		const storage = memoryStorage();
		const throttle = createPrepareThrottle(storage, () => 1_000_000);
		fill(throttle);
		storage.items.clear();
		expect(throttle.take(DAPP, ACCOUNT)).not.toBeNull();
		storage.items.set(`giano:prepare-window:${ACCOUNT}:${DAPP}`, "{not json");
		expect(throttle.take(DAPP, ACCOUNT)).not.toBeNull();
	});

	it("does not let a stored time in the future block the origin for longer than a window", () => {
		const storage = memoryStorage();
		storage.items.set(
			`giano:prepare-window:${ACCOUNT}:${DAPP}`,
			JSON.stringify(Array.from({ length: PREPARE_LIMIT }, () => 9e15)),
		);
		const wait = createPrepareThrottle(storage, () => 1_000_000).take(
			DAPP,
			ACCOUNT,
		);
		expect(wait).toBe(PREPARE_WINDOW_MS);
	});
});
