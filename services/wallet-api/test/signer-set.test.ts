import type { Address } from "viem";
import { describe, expect, it, vi } from "vitest";
import type { ChainServices } from "../src/services/chains.js";
import { createSignerSetCheck } from "../src/services/signer-set.js";
import {
	fixedSignerSource,
	type SignerSource,
	type SponsorshipSigner,
} from "../src/services/sponsorship-signer.js";

/**
 * The signer-set check (OpenSpec hsm-signing-keys, design D4) on fake chain entries: what it keeps on
 * each entry, and what it logs. The refusal it drives is tested end to end in sponsorship-hsm.test.ts.
 */

const ADDRESS = "0x1111111111111111111111111111111111111111" as Address;
const PAYMASTER = "0x15a2075f2407427C5dd0BDe9d1966c48BD70E2f2" as Address;

type Logged = { level: "info" | "warn" | "error"; obj: object; msg: string };

function fakeLog() {
	const lines: Logged[] = [];
	const at =
		(level: Logged["level"]) =>
		(obj: object, msg: string): void => {
			lines.push({ level, obj, msg });
		};
	return {
		lines,
		log: { info: at("info"), warn: at("warn"), error: at("error") } as never,
		about: (chainId: number) =>
			lines.filter(
				(line) => "chainId" in line.obj && line.obj.chainId === chainId,
			),
	};
}

/** A chain entry with a fake paymaster whose signer set and reachability a test can change. */
function fakeChain(chainId: number) {
	const state = {
		signers: new Set<string>(),
		unreachable: false,
		isSignerCalls: 0,
	};
	const chain = {
		chainId,
		status: "ready",
		sponsorship: {},
		paymaster: {
			address: PAYMASTER,
			async isSigner(address: Address) {
				state.isSignerCalls += 1;
				if (state.unreachable) throw new Error("chain unreachable");
				return state.signers.has(address);
			},
		},
	} as unknown as ChainServices;
	return { chain, state };
}

function fakeSigner() {
	const state = { down: false };
	const signer: SponsorshipSigner = {
		keyId:
			"arn:aws:kms:eu-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
		address: async () => {
			if (state.down) throw new Error("KMS unreachable");
			return ADDRESS;
		},
		signAuthorisation: async () => "0x",
		health: async () => "ok",
	};
	return { signer, state };
}

describe("the signer-set check", () => {
	it("keeps true for a registered address and false for a missing one, per chain", async () => {
		const { log, lines } = fakeLog();
		const a = fakeChain(1);
		const b = fakeChain(2);
		a.state.signers.add(ADDRESS);
		const check = createSignerSetCheck({
			signer: fixedSignerSource(fakeSigner().signer, "hsm"),
			log,
		}).check;
		await check([a.chain, b.chain]);
		expect(a.chain.signerSet?.registered).toBe(true);
		expect(b.chain.signerSet?.registered).toBe(false);
		// The signer kind, the key reference and the address, logged once.
		expect(lines.filter((line) => line.msg === "sponsorship signer")).toEqual([
			{
				level: "info",
				obj: {
					signerKind: "hsm",
					keyId: fakeSigner().signer.keyId,
					address: ADDRESS,
				},
				msg: "sponsorship signer",
			},
		]);
	});

	it("logs a missing hsm address at error level with the chain, the paymaster and the address, once", async () => {
		const { log, about } = fakeLog();
		const { chain } = fakeChain(84532);
		const check = createSignerSetCheck({
			signer: fixedSignerSource(fakeSigner().signer, "hsm"),
			log,
		}).check;
		await check([chain]);
		await check([chain]);
		await check([chain]);
		expect(about(84532)).toHaveLength(1);
		expect(about(84532)[0]).toMatchObject({
			level: "error",
			obj: { chainId: 84532, paymaster: PAYMASTER, address: ADDRESS },
		});
	});

	it("only warns about a missing local address, naming the chain and the address", async () => {
		const { log, about } = fakeLog();
		const { chain } = fakeChain(31337);
		const check = createSignerSetCheck({
			signer: fixedSignerSource(fakeSigner().signer, "local"),
			log,
		}).check;
		await check([chain]);
		expect(chain.signerSet?.registered).toBe(false);
		expect(about(31337)).toHaveLength(1);
		expect(about(31337)[0]).toMatchObject({
			level: "warn",
			obj: { chainId: 31337, address: ADDRESS },
		});
	});

	it("finds an address added to the signer set after boot, and logs it once", async () => {
		const { log, about } = fakeLog();
		const { chain, state } = fakeChain(1);
		const check = createSignerSetCheck({
			signer: fixedSignerSource(fakeSigner().signer, "hsm"),
			log,
		}).check;
		await check([chain]);
		expect(chain.signerSet?.registered).toBe(false);
		state.signers.add(ADDRESS);
		await check([chain]);
		await check([chain]);
		expect(chain.signerSet?.registered).toBe(true);
		expect(about(1).map((line) => line.level)).toEqual(["error", "info"]);
	});

	it("finds an address removed from the signer set while running, and logs it once at error level", async () => {
		const { log, about } = fakeLog();
		const { chain, state } = fakeChain(1);
		state.signers.add(ADDRESS);
		const check = createSignerSetCheck({
			signer: fixedSignerSource(fakeSigner().signer, "hsm"),
			log,
		}).check;
		await check([chain]);
		state.signers.delete(ADDRESS);
		await check([chain]);
		await check([chain]);
		expect(chain.signerSet?.registered).toBe(false);
		expect(about(1).map((line) => line.level)).toEqual(["info", "error"]);
	});

	it("leaves a chain that is unavailable unknown, and checks it once it recovers", async () => {
		const { log } = fakeLog();
		const { chain, state } = fakeChain(1);
		state.signers.add(ADDRESS);
		chain.status = "unavailable";
		const check = createSignerSetCheck({
			signer: fixedSignerSource(fakeSigner().signer, "hsm"),
			log,
		}).check;
		await check([chain]);
		expect(chain.signerSet?.registered).toBeUndefined();
		expect(state.isSignerCalls).toBe(0);
		chain.status = "ready";
		await check([chain]);
		expect(chain.signerSet?.registered).toBe(true);
	});

	it("keeps the last answer when the paymaster read fails", async () => {
		const { log } = fakeLog();
		const { chain, state } = fakeChain(1);
		const check = createSignerSetCheck({
			signer: fixedSignerSource(fakeSigner().signer, "hsm"),
			log,
		}).check;
		state.unreachable = true;
		await check([chain]);
		expect(chain.signerSet?.registered).toBeUndefined();
		state.unreachable = false;
		state.signers.add(ADDRESS);
		await check([chain]);
		state.unreachable = true;
		await check([chain]);
		expect(chain.signerSet?.registered).toBe(true);
	});

	it("leaves every chain unknown while the key service is down, and checks once it recovers", async () => {
		const { log } = fakeLog();
		const { chain, state } = fakeChain(1);
		state.signers.add(ADDRESS);
		const signer = fakeSigner();
		signer.state.down = true;
		const check = createSignerSetCheck({
			signer: fixedSignerSource(signer.signer, "hsm"),
			log,
		}).check;
		await expect(check([chain])).resolves.toBeUndefined();
		expect(chain.signerSet?.registered).toBeUndefined();
		signer.state.down = false;
		await check([chain]);
		expect(chain.signerSet?.registered).toBe(true);
	});

	it("never throws when the signer cannot be resolved, keeps each value, and checks once it resolves", async () => {
		const { lines, log } = fakeLog();
		const { chain, state } = fakeChain(1);
		state.signers.add(ADDRESS);
		const signer = fixedSignerSource(fakeSigner().signer, "hsm");
		let failing = false;
		const check = createSignerSetCheck({
			// A source whose read fails, as the stored signer's read during a database failover.
			signer: async () => {
				if (failing) throw new Error("connection terminated");
				return signer();
			},
			log,
		}).check;
		await check([chain]);
		expect(chain.signerSet?.registered).toBe(true);
		failing = true;
		state.signers.delete(ADDRESS);
		await expect(check([chain])).resolves.toBeUndefined();
		expect(chain.signerSet?.registered).toBe(true);
		expect(lines).toContainEqual(
			expect.objectContaining({
				level: "warn",
				obj: { error: "connection terminated" },
			}),
		);
		failing = false;
		await check([chain]);
		expect(chain.signerSet?.registered).toBe(false);
	});

	it("skips a chain without sponsorship", async () => {
		const { log } = fakeLog();
		const { chain, state } = fakeChain(1);
		(chain as { sponsorship?: unknown }).sponsorship = undefined;
		const check = createSignerSetCheck({
			signer: fixedSignerSource(fakeSigner().signer, "hsm"),
			log,
		}).check;
		await check([chain]);
		expect(state.isSignerCalls).toBe(0);
		expect(chain.signerSet?.registered).toBeUndefined();
	});

	it("keeps the latest check's answer when an older check answers after it", async () => {
		const { log } = fakeLog();
		const { chain } = fakeChain(1);
		// Each isSigner read waits until the test answers it, in any order.
		const reads: ((registered: boolean) => void)[] = [];
		(
			chain.paymaster as unknown as { isSigner: () => Promise<boolean> }
		).isSigner = () => new Promise<boolean>((resolve) => reads.push(resolve));
		const check = createSignerSetCheck({
			signer: fixedSignerSource(fakeSigner().signer, "hsm"),
			log,
		}).check;
		const older = check([chain]);
		const newer = check([chain]);
		await vi.waitFor(() => expect(reads).toHaveLength(2));
		// The signer was removed: the newer read says false, then the slow older read says true.
		reads[1]?.(false);
		await newer;
		expect(chain.signerSet?.registered).toBe(false);
		reads[0]?.(true);
		await older;
		expect(chain.signerSet?.registered).toBe(false);
	});

	it("drops an older check's answer when the newer check's read fails", async () => {
		const { log } = fakeLog();
		const { chain } = fakeChain(1);
		const reads: {
			resolve: (registered: boolean) => void;
			reject: (error: Error) => void;
		}[] = [];
		(
			chain.paymaster as unknown as { isSigner: () => Promise<boolean> }
		).isSigner = () =>
			new Promise<boolean>((resolve, reject) =>
				reads.push({ resolve, reject }),
			);
		const check = createSignerSetCheck({
			signer: fixedSignerSource(fakeSigner().signer, "hsm"),
			log,
		}).check;
		chain.signerSet = {
			key: `address:${ADDRESS.toLowerCase()}`,
			rank: 0,
			registered: false,
		};
		const older = check([chain]);
		const newer = check([chain]);
		await vi.waitFor(() => expect(reads).toHaveLength(2));
		reads[1]?.reject(new Error("chain unreachable"));
		await newer;
		reads[0]?.resolve(true);
		await older;
		expect(chain.signerSet?.registered).toBe(false);
	});

	it("keeps each answer when every read outlasts the next check but answers in order", async () => {
		const { log } = fakeLog();
		const { chain } = fakeChain(1);
		const reads: ((registered: boolean) => void)[] = [];
		(
			chain.paymaster as unknown as { isSigner: () => Promise<boolean> }
		).isSigner = () => new Promise<boolean>((resolve) => reads.push(resolve));
		const check = createSignerSetCheck({
			signer: fixedSignerSource(fakeSigner().signer, "hsm"),
			log,
		}).check;
		// Each read answers only after the next check has started, as with reads slower than the prober.
		const first = check([chain]);
		const second = check([chain]);
		await vi.waitFor(() => expect(reads).toHaveLength(2));
		reads[0]?.(true);
		await first;
		expect(chain.signerSet?.registered).toBe(true);
		const third = check([chain]);
		await vi.waitFor(() => expect(reads).toHaveLength(3));
		// The signer was removed.
		reads[1]?.(false);
		await second;
		expect(chain.signerSet?.registered).toBe(false);
		const fourth = check([chain]);
		await vi.waitFor(() => expect(reads).toHaveLength(4));
		// The signer was added again.
		reads[2]?.(true);
		await third;
		expect(chain.signerSet?.registered).toBe(true);
		reads[3]?.(true);
		await fourth;
		expect(chain.signerSet?.registered).toBe(true);
	});

	describe("results kept for each version of the stored signer", () => {
		const OTHER = "0x2222222222222222222222222222222222222222" as Address;

		/** A source over a stored signer that a test switches, as a platform admin on another replica does. */
		function storedSource(start: { address: Address; version: number }) {
			const row = { ...start };
			const signer = fakeSigner().signer;
			const source: SignerSource = async () => ({
				ok: true,
				kind: "hsm",
				signer,
				address: row.address,
				setKey: `version:${row.version}`,
				rank: row.version,
			});
			const active = async () => {
				const resolved = await source();
				if (!resolved.ok) throw new Error("no signer");
				return resolved;
			};
			return { row, source, active };
		}

		it("checks the new address itself on the first request after a switch on another replica", async () => {
			const { log } = fakeLog();
			const { chain, state } = fakeChain(8453);
			state.signers.add(ADDRESS);
			state.signers.add(OTHER);
			const stored = storedSource({ address: ADDRESS, version: 1 });
			const signerSet = createSignerSetCheck({ signer: stored.source, log });
			await signerSet.check([chain]);
			expect(chain.signerSet).toEqual({
				key: "version:1",
				rank: 1,
				registered: true,
			});
			// Another replica switches to OTHER: this one has no result for version 2 yet.
			stored.row.address = OTHER;
			stored.row.version = 2;
			const calls = state.isSignerCalls;
			// Two requests at once share one check, and need no prober pass.
			const [first, second] = await Promise.all([
				signerSet.ensure(chain, await stored.active()),
				signerSet.ensure(chain, await stored.active()),
			]);
			expect([first, second]).toEqual([true, true]);
			expect(state.isSignerCalls).toBe(calls + 1);
			expect(chain.signerSet).toEqual({
				key: "version:2",
				rank: 2,
				registered: true,
			});
		});

		it("does not use a result from before a switch from A to B and back to A", async () => {
			const { log } = fakeLog();
			const { chain, state } = fakeChain(8453);
			const stored = storedSource({ address: ADDRESS, version: 1 });
			const signerSet = createSignerSetCheck({ signer: stored.source, log });
			// R2 holds a result for A at version 1: A is a signer.
			state.signers.add(ADDRESS);
			await signerSet.check([chain]);
			expect(await signerSet.ensure(chain, await stored.active())).toBe(true);
			// A switch to B and back to A on R1; A was removed from the signer set meanwhile.
			stored.row.version = 3;
			state.signers.delete(ADDRESS);
			const calls = state.isSignerCalls;
			expect(await signerSet.ensure(chain, await stored.active())).toBe(false);
			expect(state.isSignerCalls).toBe(calls + 1);
		});

		it("never lets an answer for an older version replace a newer version's", async () => {
			const { log } = fakeLog();
			const { chain } = fakeChain(8453);
			const reads: ((registered: boolean) => void)[] = [];
			(
				chain.paymaster as unknown as { isSigner: () => Promise<boolean> }
			).isSigner = () => new Promise<boolean>((resolve) => reads.push(resolve));
			const stored = storedSource({ address: ADDRESS, version: 1 });
			const signerSet = createSignerSetCheck({ signer: stored.source, log });
			const older = signerSet.check([chain]);
			await vi.waitFor(() => expect(reads).toHaveLength(1));
			stored.row.address = OTHER;
			stored.row.version = 2;
			const newer = signerSet.ensure(chain, await stored.active());
			await vi.waitFor(() => expect(reads).toHaveLength(2));
			reads[1]?.(true);
			await newer;
			reads[0]?.(false);
			await older;
			expect(chain.signerSet).toEqual({
				key: "version:2",
				rank: 2,
				registered: true,
			});
		});

		it("keeps a switch's own check for the new version", async () => {
			const { log } = fakeLog();
			const { chain, state } = fakeChain(8453);
			const stored = storedSource({ address: OTHER, version: 4 });
			const signerSet = createSignerSetCheck({ signer: stored.source, log });
			signerSet.record(
				chain,
				await stored.active(),
				true,
				signerSet.reserve(chain),
			);
			expect(await signerSet.ensure(chain, await stored.active())).toBe(true);
			expect(state.isSignerCalls).toBe(0);
		});

		it("does not let a switch's own check replace a newer check of the new version that answered first", async () => {
			const { log } = fakeLog();
			const { chain, state } = fakeChain(8453);
			const stored = storedSource({ address: OTHER, version: 4 });
			const signerSet = createSignerSetCheck({ signer: stored.source, log });
			// The switch numbers its check, then reads `true` before it stores version 4.
			const reserved = signerSet.reserve(chain);
			// The address is removed, and a check of version 4 that started later answers first.
			await signerSet.check([chain]);
			expect(chain.signerSet?.registered).toBe(false);
			expect(state.isSignerCalls).toBe(1);
			// The switch's own result, read before, arrives last and is not kept.
			signerSet.record(chain, await stored.active(), true, reserved);
			expect(chain.signerSet).toEqual({
				key: "version:4",
				rank: 4,
				registered: false,
			});
		});
	});
});
