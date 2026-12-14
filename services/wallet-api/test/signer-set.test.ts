import type { Address } from "viem";
import { describe, expect, it, vi } from "vitest";
import type { ChainServices } from "../src/services/chains.js";
import { createSignerSetCheck } from "../src/services/signer-set.js";
import type { SponsorshipSigner } from "../src/services/sponsorship-signer.js";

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
			signer: fakeSigner().signer,
			kind: "hsm",
			log,
		});
		await check([a.chain, b.chain]);
		expect(a.chain.signerRegistered).toBe(true);
		expect(b.chain.signerRegistered).toBe(false);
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
			signer: fakeSigner().signer,
			kind: "hsm",
			log,
		});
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
			signer: fakeSigner().signer,
			kind: "local",
			log,
		});
		await check([chain]);
		expect(chain.signerRegistered).toBe(false);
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
			signer: fakeSigner().signer,
			kind: "hsm",
			log,
		});
		await check([chain]);
		expect(chain.signerRegistered).toBe(false);
		state.signers.add(ADDRESS);
		await check([chain]);
		await check([chain]);
		expect(chain.signerRegistered).toBe(true);
		expect(about(1).map((line) => line.level)).toEqual(["error", "info"]);
	});

	it("finds an address removed from the signer set while running, and logs it once at error level", async () => {
		const { log, about } = fakeLog();
		const { chain, state } = fakeChain(1);
		state.signers.add(ADDRESS);
		const check = createSignerSetCheck({
			signer: fakeSigner().signer,
			kind: "hsm",
			log,
		});
		await check([chain]);
		state.signers.delete(ADDRESS);
		await check([chain]);
		await check([chain]);
		expect(chain.signerRegistered).toBe(false);
		expect(about(1).map((line) => line.level)).toEqual(["info", "error"]);
	});

	it("leaves a chain that is unavailable unknown, and checks it once it recovers", async () => {
		const { log } = fakeLog();
		const { chain, state } = fakeChain(1);
		state.signers.add(ADDRESS);
		chain.status = "unavailable";
		const check = createSignerSetCheck({
			signer: fakeSigner().signer,
			kind: "hsm",
			log,
		});
		await check([chain]);
		expect(chain.signerRegistered).toBeUndefined();
		expect(state.isSignerCalls).toBe(0);
		chain.status = "ready";
		await check([chain]);
		expect(chain.signerRegistered).toBe(true);
	});

	it("keeps the last answer when the paymaster read fails", async () => {
		const { log } = fakeLog();
		const { chain, state } = fakeChain(1);
		const check = createSignerSetCheck({
			signer: fakeSigner().signer,
			kind: "hsm",
			log,
		});
		state.unreachable = true;
		await check([chain]);
		expect(chain.signerRegistered).toBeUndefined();
		state.unreachable = false;
		state.signers.add(ADDRESS);
		await check([chain]);
		state.unreachable = true;
		await check([chain]);
		expect(chain.signerRegistered).toBe(true);
	});

	it("leaves every chain unknown while the key service is down, and checks once it recovers", async () => {
		const { log } = fakeLog();
		const { chain, state } = fakeChain(1);
		state.signers.add(ADDRESS);
		const signer = fakeSigner();
		signer.state.down = true;
		const check = createSignerSetCheck({
			signer: signer.signer,
			kind: "hsm",
			log,
		});
		await expect(check([chain])).resolves.toBeUndefined();
		expect(chain.signerRegistered).toBeUndefined();
		signer.state.down = false;
		await check([chain]);
		expect(chain.signerRegistered).toBe(true);
	});

	it("skips a chain without sponsorship", async () => {
		const { log } = fakeLog();
		const { chain, state } = fakeChain(1);
		(chain as { sponsorship?: unknown }).sponsorship = undefined;
		const check = createSignerSetCheck({
			signer: fakeSigner().signer,
			kind: "hsm",
			log,
		});
		await check([chain]);
		expect(state.isSignerCalls).toBe(0);
		expect(chain.signerRegistered).toBeUndefined();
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
			signer: fakeSigner().signer,
			kind: "hsm",
			log,
		});
		const older = check([chain]);
		const newer = check([chain]);
		await vi.waitFor(() => expect(reads).toHaveLength(2));
		// The signer was removed: the newer read says false, then the slow older read says true.
		reads[1]?.(false);
		await newer;
		expect(chain.signerRegistered).toBe(false);
		reads[0]?.(true);
		await older;
		expect(chain.signerRegistered).toBe(false);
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
			signer: fakeSigner().signer,
			kind: "hsm",
			log,
		});
		chain.signerRegistered = false;
		const older = check([chain]);
		const newer = check([chain]);
		await vi.waitFor(() => expect(reads).toHaveLength(2));
		reads[1]?.reject(new Error("chain unreachable"));
		await newer;
		reads[0]?.resolve(true);
		await older;
		expect(chain.signerRegistered).toBe(false);
	});

	it("keeps each answer when every read outlasts the next check but answers in order", async () => {
		const { log } = fakeLog();
		const { chain } = fakeChain(1);
		const reads: ((registered: boolean) => void)[] = [];
		(
			chain.paymaster as unknown as { isSigner: () => Promise<boolean> }
		).isSigner = () => new Promise<boolean>((resolve) => reads.push(resolve));
		const check = createSignerSetCheck({
			signer: fakeSigner().signer,
			kind: "hsm",
			log,
		});
		// Each read answers only after the next check has started, as with reads slower than the prober.
		const first = check([chain]);
		const second = check([chain]);
		await vi.waitFor(() => expect(reads).toHaveLength(2));
		reads[0]?.(true);
		await first;
		expect(chain.signerRegistered).toBe(true);
		const third = check([chain]);
		await vi.waitFor(() => expect(reads).toHaveLength(3));
		// The signer was removed.
		reads[1]?.(false);
		await second;
		expect(chain.signerRegistered).toBe(false);
		const fourth = check([chain]);
		await vi.waitFor(() => expect(reads).toHaveLength(4));
		// The signer was added again.
		reads[2]?.(true);
		await third;
		expect(chain.signerRegistered).toBe(true);
		reads[3]?.(true);
		await fourth;
		expect(chain.signerRegistered).toBe(true);
	});
});
