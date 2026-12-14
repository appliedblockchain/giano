import { MockKeyProvider } from "@appliedblockchain/giano-evm-hsm/mock";
import { pino } from "pino";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { describe, expect, it } from "vitest";
import { ConfigError } from "../src/config.js";
import {
	isKeyServiceFailure,
	KeyServiceError,
	keyServiceProvider,
	localLanes,
	resolveLanes,
} from "../src/lanes.js";
import { FakeKmsKey, keyRef, recordingLogger } from "./lane-fakes.js";

/**
 * Executor lanes at boot (OpenSpec `hsm-signing-keys`, task 3.3, design D5): KMS keys resolved with
 * a deadline, a key that does not answer kept as a pending lane, and two keys with one address
 * refused.
 */

const silent = pino({ level: "silent" });
const hsm = (n: number) => ({ kind: "hsm" as const, keyRef: keyRef(n) });

describe("resolveLanes", () => {
	it("builds one lane per KMS key with the mock provider, and logs each lane's address", async () => {
		const keys = [1, 2, 3].map(
			() => new MockKeyProvider({ privateKey: generatePrivateKey() }),
		);
		const { log, entries } = recordingLogger();
		const lanes = await resolveLanes([hsm(1), hsm(2), hsm(3)], {
			providerFor: (ref) =>
				keys[[keyRef(1), keyRef(2), keyRef(3)].indexOf(ref)],
			log,
		});
		const expected = keys.map(
			(key) => privateKeyToAccount(key.privateKeyHex).address,
		);
		expect(lanes.list().map((lane) => lane.address)).toEqual(expected);
		expect(lanes.list().every((lane) => lane.kind === "hsm")).toBe(true);
		expect(lanes.list().every((lane) => lane.available)).toBe(true);
		expect(lanes.list().map((lane) => lane.keyRef)).toEqual([
			keyRef(1),
			keyRef(2),
			keyRef(3),
		]);
		expect(lanes.pending()).toEqual([]);
		const logged = entries
			.filter((entry) => entry.msg === "executor lane")
			.map((entry) => entry.executor);
		expect(logged).toEqual(expected);
	});

	it("keeps a KMS key that fails at boot as a pending lane, out of the lane list, and starts", async () => {
		const good = new FakeKmsKey();
		const down = new FakeKmsKey();
		down.mode = "down";
		const lanes = await resolveLanes([hsm(1), hsm(2)], {
			providerFor: (ref) => (ref === keyRef(1) ? good : down),
			log: silent,
		});
		expect(lanes.list().map((lane) => lane.address)).toEqual([good.address]);
		expect(lanes.pending()).toEqual([{ keyRef: keyRef(2) }]);
		expect(lanes.anyAvailable()).toBe(true);
	});

	it("keeps a KMS key that never answers as a pending lane after the deadline", async () => {
		const hanging = new FakeKmsKey();
		hanging.mode = "hang";
		const started = Date.now();
		const lanes = await resolveLanes([hsm(1)], {
			providerFor: () => hanging,
			deadlineMs: 50,
			log: silent,
		});
		expect(Date.now() - started).toBeLessThan(2_000);
		expect(lanes.list()).toEqual([]);
		expect(lanes.pending()).toEqual([{ keyRef: keyRef(1) }]);
		expect(lanes.anyAvailable()).toBe(false);
	});

	it("starts a key that answers GetPublicKey but refuses Sign out of service", async () => {
		const refusing = new FakeKmsKey();
		refusing.mode = "refuse-sign";
		const lanes = await resolveLanes([hsm(1)], {
			providerFor: () => refusing,
			log: silent,
		});
		expect(lanes.list()).toMatchObject([
			{ address: refusing.address, available: false },
		]);
		expect(lanes.anyAvailable()).toBe(false);
	});

	it("refuses two key references that resolve to one address", async () => {
		const privateKey = generatePrivateKey();
		const first = new FakeKmsKey(privateKey);
		const second = new FakeKmsKey(privateKey);
		const attempt = resolveLanes([hsm(1), hsm(2)], {
			providerFor: (ref) => (ref === keyRef(1) ? first : second),
			log: silent,
		});
		await expect(attempt).rejects.toThrow(ConfigError);
		await expect(attempt).rejects.toThrow(
			`the executor keys ${keyRef(1)} and ${keyRef(2)} have the same address ${first.address}`,
		);
	});

	it("builds local lanes with no network call, always available", async () => {
		const privateKey = generatePrivateKey();
		const lanes = await resolveLanes([{ kind: "local", privateKey }], {
			providerFor: () => {
				throw new Error("no KMS for a local key");
			},
			log: silent,
		});
		expect(lanes.list()).toMatchObject([
			{
				kind: "local",
				address: privateKeyToAccount(privateKey).address,
				keyRef: undefined,
				available: true,
			},
		]);
	});

	it("never takes a local lane out of service", () => {
		const lanes = localLanes([privateKeyToAccount(generatePrivateKey())]);
		const [lane] = lanes.list();
		lanes.markUnavailable(lane, new KeyServiceError("x", "Sign", "down"));
		expect(lane.available).toBe(true);
		expect(
			isKeyServiceFailure(lane, new KeyServiceError("x", "Sign", "down")),
		).toBe(false);
	});
});

describe("keyServiceProvider", () => {
	it("turns every KMS failure and a missed deadline into a KeyServiceError", async () => {
		const key = new FakeKmsKey();
		const wrapped = keyServiceProvider(key, keyRef(1), 50);
		key.mode = "down";
		await expect(wrapped.getPublicKey()).rejects.toBeInstanceOf(
			KeyServiceError,
		);
		key.mode = "refuse-sign";
		await expect(wrapped.sign(new Uint8Array(32))).rejects.toThrow(
			`KMS Sign for ${keyRef(1)} failed: not authorized to perform: kms:Sign`,
		);
		key.mode = "hang";
		await expect(wrapped.sign(new Uint8Array(32))).rejects.toThrow(
			`KMS Sign for ${keyRef(1)} failed: no answer within 50 ms`,
		);
		key.mode = "ok";
		await expect(wrapped.getPublicKey()).resolves.toHaveLength(65);
	});
});
