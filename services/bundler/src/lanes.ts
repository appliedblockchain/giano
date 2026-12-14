import {
	type EcdsaSignature,
	HsmSigner,
	type KeyProvider,
} from "@appliedblockchain/giano-evm-hsm/core";
import { toViemAccount } from "@appliedblockchain/giano-evm-hsm/viem";
import { type Logger, pino } from "pino";
import {
	type Address,
	type Hex,
	hexToBytes,
	isAddressEqual,
	keccak256,
	recoverAddress,
	serializeSignature,
	stringToHex,
} from "viem";
import { type LocalAccount, privateKeyToAccount } from "viem/accounts";
import { ConfigError, type ExecutorDescription } from "./config.js";

/**
 * The executor lanes (OpenSpec `hsm-signing-keys`, design D5): one lane per executor key, shared by
 * every chain, because a key is shared by every chain. A lane holds a viem `LocalAccount` and an
 * availability flag. A KMS lane whose key does not sign is out of service on every chain, and the
 * process keeps running; a background check returns it when its key signs again. A local lane is
 * always available.
 *
 * A KMS key whose address is not known yet (it did not answer at boot) is a pending lane: it is not in
 * the lane list, so it takes no operation, simulation, balance read or metric until it joins.
 */

/** Every KMS call fails after this long: the same deadline as wallet-api's sponsorship signer. */
export const KMS_CALL_DEADLINE_MS = 5_000;
/** How often the background check probes the lanes that are out of service or pending. */
export const LANE_CHECK_INTERVAL_MS = 30_000;

/**
 * The digest the signing probe asks KMS to sign: wallet-api's probe digest. It is the keccak256 of a
 * fixed text, so it can never be a transaction's signing hash: the probe signature authorises nothing.
 */
export const KMS_PROBE_DIGEST: Hex = keccak256(
	stringToHex("giano kms signing probe"),
);

/**
 * A KMS call for a lane failed: an AWS SDK error, a network error or a missed deadline. Only this
 * error, on a KMS lane, takes a lane out of service or moves an operation to another lane.
 */
export class KeyServiceError extends Error {
	readonly keyRef: string;
	constructor(keyRef: string, operation: string, cause: unknown) {
		super(
			`KMS ${operation} for ${keyRef} failed: ${cause instanceof Error ? cause.message : String(cause)}`,
			{ cause },
		);
		this.name = "KeyServiceError";
		this.keyRef = keyRef;
	}
}

/** Wraps a KMS key provider: a deadline on every call, and every failure as a `KeyServiceError`. */
export function keyServiceProvider(
	provider: KeyProvider,
	keyRef: string,
	deadlineMs = KMS_CALL_DEADLINE_MS,
): KeyProvider {
	const call = <T>(operation: string, run: () => Promise<T>): Promise<T> => {
		let timer: NodeJS.Timeout | undefined;
		const deadline = new Promise<never>((_, reject) => {
			timer = setTimeout(
				() => reject(new Error(`no answer within ${deadlineMs} ms`)),
				deadlineMs,
			);
			timer.unref();
		});
		return Promise.race([run(), deadline])
			.catch((error: unknown) => {
				throw new KeyServiceError(keyRef, operation, error);
			})
			.finally(() => clearTimeout(timer));
	};
	return {
		getPublicKey: () => call("GetPublicKey", () => provider.getPublicKey()),
		sign: (digest: Uint8Array): Promise<EcdsaSignature> =>
			call("Sign", () => provider.sign(digest)),
	};
}

export type LaneKind = ExecutorDescription["kind"];

export type Lane = {
	readonly kind: LaneKind;
	readonly account: LocalAccount;
	readonly address: Address;
	/** The KMS key ARN of a KMS lane; undefined for a local lane. */
	readonly keyRef: string | undefined;
	/** False while a KMS lane's key does not sign. A local lane is always available. */
	readonly available: boolean;
};

/** A KMS key whose address is not known yet. It is listed by its key reference only. */
export type PendingLane = { readonly keyRef: string };

/** Only a `KeyServiceError` on a KMS lane changes the lane's availability or moves an operation. */
export function isKeyServiceFailure(lane: Lane, error: unknown): boolean {
	return lane.kind === "hsm" && error instanceof KeyServiceError;
}

export type LaneListener = {
	/** A pending lane got its address, and joined the lane list of every chain. */
	joined?(lane: Lane): void;
	/** A lane returned to service. */
	available?(lane: Lane): void;
	/** A lane went out of service. */
	unavailable?(lane: Lane): void;
};

export type LaneSet = {
	/** The lanes with an address, in configuration order of the time they joined. */
	list(): readonly Lane[];
	/** The KMS keys whose address is not known yet, or whose address another lane already has. */
	pending(): readonly PendingLane[];
	anyAvailable(): boolean;
	/** A submitter saw a `KeyServiceError` on this lane: out of service on every chain. */
	markUnavailable(lane: Lane, error: unknown): void;
	subscribe(listener: LaneListener): () => void;
	/** One background check now: resolve pending lanes, probe the lanes out of service. */
	check(): Promise<void>;
	/** Runs the background check every `checkIntervalMs`. */
	start(): void;
	stop(): void;
};

type MutableLane = { -readonly [K in keyof Lane]: Lane[K] };
type KmsKey = { keyRef: string; signer: HsmSigner };
type Pending = KmsKey & { duplicateOf?: string };

/**
 * The signing probe, as in wallet-api: `Sign` on the probe digest, recovered to the key's address.
 * `GetPublicKey` alone is not enough, because it can succeed while `kms:Sign` is refused.
 */
async function probe(key: KmsKey, address: Address): Promise<void> {
	const signature = await key.signer.sign(hexToBytes(KMS_PROBE_DIGEST));
	const recovered = await recoverAddress({
		hash: KMS_PROBE_DIGEST,
		signature: serializeSignature(signature),
	});
	if (!isAddressEqual(recovered, address)) {
		throw new Error(
			`the KMS key ${key.keyRef} signed for ${recovered}, not for its address ${address}`,
		);
	}
}

/** The lane's name in a log line or an error: its key ARN, or "a local key" (never the key itself). */
const laneName = (lane: { keyRef?: string }) => lane.keyRef ?? "a local key";

function createLaneSet(options: {
	lanes: { lane: MutableLane; key?: KmsKey }[];
	pending: Pending[];
	checkIntervalMs: number;
	log: Logger;
}): LaneSet {
	const { log } = options;
	const lanes = options.lanes;
	const pending = options.pending;
	const listeners = new Set<LaneListener>();
	let checking: Promise<void> | undefined;
	let timer: NodeJS.Timeout | undefined;

	const notify = (event: keyof LaneListener, lane: Lane) => {
		for (const listener of [...listeners]) listener[event]?.(lane);
	};

	const returnToService = (record: { lane: MutableLane }) => {
		record.lane.available = true;
		log.info(
			{ executor: record.lane.address, keyRef: record.lane.keyRef },
			"executor lane back in service: its KMS key signs again",
		);
		notify("available", record.lane);
	};

	/** A pending key's address, the duplicate check, the probe, then the lane list of every chain. */
	const resolvePending = async (entry: Pending) => {
		let address: Address;
		try {
			address = await entry.signer.getAddress();
		} catch (error) {
			log.warn(
				{ keyRef: entry.keyRef, err: error },
				"executor lane still pending: its KMS key does not answer",
			);
			return;
		}
		const other = lanes.find((record) =>
			isAddressEqual(record.lane.address, address),
		);
		if (other) {
			entry.duplicateOf = laneName(other.lane);
			log.error(
				{ keyRef: entry.keyRef, duplicateOf: entry.duplicateOf, address },
				"executor lane stays out of service: its KMS key has the address of another lane",
			);
			return;
		}
		const lane: MutableLane = {
			kind: "hsm",
			account: await toViemAccount(entry.signer),
			address,
			keyRef: entry.keyRef,
			available: false,
		};
		try {
			await probe(entry, address);
			lane.available = true;
		} catch (error) {
			log.warn(
				{ executor: address, keyRef: entry.keyRef, err: error },
				"executor lane joins out of service: its KMS key does not sign",
			);
		}
		pending.splice(pending.indexOf(entry), 1);
		lanes.push({ lane, key: entry });
		log.info(
			{ executor: address, keyRef: entry.keyRef, available: lane.available },
			"executor lane joined",
		);
		notify("joined", lane);
	};

	const check = async () => {
		// One at a time: in order, so two pending keys with one address cannot both join.
		for (const entry of pending.filter((item) => !item.duplicateOf))
			await resolvePending(entry);
		await Promise.all(
			lanes
				.filter((record) => record.key && !record.lane.available)
				.map(async (record) => {
					const key = record.key as KmsKey;
					try {
						await probe(key, record.lane.address);
					} catch (error) {
						log.warn(
							{ executor: record.lane.address, keyRef: key.keyRef, err: error },
							"executor lane still out of service: its KMS key does not sign",
						);
						return;
					}
					if (!record.lane.available) returnToService(record);
				}),
		);
	};

	const runCheck = () => {
		if (!checking) {
			checking = check().finally(() => {
				checking = undefined;
			});
		}
		return checking;
	};

	return {
		list: () => lanes.map((record) => record.lane),
		pending: () => pending.map((entry) => ({ keyRef: entry.keyRef })),
		anyAvailable: () => lanes.some((record) => record.lane.available),
		markUnavailable(lane, error) {
			const record = lanes.find((item) => item.lane === lane);
			if (!record || lane.kind !== "hsm" || !record.lane.available) return;
			record.lane.available = false;
			log.error(
				{ executor: lane.address, keyRef: lane.keyRef, err: error },
				"executor lane out of service: its KMS key did not sign",
			);
			notify("unavailable", lane);
		},
		subscribe(listener) {
			listeners.add(listener);
			return () => {
				listeners.delete(listener);
			};
		},
		check: runCheck,
		start() {
			if (timer) return;
			timer = setInterval(() => {
				void runCheck().catch((error: unknown) =>
					log.error({ err: error }, "executor lane check failed"),
				);
			}, options.checkIntervalMs);
			timer.unref();
		},
		stop() {
			clearInterval(timer);
			timer = undefined;
		},
	};
}

/** Lanes over local accounts only, always available: tests, and the default `local` kind. */
export function localLanes(accounts: LocalAccount[], log?: Logger): LaneSet {
	return createLaneSet({
		lanes: accounts.map((account) => ({
			lane: {
				kind: "local",
				account,
				address: account.address,
				keyRef: undefined,
				available: true,
			},
		})),
		pending: [],
		checkIntervalMs: LANE_CHECK_INTERVAL_MS,
		log: log ?? pino({ level: "silent" }),
	});
}

/**
 * Turns the configured executors into lanes at boot. A local key becomes a lane at once. A KMS key
 * gets its address with one `GetPublicKey`, then a signing probe: a key that does not answer becomes
 * a pending lane, and a key that answers but does not sign joins out of service. Neither stops the
 * bundler. Two keys with one address refuse start-up (`ConfigError`), because the two lanes would
 * send with the same nonces.
 */
export async function resolveLanes(
	executors: ExecutorDescription[],
	options: {
		/** The KMS key provider for a key ARN. Wrapped here with the deadline and `KeyServiceError`. */
		providerFor: (keyRef: string) => KeyProvider;
		deadlineMs?: number;
		checkIntervalMs?: number;
		log: Logger;
	},
): Promise<LaneSet> {
	const { log } = options;
	const deadlineMs = options.deadlineMs ?? KMS_CALL_DEADLINE_MS;
	const resolved = await Promise.all(
		executors.map(
			async (
				executor,
			): Promise<
				{ lane: MutableLane; key?: KmsKey } | { pending: Pending }
			> => {
				if (executor.kind === "local") {
					const account = privateKeyToAccount(executor.privateKey);
					return {
						lane: {
							kind: "local",
							account,
							address: account.address,
							keyRef: undefined,
							available: true,
						},
					};
				}
				const key: KmsKey = {
					keyRef: executor.keyRef,
					signer: new HsmSigner(
						keyServiceProvider(
							options.providerFor(executor.keyRef),
							executor.keyRef,
							deadlineMs,
						),
					),
				};
				let address: Address;
				try {
					address = await key.signer.getAddress();
				} catch (error) {
					log.error(
						{ keyRef: key.keyRef, err: error },
						"executor lane pending: its KMS key did not answer at boot",
					);
					return { pending: key };
				}
				const lane: MutableLane = {
					kind: "hsm",
					account: await toViemAccount(key.signer),
					address,
					keyRef: key.keyRef,
					available: false,
				};
				try {
					await probe(key, address);
					lane.available = true;
				} catch (error) {
					log.error(
						{ executor: address, keyRef: key.keyRef, err: error },
						"executor lane out of service: its KMS key does not sign",
					);
				}
				return { lane, key };
			},
		),
	);

	const lanes = resolved.flatMap((item) => ("lane" in item ? [item] : []));
	const pending = resolved.flatMap((item) =>
		"pending" in item ? [item.pending] : [],
	);
	for (const [index, record] of lanes.entries()) {
		const other = lanes
			.slice(0, index)
			.find((earlier) =>
				isAddressEqual(earlier.lane.address, record.lane.address),
			);
		if (other) {
			throw new ConfigError(
				`FATAL: the executor keys ${laneName(other.lane)} and ${laneName(record.lane)} have the same address ${record.lane.address}`,
			);
		}
	}
	for (const { lane } of lanes) {
		log.info(
			{
				executor: lane.address,
				kind: lane.kind,
				keyRef: lane.keyRef,
				available: lane.available,
			},
			"executor lane",
		);
	}
	return createLaneSet({
		lanes,
		pending,
		checkIntervalMs: options.checkIntervalMs ?? LANE_CHECK_INTERVAL_MS,
		log,
	});
}
