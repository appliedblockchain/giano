import type { GianoProviderInjection } from "../injection";
import {
	assertCredentialInfo,
	assertDecodedUserId,
	assertHexAddress,
	assertHexHash,
	assertNonEmptyBufferSource,
	assertXYVector,
} from "../types";

type HookKey = keyof GianoProviderInjection;

/** What a hook resolves to (its return value, awaited). */
type HookResult<K extends HookKey> = Awaited<
	ReturnType<NonNullable<GianoProviderInjection[K]>>
>;

/**
 * One check per injection hook, run on what the implementation returned. Each one throws when the
 * value is not what the interface promises and returns the value otherwise. The key order is the
 * order the hooks are wrapped in.
 */
export const resultValidators: {
	readonly [K in HookKey]-?: (result: HookResult<K>) => HookResult<K>;
} = Object.freeze({
	getNameForCredential(name) {
		if (typeof name !== "string" || name.length === 0) {
			throw new Error("The credential name must be a non-empty string");
		}
		return name;
	},
	getNameForWallet(name) {
		if (typeof name !== "string" || name.length === 0) {
			throw new Error("The passkey name must be a non-empty string");
		}
		return name;
	},
	getCredentialInfo(info) {
		assertCredentialInfo(info);

		return info;
	},
	onCredentialCreated(address) {
		if (address === null) {
			return null;
		}
		assertHexAddress(address, { descriptor: "The wallet address" });

		return address;
	},
	encodeUserId(encodedUserId) {
		assertNonEmptyBufferSource(encodedUserId, {
			descriptor: "The encoded user ID",
		});

		return encodedUserId;
	},
	decodeUserId(decoded) {
		assertDecodedUserId(decoded);

		return decoded;
	},
	onCredentialSignedIn(value) {
		if (typeof value === "boolean") {
			return value;
		}
		if (typeof value !== "string") {
			throw new Error(
				"onCredentialSignedIn must return a boolean or a wallet address",
			);
		}
		assertHexAddress(value, { descriptor: "The signed-in wallet address" });

		return value;
	},
	getPublicKeyByCredentialId(xyVector) {
		assertXYVector(xyVector);

		return xyVector;
	},
	onCredentialKey(result) {
		return result;
	},
	snapshotSession(restore) {
		if (typeof restore !== "function") {
			throw new Error("snapshotSession must return a function");
		}
		return restore;
	},
	submitUserOperation(hash) {
		assertHexHash(hash, { descriptor: "User operation hash" });

		return hash;
	},
});

/**
 * The hooks that answer synchronously. Their wrapper returns, and throws, synchronously too; every
 * other hook's wrapper is async, so a hook that throws rejects.
 */
export const synchronousHooks: ReadonlySet<HookKey> = new Set<HookKey>([
	"snapshotSession",
]);
