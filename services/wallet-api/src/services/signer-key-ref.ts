import type { Hex } from "viem";
import { KMS_KEY_ARN_FORMAT, parseKmsKeyArn } from "./kms-key-arn.js";

/**
 * The environment's sponsorship signer, read from `SPONSORSHIP_SIGNER_KEY_REF` (openspec
 * sponsorship-signer-self-hosted, design D2). The value's format gives the kind: a KMS key ARN is `hsm`,
 * and a 32-byte hex private key is `local`. The two formats cannot overlap.
 */

/** The signer the environment names. */
export type EnvironmentSigner =
	| { kind: "local"; privateKey: Hex }
	| { kind: "hsm"; keyRef: string };

/** Both accepted formats, for an error message. */
export const SIGNER_KEY_REF_FORMATS = `a KMS key ARN (${KMS_KEY_ARN_FORMAT}) or a 32-byte hex private key (0x and 64 hex digits)`;

/**
 * The signer that `SPONSORSHIP_SIGNER_KEY_REF` names; undefined when it is unset or empty, and "invalid"
 * for any other value. Never log or show an invalid value: it could be a mistyped private key.
 */
export function parseSignerKeyRef(
	value: string | undefined,
): EnvironmentSigner | "invalid" | undefined {
	if (!value) return undefined;
	if (parseKmsKeyArn(value)) return { kind: "hsm", keyRef: value };
	if (/^0x[0-9a-fA-F]{64}$/.test(value))
		return { kind: "local", privateKey: value as Hex };
	return "invalid";
}

/**
 * The boot warning for a `SPONSORSHIP_SIGNER_KIND` that is still set, or undefined. Earlier releases read
 * the kind from it; it now has no effect. When it says another kind than the key's format, the warning
 * names both, because one of the two may be a mistake. Never shows the key, nor an unknown value of the
 * variable: either could be a private key. Remove this one release later (openspec
 * sponsorship-signer-self-hosted, design D2).
 */
export function ignoredSignerKindWarning(
	env: NodeJS.ProcessEnv,
): string | undefined {
	const declared = env.SPONSORSHIP_SIGNER_KIND;
	if (!declared) return undefined;
	const ignored =
		"SPONSORSHIP_SIGNER_KIND is ignored and can be removed: the format of SPONSORSHIP_SIGNER_KEY_REF gives the kind of the sponsorship signer";
	const key = parseSignerKeyRef(env.SPONSORSHIP_SIGNER_KEY_REF);
	if (!key || key === "invalid") return ignored;
	if (declared === "local" && key.kind === "hsm")
		return `${ignored}. It says local, but SPONSORSHIP_SIGNER_KEY_REF is a KMS key ARN (hsm), so the environment's signer is that KMS key. Check that this is the key you want`;
	if (declared === "hsm" && key.kind === "local")
		return `${ignored}. It says hsm, but SPONSORSHIP_SIGNER_KEY_REF is a private key (local), so the environment's signer is that local key. Check that this is the key you want`;
	return ignored;
}
