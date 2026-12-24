import type {
	RegistrationResponseJSON,
	VerifiedRegistrationResponse,
} from "@simplewebauthn/server";
import { verifyRegistrationResponse } from "@simplewebauthn/server";
import {
	cose,
	decodeClientDataJSON,
	decodeCredentialPublicKey,
} from "@simplewebauthn/server/helpers";
import { and, eq, isNotNull, sql } from "drizzle-orm";
import type { Hex } from "viem";
import { z } from "zod";
import type { Db, Tx } from "../db/index.js";
import { credentials, pendingAdditions } from "../db/schema.js";
import { ApiError } from "../errors.js";

/**
 * What registration (routes/webauthn.ts) and the pending-addition deposit and bind
 * (services/pending-additions.ts) share: the registration response's schema and verification, the
 * key's coordinates, and the per-key lock and lookups that keep one key from getting two rows.
 */

/** A WebAuthn registration response, as the browser's `navigator.credentials.create` serialises it. */
export const registrationResponseSchema = z
	.object({
		id: z.string(),
		rawId: z.string(),
		type: z.literal("public-key"),
		response: z
			.object({
				clientDataJSON: z.string(),
				attestationObject: z.string(),
				transports: z.array(z.string()).optional(),
			})
			.passthrough(),
		clientExtensionResults: z.record(z.string(), z.unknown()).default({}),
		authenticatorAttachment: z.string().optional(),
	})
	.passthrough();

export type RegistrationResponse = z.infer<typeof registrationResponseSchema>;

/** The challenge a ceremony response answers, from its clientDataJSON. */
export function extractChallenge(clientDataJSONb64: string): string {
	try {
		return decodeClientDataJSON(clientDataJSONb64).challenge;
	} catch {
		throw new ApiError(
			400,
			"bad-client-data",
			"clientDataJSON could not be decoded",
		);
	}
}

/**
 * Verifies a registration response against the challenge and the tenant's origins and RP ID, and
 * returns what it registers. A response that cannot be verified is a 400 `verification-failed`.
 * `onUnverified` runs when verification completes without verifying (not when it throws): the
 * caller's place to count the failure.
 */
export async function verifyRegistration({
	response,
	expectedChallenge,
	tenant,
	onUnverified,
}: {
	response: RegistrationResponse;
	expectedChallenge: string;
	tenant: { expectedOrigins: string[]; rpId: string };
	onUnverified?: () => void;
}): Promise<NonNullable<VerifiedRegistrationResponse["registrationInfo"]>> {
	let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
	try {
		verification = await verifyRegistrationResponse({
			response: response as unknown as RegistrationResponseJSON,
			expectedChallenge,
			expectedOrigin: tenant.expectedOrigins,
			expectedRPID: tenant.rpId,
			// G4: the client always asks for 'required', so a response without the UV flag came
			// from something other than a genuine Giano client. See docs/G4-WEBAUTHN-USER-VERIFICATION.md.
			requireUserVerification: true,
		});
	} catch (error) {
		throw new ApiError(400, "verification-failed", (error as Error).message);
	}
	if (!verification.verified || !verification.registrationInfo) {
		onUnverified?.();
		throw new ApiError(
			400,
			"verification-failed",
			"registration response could not be verified",
		);
	}
	return verification.registrationInfo;
}

export function coseToXY(cosePublicKey: Uint8Array<ArrayBuffer>): {
	x: Hex;
	y: Hex;
} {
	const decoded = decodeCredentialPublicKey(cosePublicKey);
	if (!cose.isCOSEPublicKeyEC2(decoded)) {
		throw new ApiError(
			400,
			"unsupported-key",
			"only EC2 (P-256) credentials are supported",
		);
	}
	const x = decoded.get(cose.COSEKEYS.x);
	const y = decoded.get(cose.COSEKEYS.y);
	if (!x || !y || x.length !== 32 || y.length !== 32) {
		throw new ApiError(
			400,
			"unsupported-key",
			"credential public key is missing P-256 coordinates",
		);
	}
	const hex = (bytes: Uint8Array): Hex =>
		`0x${Buffer.from(bytes).toString("hex")}` as Hex;
	return { x: hex(x), y: hex(y) };
}

/**
 * Serialises, per tenant and public key, every write that gives a passkey key a row: a registration, a
 * pending-addition deposit and the bind of that deposit. Each one checks, under this lock and in the same
 * transaction as its write, that the tenant does not already hold the key, so two of them cannot both pass.
 */
export async function lockTenantKey(
	tx: Tx,
	tenantId: string,
	x: string,
	y: string,
): Promise<void> {
	await tx.execute(
		sql`SELECT pg_advisory_xact_lock(hashtext(${`passkey-key:${tenantId}:${x.toLowerCase()}:${y.toLowerCase()}`}))`,
	);
}

/** Whether a credential of the tenant, active or removed, has this public key. */
export async function tenantRegisteredKey(
	executor: Db | Tx,
	tenantId: string,
	x: string,
	y: string,
): Promise<boolean> {
	const rows = await executor
		.select({ id: credentials.id })
		.from(credentials)
		.where(
			and(
				eq(credentials.tenantId, tenantId),
				sql`lower(${credentials.publicKeyX}) = ${x.toLowerCase()} AND lower(${credentials.publicKeyY}) = ${y.toLowerCase()}`,
			),
		)
		.limit(1);
	return rows.length > 0;
}

/** Whether a pending addition of the tenant holds this public key as a deposited passkey. */
export async function tenantDepositedKey(
	executor: Db | Tx,
	tenantId: string,
	x: string,
	y: string,
): Promise<boolean> {
	const rows = await executor
		.select({ id: pendingAdditions.id })
		.from(pendingAdditions)
		.where(
			and(
				eq(pendingAdditions.tenantId, tenantId),
				isNotNull(pendingAdditions.credentialId),
				sql`lower(${pendingAdditions.publicKeyX}) = ${x.toLowerCase()} AND lower(${pendingAdditions.publicKeyY}) = ${y.toLowerCase()}`,
			),
		)
		.limit(1);
	return rows.length > 0;
}
