import {
	toTenantId as contractsToTenantId,
	toTenantUuid as contractsToTenantUuid,
	type TenantIdHex,
} from "@appliedblockchain/giano-contracts";
import { PaymasterSdkError } from "./errors";

/**
 * Tenant identifiers.
 *
 * The contract keys tenants by a raw 16-byte value; Giano's `tenants.id` is a UUID. The conversion
 * between the two spellings lives once, in `@appliedblockchain/giano-contracts` (`tenant-id.ts`),
 * which the deploy tooling shares. This module keeps the SDK's names for it, and its error class:
 * what the contracts package rejects with an `Error`, the SDK rejects with a `PaymasterSdkError`
 * carrying the same message.
 *
 * `0x` + 32 hex characters is the on-chain spelling; `8-4-4-4-12` is the human one.
 */

export {
	isTenantIdHex,
	isTenantUuid,
	type TenantIdHex,
} from "@appliedblockchain/giano-contracts";

/** Runs `convert`, rethrowing its rejection as the SDK's own error class. */
function asSdkError<T>(convert: () => T): T {
	try {
		return convert();
	} catch (error) {
		throw new PaymasterSdkError((error as Error).message);
	}
}

/**
 * Normalises any accepted spelling of a tenant id to `bytes16`.
 *
 * Accepts a UUID (with or without dashes) or an already-normalised `0x…` 16-byte string, in any
 * case. Rejects everything else loudly: a mistyped id that happened to parse would address a
 * different tenant, and the contract would report it only as `UnknownTenant`.
 */
export function toTenantId(id: string): TenantIdHex {
	return asSdkError(() => contractsToTenantId(id));
}

/**
 * Renders a `bytes16` tenant id as a UUID, which is how it appears everywhere outside the chain —
 * the backend's tenant table, dashboards, support tickets.
 */
export function toTenantUuid(id: TenantIdHex): string {
	return asSdkError(() => contractsToTenantUuid(id));
}
