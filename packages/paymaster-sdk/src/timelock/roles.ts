import { type Hex, keccak256, toBytes, zeroHash } from "viem";

/** The timelock's own roles, OpenZeppelin's names hashed as `TimelockController` hashes them. */
export const TIMELOCK_ROLE_NAMES = [
	"PROPOSER_ROLE",
	"EXECUTOR_ROLE",
	"CANCELLER_ROLE",
] as const;

export type TimelockRoleName = (typeof TIMELOCK_ROLE_NAMES)[number];

/** Role name → its `bytes32` identifier on the timelock. Pinned in `test/timelock.test.ts`. */
export const TIMELOCK_ROLES: Record<TimelockRoleName, Hex> = Object.fromEntries(
	TIMELOCK_ROLE_NAMES.map((name) => [name, keccak256(toBytes(name))]),
) as Record<TimelockRoleName, Hex>;

/** Resolves one of the timelock's own role hashes to its name. */
export function timelockRoleName(role: Hex): TimelockRoleName | undefined {
	return TIMELOCK_ROLE_NAMES.find(
		(name) => TIMELOCK_ROLES[name].toLowerCase() === role.toLowerCase(),
	);
}

/**
 * A timelock role hash as an event shows it: one of the timelock's own roles, or
 * `DEFAULT_ADMIN_ROLE` for the zero hash, which OpenZeppelin's `AccessControl` emits as the admin
 * of each role. `undefined` for any other hash.
 */
export function timelockRoleLabel(
	role: Hex,
): TimelockRoleName | "DEFAULT_ADMIN_ROLE" | undefined {
	return (
		timelockRoleName(role) ??
		(role.toLowerCase() === zeroHash ? "DEFAULT_ADMIN_ROLE" : undefined)
	);
}
