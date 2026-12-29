import type { Address } from "viem";
import { type EntryPointRevert, ERROR_CODES, RpcError } from "./errors.js";
import type { UserOp } from "./userop.js";

/**
 * Who pays for a handleOps that passed simulation and reverted on chain: the entity at fault is
 * refused for a while, since each such revert is the executor's loss.
 */

/** How long an entity whose handleOps reverted on chain is refused: each such revert is the executor's loss. */
const REVERT_BAN_MS = 24 * 60 * 60 * 1000;

export type Entity = "sender" | "factory" | "paymaster";

/**
 * Who a handleOps that passed simulation and reverted on chain is held against, from the FailedOp
 * reason the EntryPoint gives when the transaction is replayed (`undefined`: the replay passed).
 * The ERC-4337 reason codes name the entity: AA1x the factory, AA2x/AA4x the account, AA3x the
 * paymaster. Nobody is blamed for a nonce race (AA25: the same operation landed through another
 * bundler or instance) or for the bundler's own faults (AA9x other than a malformed operation).
 * A revert that names no entity stays with the sender, whose operation got past the simulation.
 * EntryPoint v0.9 has no AA10: it ignores the initCode of a sender that already has code, so a
 * creation that someone else made first reverts nothing and blames no factory.
 */
export function entityAtFault(
	op: Pick<UserOp, "sender" | "factory" | "paymaster">,
	revert: EntryPointRevert | undefined,
): { entity: Entity; address: Address } | undefined {
	const sender = { entity: "sender" as const, address: op.sender };
	if (revert?.kind !== "failed-op") return sender;
	const code = revert.reason.slice(0, 4);
	if (code === "AA25") return undefined;
	if (code.startsWith("AA1"))
		return op.factory ? { entity: "factory", address: op.factory } : sender;
	if (code.startsWith("AA3") || code.startsWith("AA5"))
		return op.paymaster
			? { entity: "paymaster", address: op.paymaster }
			: sender;
	if (code.startsWith("AA9") && code !== "AA93" && code !== "AA94")
		return undefined;
	return sender;
}

export type Reputation = ReturnType<typeof createReputation>;

export function createReputation(options: {
	/** The deployment's own paymasters, never banned for an on-chain revert. */
	trustedPaymasters: Address[];
	/** The deployment's own account factories, never banned for an on-chain revert. */
	trustedFactories: Address[];
}) {
	/**
	 * Entities (lower-case address) blamed for a handleOps that was mined and reverted, and until
	 * when operations that use them are refused.
	 */
	const bannedUntil = new Map<string, number>();
	const banned = (address: Address) =>
		(bannedUntil.get(address.toLowerCase()) ?? 0) > Date.now();
	const trusted = {
		paymaster: new Set(
			options.trustedPaymasters.map((address) => address.toLowerCase()),
		),
		factory: new Set(
			options.trustedFactories.map((address) => address.toLowerCase()),
		),
	};

	/**
	 * An entity that already cost an executor a reverted handleOps is not simulated again: the
	 * simulation is what it got past.
	 */
	const refuseBanned = (op: UserOp) => {
		const refused = (
			[
				["sender", op.sender],
				["factory", op.factory],
				["paymaster", op.paymaster],
			] as const
		).find(([, address]) => address !== undefined && banned(address));
		if (refused)
			throw new RpcError(
				ERROR_CODES.banned,
				`${refused[0]} ${refused[1]} is banned: an earlier operation that used it passed simulation and reverted on chain`,
			);
	};

	return {
		refuseBanned,
		/**
		 * `found` unless it is one of the deployment's own: its paymaster and factory are run by its
		 * operator and shared by every user: banning one would stop every sponsored operation, or
		 * every account creation, so their reverts are only logged.
		 */
		bannable: (
			found: { entity: Entity; address: Address } | undefined,
		): { entity: Entity; address: Address } | undefined =>
			found &&
			found.entity !== "sender" &&
			trusted[found.entity].has(found.address.toLowerCase())
				? undefined
				: found,
		ban: (address: Address): void => {
			bannedUntil.set(address.toLowerCase(), Date.now() + REVERT_BAN_MS);
		},
		/** Forgets the bans that have run out. */
		prune: (): void => {
			for (const [sender, until] of bannedUntil)
				if (until < Date.now()) bannedUntil.delete(sender);
		},
	};
}
