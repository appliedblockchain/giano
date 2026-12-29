/**
 * The environment name of each signing key the contract tools read, and the refusal of the name
 * they read before (openspec operator-tool-conventions).
 *
 * Each key has one name. `DEPLOYER_PRIVATE_KEY` used to mean the canonical deployer in `deploy:cli`
 * and the role admin in provisioning. It is no longer read: a tool that finds it set stops before it
 * sends anything and names the variable that replaces it. Ignoring it would be worse: `deploy:cli
 * core` without a key only verifies, so an operator still on the old name would get a run that
 * deploys nothing and says nothing.
 */

/** The variable of each signing key. */
export const KEY_ENV = {
	/** The class's canonical deployer; on a self-hosted chain, the chain's own deployer. */
	canonicalDeployer: "CANONICAL_DEPLOYER_PRIVATE_KEY",
	/** The paymaster's ROLE_ADMIN before the hand-off: provisioning, `timelock` and `handoff`. */
	roleAdmin: "ROLE_ADMIN_PRIVATE_KEY",
	/** The holder of UPGRADER_ROLE, for `upgrade --execute`. */
	upgrader: "UPGRADER_PRIVATE_KEY",
} as const;

export type KeyRole = keyof typeof KEY_ENV;

/** The name the tools read until the major that gave each key its own. */
export const FORMER_KEY_ENV = "DEPLOYER_PRIVATE_KEY";

const WHOSE: Record<KeyRole, string> = {
	canonicalDeployer: "the canonical deployer's key",
	roleAdmin: "the role admin's key",
	upgrader: "the upgrader's key",
};

const named = (roles: readonly KeyRole[]): string =>
	roles.map((role) => `${KEY_ENV[role]} (${WHOSE[role]})`).join(" and ");

/**
 * Why `tool` must not run: the former name is set. Undefined when it is not (an empty value, such
 * as a line left blank in an operator file, counts as unset). `roles` are the keys this tool reads
 * in its place; none for a tool that reads no key. The message never quotes the value.
 */
export function formerKeyNameProblem(
	tool: string,
	roles: readonly KeyRole[],
	env: NodeJS.ProcessEnv = process.env,
): string | undefined {
	if (!env[FORMER_KEY_ENV]?.trim()) return undefined;
	const replacement = roles.length
		? `${tool} takes ${named(roles)}`
		: `${tool} reads no signing key, and the other contract tools take ${named(["canonicalDeployer", "roleAdmin"])}`;
	return `${FORMER_KEY_ENV} is set, and it is no longer read: ${replacement}. Rename it where it is set (the shell, an operator file or a secret) and rerun. Nothing was sent.`;
}

/** Throws {@link formerKeyNameProblem}'s message when the former name is set. */
export function refuseFormerKeyName(
	tool: string,
	roles: readonly KeyRole[],
	env: NodeJS.ProcessEnv = process.env,
): void {
	const problem = formerKeyNameProblem(tool, roles, env);
	if (problem) throw new Error(problem);
}
