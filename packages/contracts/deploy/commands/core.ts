import { deployCore } from "../deploy";
import {
	assertRoleAdminNotDeployer,
	chainPrerequisites,
	verifyCoreState,
} from "../preflight";
import type { Cli } from "./context";

/**
 * `core`: the wallet implementation, the factory and the paymaster, or their verification when no
 * key is given. The header of deploy/cli.ts documents the
 * command and its flags; the order of the checks below is deliberate.
 */
export async function run(cli: Cli): Promise<void> {
	const {
		values,
		log,
		address,
		paymasterConfig,
		deployerContext,
		planOrRefuse,
		release,
		save,
	} = cli;
	const ctx = await deployerContext({ verifyOnly: true });
	// The guided wizard's prerequisite checks, here too: this low-level command signs as well.
	// Local chains install CreateX and the EntryPoint themselves (install-createx, install-entrypoint).
	if (!ctx.local) {
		const prerequisites = await chainPrerequisites(
			ctx.publicClient,
			ctx.chainId,
		);
		for (const p of prerequisites)
			log(`  ${p.ok ? "✓" : "✗"} ${p.name}: ${p.detail}`);
		const missing = prerequisites.filter((p) => !p.ok);
		if (missing.length)
			throw new Error(
				`refusing to deploy: the chain does not meet ${missing.map((p) => p.name).join(", ")}`,
			);
	}
	const admin = address("role-admin");
	assertRoleAdminNotDeployer(
		admin,
		ctx.walletClient?.account.address ?? null,
		ctx.local,
	);
	const selected = release(ctx.local, ctx.target);
	const config = paymasterConfig(ctx.target);
	const { plan, fixed } = await planOrRefuse(ctx, selected);
	// An existing proxy must already be configured as this run would deploy it (implementation,
	// ROLE_ADMIN, EntryPoint, no deployer holding ROLE_ADMIN) before anything is recorded: the
	// same check the guided wizard runs, here also for the verify-only Helm Job. Fees that were
	// tuned since are reported, not refused.
	for (const warning of await verifyCoreState(
		ctx.publicClient,
		admin,
		config,
		plan,
		{
			timelock: values.timelock
				? address("timelock")
				: ctx.target.profile?.timelock?.address,
			acceptUnverifiedImplementation:
				values["accept-unverified-implementation"],
			record: ctx.record,
		},
	))
		log(`  ⚠ ${warning}`);
	await deployCore(ctx, selected, { ...config, roleAdmin: admin }, fixed);
	save(ctx);
}
