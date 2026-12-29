import { parseDelayList, timelockDelays } from "../../src/index";
import type { Command } from "../context";
import { TIMELOCK_DELAYS_ENV } from "../flags";
import { bad, bullet, emit, eth, heading, ok, out, pad, warn } from "../output";

export const overviewCommands: Record<string, Command> = {
	status: {
		usage: "status",
		summary: "configuration, stake, solvency and roster in one view",
		run: async ({ paymaster }) => {
			const overview = await paymaster.getOverview();
			emit(overview);

			heading(`Paymaster ${overview.address} (chain ${overview.chainId})`);
			bullet(`EntryPoint          ${overview.config.entryPoint}`);
			bullet(
				`accepting new work  ${overview.config.paused ? "NO — paused" : "yes"}`,
			);
			bullet(`default fee         ${eth(overview.config.defaultFeeWei)}`);
			bullet(`post-op allowance   ${overview.config.postOpGasAllowance} gas`);
			bullet(`penalty             ${overview.config.penaltyBps} bps`);

			heading("Funds");
			bullet(`deposit          ${eth(overview.solvency.depositWei)}`);
			bullet(
				`stake            ${eth(overview.stake.stakeWei)}${overview.stake.staked ? "" : "  (NOT STAKED)"}`,
			);
			bullet(`treasury         ${eth(overview.solvency.treasuryWei)}`);
			bullet(`tenant balances  ${eth(overview.solvency.tenantBalancesWei)}`);
			if (overview.solvency.holds)
				ok(
					`invariant holds — ${eth(overview.solvency.slackWei)} unattributed slack`,
				);
			else
				bad(
					`INVARIANT BREACHED — claims ${eth(overview.solvency.claimsWei)} exceed deposit ${eth(overview.solvency.depositWei)}`,
				);

			heading(`Tenants (${overview.tenants.length})`);
			for (const tenant of overview.tenants) {
				bullet(
					`${pad(tenant.slug ?? tenant.uuid, 24)} ${pad(tenant.status, 11)} ${eth(tenant.balance)}${tenant.deficit > 0n ? `  deficit ${eth(tenant.deficit)}` : ""}`,
				);
			}

			heading(`Signing keys (${overview.signers.length})`);
			for (const signer of overview.signers) bullet(signer);
			if (overview.signers.length === 0)
				warn("none — nothing can be sponsored");
		},
	},

	health: {
		usage: "health",
		summary:
			"run the deployment checks; with --timelock, the timelock's too; exits non-zero on any failure",
		run: async ({ paymaster, timelock, args }) => {
			// With --timelock, the timelocked roles and delays are checked as the console and the doctor
			// check them; without it the report says no timelock is configured.
			const published =
				args.flags["timelock-delays"] ?? process.env[TIMELOCK_DELAYS_ENV];
			if (published && !timelock)
				warn(
					"--timelock-delays is ignored without --timelock: there is no timelock to compare them with",
				);
			const report = await paymaster.getHealth(
				timelock
					? {
							timelock: {
								address: timelock.address,
								delays: timelockDelays(await timelock.getConfig()),
								expected: published
									? parseDelayList(published, "--timelock-delays")
									: undefined,
							},
						}
					: {},
			);
			emit(report);

			heading("Health");
			for (const check of report.checks) {
				const line = `${check.label}: ${check.detail}`;
				if (check.level === "ok") ok(line);
				else if (check.level === "warn") warn(line);
				else bad(line);
				if (check.remedy) out(`      → ${check.remedy}`);
			}
			out();
			out(`  overall: ${report.level}`);
			if (report.level === "fail") process.exitCode = 1;
		},
	},
};
