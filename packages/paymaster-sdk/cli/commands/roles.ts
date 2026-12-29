/// <reference types="node" />
/** Role holders, and granting or revoking a role. */
import type { Address } from "viem";
import { ROLE_DESCRIPTIONS } from "../../src/index";
import { requireAddress, requireArg, requireRole } from "../args";
import type { Command } from "../context";
import { bad, bullet, emit, heading, ok, pad, warn } from "../output";
import { timelocked } from "../timelock";

export const rolesCommands: Record<string, Command> = {
	roles: {
		usage: "roles [address]",
		summary: "show role holders, or the roles one address holds",
		run: async ({ paymaster, args }) => {
			const subject = args.positional[0] as Address | undefined;
			if (subject) {
				const held = await paymaster.getRolesOf(subject);
				emit({ account: subject, roles: held });
				heading(`Roles held by ${subject}`);
				if (held.length === 0) warn("none");
				for (const role of held) {
					bullet(`${pad(role, 20)} may ${ROLE_DESCRIPTIONS[role].may}`);
				}
				return;
			}

			const roles = await paymaster.getRoleHolders();
			emit(roles);
			heading("Role holders");
			for (const entry of roles) {
				const holders =
					entry.holders.length > 0 ? entry.holders.join(", ") : "(nobody)";
				if (entry.name === "DEFAULT_ADMIN_ROLE") {
					if (entry.holders.length === 0)
						ok("DEFAULT_ADMIN_ROLE  (nobody) — there is no superuser");
					else
						bad(
							`DEFAULT_ADMIN_ROLE  ${holders} — a superuser by another name; revoke it`,
						);
					continue;
				}
				bullet(`${pad(entry.name, 20)}${holders}`);
			}
		},
	},

	grant: {
		usage: "grant <ROLE> <address>",
		summary: "grant a role (ROLE_ADMIN, timelocked)",
		writes: true,
		timelocked: true,
		run: async (context) => {
			const role = requireRole(requireArg(context, 0, "ROLE"));
			const account = requireAddress(context, 1, "address");
			await timelocked(
				context,
				"grantRole",
				`grant ${role} to ${account}`,
				() => context.paymaster.grantRole(role, account),
				(timelock, options) =>
					timelock.proposeGrantRole(role, account, options),
			);
		},
	},

	revoke: {
		usage: "revoke <ROLE> <address>",
		summary: "revoke a role (ROLE_ADMIN, timelocked)",
		writes: true,
		timelocked: true,
		run: async (context) => {
			const role = requireRole(requireArg(context, 0, "ROLE"));
			const account = requireAddress(context, 1, "address");
			await timelocked(
				context,
				"revokeRole",
				`revoke ${role} from ${account}`,
				() => context.paymaster.revokeRole(role, account),
				(timelock, options) =>
					timelock.proposeRevokeRole(role, account, options),
			);
		},
	},
};
