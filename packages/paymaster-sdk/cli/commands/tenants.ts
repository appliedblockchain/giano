/// <reference types="node" />
/** The tenant commands: the roster, one tenant, and the changes to one. */
import type { Hex } from "viem";
import {
	type GianoPaymasterClient,
	PaymasterSdkError,
	toTenantId,
} from "../../src/index";
import {
	count,
	requireAddress,
	requireArg,
	requireEth,
	requireSubcommand,
} from "../args";
import { type Command, submit } from "../context";
import { WINDOWS_FLAG } from "../flags";
import { bullet, emit, eth, heading, out, pad, warn } from "../output";
import { timelocked } from "../timelock";

/**
 * One tenant's slug, hunted backwards a window at a time.
 *
 * A slug is emitted once, at registration, and log reads cover a window (see the SDK's
 * `getTenantSlugs`) — so the label for a tenant registered long ago is not in the window at the
 * head. Filtering on the indexed tenant id makes the hunt the node skipping windows rather than
 * this process downloading and discarding them, which is what makes paging back affordable.
 */
async function findSlug(
	paymaster: GianoPaymasterClient,
	tenantId: Hex,
	maxWindows: number,
): Promise<string | undefined> {
	let page = await paymaster.getTenantSlugs({ tenantId });

	for (let window = 1; window < maxWindows; window++) {
		const slug = page.slugs.get(tenantId);
		if (slug !== undefined || !page.older) return slug;
		page = await paymaster.getTenantSlugs({ tenantId, range: page.older });
	}
	return page.slugs.get(tenantId);
}

/** The fee a subcommand names: the deployment's default, one tenant's override, or none for it. */
const SET_FEE_FORMS = [
	"default <eth>",
	"tenant <tenant-id> <eth>",
	"clear <tenant-id>",
];

export const tenantsCommands: Record<string, Command> = {
	tenants: {
		usage: "tenants",
		summary: "list every registered tenant",
		run: async ({ paymaster }) => {
			const tenants = await paymaster.listTenants({ withSlugs: true });
			emit(tenants);

			heading(`Tenants (${tenants.length})`);
			if (tenants.length === 0) {
				warn("none registered");
				return;
			}
			out(
				`  ${pad("SLUG", 22)}${pad("UUID", 38)}${pad("STATUS", 11)}${pad("BALANCE", 26)}DEFICIT`,
			);
			for (const tenant of tenants) {
				out(
					`  ${pad(tenant.slug ?? "—", 22)}${pad(tenant.uuid, 38)}${pad(tenant.status, 11)}${pad(eth(tenant.balance), 26)}${eth(tenant.deficit)}`,
				);
			}
		},
	},

	tenant: {
		usage: "tenant <id> [--windows <n>]",
		summary: "show one tenant in full",
		flags: [WINDOWS_FLAG],
		run: async ({ paymaster, args }) => {
			const id = args.positional[0];
			if (!id)
				throw new PaymasterSdkError(
					"missing <id>: a tenant UUID or 16-byte hex id",
				);
			const tenant = await paymaster.getTenant(id);
			const slug = await findSlug(
				paymaster,
				tenant.id,
				count(args.flags.windows, 5, "--windows"),
			);
			emit({ ...tenant, slug });

			heading(`Tenant ${slug ?? tenant.uuid}`);
			bullet(`uuid              ${tenant.uuid}`);
			bullet(`bytes16           ${tenant.id}`);
			bullet(`status            ${tenant.status}`);
			bullet(`balance           ${eth(tenant.balance)}`);
			bullet(`deficit           ${eth(tenant.deficit)}`);
			bullet(
				`fee               ${eth(tenant.effectiveFeeWei)}${tenant.hasFeeOverride ? " (override)" : " (deployment default)"}`,
			);
			bullet(`withdraws to      ${tenant.withdrawAddress}`);
			if (tenant.deficit > 0n)
				warn("in deficit — it cannot transact until funded");
		},
	},

	register: {
		usage: "register <tenant-id> <withdraw-address> <slug>",
		summary: "register a tenant (TENANT_ADMIN_ROLE)",
		writes: true,
		run: async (context) => {
			const id = requireArg(context, 0, "tenant-id");
			const withdrawAddress = requireAddress(context, 1, "withdraw-address");
			const slug = requireArg(context, 2, "slug");
			out(`  ${id} normalises to ${toTenantId(id)}`);
			await submit(context, `register tenant ${slug}`, () =>
				context.paymaster.registerTenant(id, withdrawAddress, slug),
			);
		},
	},

	fund: {
		usage: "fund <tenant-id> <eth>",
		summary: "fund a tenant (anyone may); clears any deficit first",
		writes: true,
		run: async (context) => {
			const id = requireArg(context, 0, "tenant-id");
			const amount = requireEth(context, 1, "eth");
			await submit(context, `fund ${id} with ${eth(amount)}`, () =>
				context.paymaster.depositFor(id, amount),
			);
		},
	},

	withdraw: {
		usage: "withdraw <tenant-id> <eth> <to>",
		summary:
			"withdraw a tenant balance (only that tenant's withdrawal address)",
		writes: true,
		run: async (context) => {
			const id = requireArg(context, 0, "tenant-id");
			const amount = requireEth(context, 1, "eth");
			const to = requireAddress(context, 2, "to");
			await submit(context, `withdraw ${eth(amount)} from ${id}`, () =>
				context.paymaster.withdrawTenant(id, amount, to),
			);
		},
	},

	enable: {
		usage: "enable <tenant-id>",
		summary: "allow a tenant to have work sponsored again (TENANT_ADMIN_ROLE)",
		writes: true,
		run: async (context) => {
			const id = requireArg(context, 0, "tenant-id");
			await submit(context, `enable ${id}`, () =>
				context.paymaster.setTenantEnabled(id, true),
			);
		},
	},

	disable: {
		usage: "disable <tenant-id>",
		summary:
			"stop sponsoring a tenant, without touching its balance (TENANT_ADMIN_ROLE)",
		writes: true,
		run: async (context) => {
			const id = requireArg(context, 0, "tenant-id");
			await submit(context, `disable ${id}`, () =>
				context.paymaster.setTenantEnabled(id, false),
			);
		},
	},

	"set-withdraw-address": {
		usage: "set-withdraw-address <tenant-id> <address>",
		summary: "move a tenant's exit (WITHDRAW_ADDRESS_ADMIN_ROLE, timelocked)",
		writes: true,
		timelocked: true,
		run: async (context) => {
			const id = requireArg(context, 0, "tenant-id");
			const address = requireAddress(context, 1, "address");
			await timelocked(
				context,
				"setTenantWithdrawAddress",
				`point ${id} at ${address}`,
				() => context.paymaster.setTenantWithdrawAddress(id, address),
				(timelock, options) =>
					timelock.proposeSetTenantWithdrawAddress(id, address, options),
			);
		},
	},

	"set-fee": {
		usage: `set-fee ${SET_FEE_FORMS.join(" | ")}`,
		summary:
			"set the default fee, or set or clear a tenant's override (FEE_ADMIN_ROLE, timelocked)",
		writes: true,
		timelocked: true,
		formerFlags: { clear: "run `set-fee clear <tenant-id>`." },
		run: async (context) => {
			const form = requireSubcommand(context, "set-fee", SET_FEE_FORMS);

			if (form === "default") {
				const amount = requireEth(context, 1, "eth");
				await timelocked(
					context,
					"setDefaultFee",
					`set the default fee to ${eth(amount)}`,
					() => context.paymaster.setDefaultFee(amount),
					(timelock, options) => timelock.proposeSetDefaultFee(amount, options),
				);
				return;
			}
			const id = requireArg(context, 1, "tenant-id");
			if (form === "clear") {
				await timelocked(
					context,
					"setTenantFee",
					`clear the fee override on ${id}`,
					() => context.paymaster.setTenantFee(id, false, 0n),
					(timelock, options) =>
						timelock.proposeSetTenantFee(id, false, 0n, options),
				);
				return;
			}
			const amount = requireEth(context, 2, "eth");
			await timelocked(
				context,
				"setTenantFee",
				`set ${id}'s fee to ${eth(amount)}`,
				() => context.paymaster.setTenantFee(id, true, amount),
				(timelock, options) =>
					timelock.proposeSetTenantFee(id, true, amount, options),
			);
		},
	},
};
