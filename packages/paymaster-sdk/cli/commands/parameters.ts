import { PaymasterSdkError } from "../../src/index";
import { requireArg } from "../args";
import { type Command, submit } from "../context";

export const parametersCommands: Record<string, Command> = {
	pause: {
		usage: "pause",
		summary:
			"stop accepting new sponsorships; withdrawals keep working (PAUSER_ROLE)",
		writes: true,
		run: async (context) =>
			submit(context, "pause the paymaster", () => context.paymaster.pause()),
	},

	unpause: {
		usage: "unpause",
		summary: "resume accepting sponsorships (PAUSER_ROLE)",
		writes: true,
		run: async (context) =>
			submit(context, "unpause the paymaster", () =>
				context.paymaster.unpause(),
			),
	},

	"set-post-op-gas": {
		usage: "set-post-op-gas <gas-units>",
		summary: "set the settlement gas allowance (PARAM_ADMIN_ROLE)",
		writes: true,
		run: async (context) => {
			const units = Number(requireArg(context, 0, "gas-units"));
			if (!Number.isInteger(units) || units < 0)
				throw new PaymasterSdkError(
					"<gas-units> must be a non-negative integer",
				);
			await submit(context, `set the post-op gas allowance to ${units}`, () =>
				context.paymaster.setPostOpGasAllowance(units),
			);
		},
	},

	"set-penalty-bps": {
		usage: "set-penalty-bps <bps>",
		summary:
			"set the penalty bound in basis points, max 5000 (PARAM_ADMIN_ROLE)",
		writes: true,
		run: async (context) => {
			const bps = Number(requireArg(context, 0, "bps"));
			if (!Number.isInteger(bps) || bps < 0 || bps > 5000)
				throw new PaymasterSdkError(
					"<bps> must be an integer between 0 and 5000",
				);
			await submit(context, `set the penalty to ${bps} bps`, () =>
				context.paymaster.setPenaltyBps(bps),
			);
		},
	},
};
