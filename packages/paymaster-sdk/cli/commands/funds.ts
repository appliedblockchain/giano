import { PaymasterSdkError } from "../../src/index";
import {
	requireAddress,
	requireArg,
	requireEth,
	requireSubcommand,
} from "../args";
import { type Command, submit } from "../context";
import { bullet, emit, eth, heading, warn } from "../output";

/** A subcommand each: showing reads and needs no key, the other sends. */
const STAKE_FORMS = ["show", "add <eth> <unstake-delay-seconds>"];
const TREASURY_FORMS = ["show", "withdraw <to> <eth>"];

export const fundsCommands: Record<string, Command> = {
	stake: {
		usage: `stake ${STAKE_FORMS.join(" | ")}`,
		summary: "show the stake, or add to it (STAKE_ADMIN_ROLE)",
		writes: (args) => args.positional[0] === "add",
		run: async (context) => {
			if (requireSubcommand(context, "stake", STAKE_FORMS) === "show") {
				const info = await context.paymaster.getStakeInfo();
				emit(info);
				heading("Stake");
				bullet(`staked           ${info.staked}`);
				bullet(`amount           ${eth(info.stakeWei)}`);
				bullet(`unstake delay    ${info.unstakeDelaySec}s`);
				bullet(`deposit          ${eth(info.depositWei)}`);
				if (info.withdrawTime > 0)
					warn(`unlocking — withdrawable from unix time ${info.withdrawTime}`);
				if (!info.staked)
					warn("not staked — bundlers will reject this paymaster’s operations");
				return;
			}
			const amount = requireEth(context, 1, "eth");
			const delay = Number(requireArg(context, 2, "unstake-delay-seconds"));
			if (!Number.isInteger(delay) || delay <= 0)
				throw new PaymasterSdkError(
					"<unstake-delay-seconds> must be a positive integer",
				);
			await submit(
				context,
				`stake ${eth(amount)} with a ${delay}s unstake delay`,
				() => context.paymaster.addStake(amount, delay),
			);
		},
	},

	"unlock-stake": {
		usage: "unlock-stake",
		summary:
			"start the unstake delay — bundlers stop accepting operations (STAKE_ADMIN_ROLE)",
		writes: true,
		run: async (context) => {
			warn(
				"an unlocked stake stops bundlers accepting this paymaster’s operations",
			);
			await submit(context, "unlock the stake", () =>
				context.paymaster.unlockStake(),
			);
		},
	},

	"withdraw-stake": {
		usage: "withdraw-stake <to>",
		summary:
			"withdraw the unlocked stake once the delay has elapsed (STAKE_ADMIN_ROLE)",
		writes: true,
		run: async (context) => {
			const to = requireAddress(context, 0, "to");
			await submit(context, `withdraw the stake to ${to}`, () =>
				context.paymaster.withdrawStake(to),
			);
		},
	},

	treasury: {
		usage: `treasury ${TREASURY_FORMS.join(" | ")}`,
		summary: "show accrued fees, or withdraw them (FEE_COLLECTOR_ROLE)",
		writes: (args) => args.positional[0] === "withdraw",
		run: async (context) => {
			if (requireSubcommand(context, "treasury", TREASURY_FORMS) === "show") {
				const treasury = await context.paymaster.getTreasury();
				emit({ treasuryWei: treasury });
				heading("Treasury");
				bullet(`accrued  ${eth(treasury)}`);
				return;
			}
			const to = requireAddress(context, 1, "to");
			const amount = requireEth(context, 2, "eth");
			await submit(context, `withdraw ${eth(amount)} of fees to ${to}`, () =>
				context.paymaster.withdrawFees(to, amount),
			);
		},
	},
};
