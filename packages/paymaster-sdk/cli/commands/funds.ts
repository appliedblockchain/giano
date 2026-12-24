import { PaymasterSdkError } from "../../src/index";
import { requireAddress, requireArg, requireEth } from "../args";
import { type Command, submit } from "../context";
import { bullet, emit, eth, heading, warn } from "../output";

export const fundsCommands: Record<string, Command> = {
	stake: {
		usage: "stake [<eth> <unstake-delay-seconds>]",
		summary: "show the stake, or add to it (STAKE_ADMIN_ROLE)",
		writes: true,
		run: async (context) => {
			if (context.args.positional.length === 0) {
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
			const amount = requireEth(context, 0, "eth");
			const delay = Number(requireArg(context, 1, "unstake-delay-seconds"));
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
		usage: "treasury [<to> <eth>]",
		summary: "show accrued fees, or withdraw them (FEE_COLLECTOR_ROLE)",
		writes: true,
		run: async (context) => {
			if (context.args.positional.length === 0) {
				const treasury = await context.paymaster.getTreasury();
				emit({ treasuryWei: treasury });
				heading("Treasury");
				bullet(`accrued  ${eth(treasury)}`);
				return;
			}
			const to = requireAddress(context, 0, "to");
			const amount = requireEth(context, 1, "eth");
			await submit(context, `withdraw ${eth(amount)} of fees to ${to}`, () =>
				context.paymaster.withdrawFees(to, amount),
			);
		},
	},
};
