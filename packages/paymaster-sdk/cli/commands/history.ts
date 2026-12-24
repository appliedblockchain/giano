import type { SponsorshipRecord } from "../../src/index";
import { count } from "../args";
import type { Command } from "../context";
import { bullet, emit, eth, heading, out, pad } from "../output";

export const historyCommands: Record<string, Command> = {
	history: {
		usage: "history [--tenant <id>] [--limit <n>] [--windows <n>]",
		summary: "settled sponsorships, newest last",
		// A log read covers one window of blocks, so filling a --limit means stepping back window by
		// window. --windows caps how far: without it, a paymaster with no recent activity would walk
		// toward genesis looking for rows that are not there.
		run: async ({ paymaster, args }) => {
			const limit = count(args.flags.limit, 20, "--limit");
			const maxWindows = count(args.flags.windows, 5, "--windows");

			const records: SponsorshipRecord[] = [];
			let page = await paymaster.getSponsorships({
				tenantId: args.flags.tenant,
			});
			let oldest = page.fromBlock;
			const newest = page.toBlock;

			for (let window = 1; ; window++) {
				records.unshift(...page.records);
				oldest = page.fromBlock;
				if (records.length >= limit || !page.older || window >= maxWindows)
					break;
				page = await paymaster.getSponsorships({
					tenantId: args.flags.tenant,
					range: page.older,
				});
			}

			const shown = records.slice(-limit);
			emit({ fromBlock: oldest, toBlock: newest, records: shown });

			heading(
				`Sponsorships in blocks ${oldest}–${newest} (${records.length} found, showing ${shown.length})`,
			);
			if (records.length === 0) {
				bullet(
					`none settled in the last ${newest - oldest + 1n} blocks — raise --windows to look further back`,
				);
				return;
			}
			for (const record of shown) {
				out(
					`  ${pad(String(record.blockNumber), 10)}${pad(record.uuid, 38)}${record.success ? "ok  " : "fail"}  gas ${pad(eth(record.gasCostWei), 22)}fee ${eth(record.feeWei)}`,
				);
			}
			if (page.older)
				bullet(
					`older sponsorships may exist below block ${oldest} — raise --windows to reach them`,
				);
		},
	},

	watch: {
		usage: "watch [--tenant <id>]",
		summary: "stream sponsorships as they settle (ctrl-c to stop)",
		run: async ({ paymaster, args }) =>
			new Promise<void>((resolve) => {
				heading("Watching for sponsorships — ctrl-c to stop");
				const unwatch = paymaster.watchSponsorships(
					(record) => {
						out(
							`  ${record.uuid}  ${record.success ? "ok" : "fail"}  gas ${eth(record.gasCostWei)}  fee ${eth(record.feeWei)}  balance now ${eth(record.newBalanceWei)}`,
						);
					},
					{ tenantId: args.flags.tenant },
				);

				process.on("SIGINT", () => {
					unwatch();
					out("\n  stopped");
					resolve();
				});
			}),
	},
};
