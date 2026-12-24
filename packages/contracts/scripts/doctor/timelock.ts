/** The timelock in front of the paymaster (G9): its code, delays, proposers and the roles it holds. */
import { Contract, getAddress, type JsonRpcProvider } from "ethers";
import { isMainnetChain } from "../../deploy/config";
import { isContractAccount } from "../../deploy/preflight";
import type { ChainProfile } from "../../deploy/profiles";
import { gianoPaymasterAbi, gianoTimelockAbi } from "../../generated";
import {
	delayPolicyProblems,
	delayShortfalls,
	formatDuration,
	parseDelayList,
	paymasterSelector,
	TIMELOCKED_FUNCTION_NAMES,
	TIMELOCKED_ROLES,
	type TimelockDelays,
	timelockedRoleProblems,
} from "../../timelock";
import { hasCode } from "./contracts";
import { report, section } from "./report";
import { requireAddress } from "./resolve";

/**
 * G9 R4: every timelocked role is held by the expected GianoTimelock alone, and each timelocked
 * function waits at least its published delay. Without `--timelock` this only reports who holds the
 * timelocked roles. A holder without code (an EOA) fails when a timelock is required:
 * `--require-timelock`, GIANO_REQUIRE_TIMELOCK=true, or a mainnet chain.
 */
export async function checkTimelock(
	provider: JsonRpcProvider,
	paymasterAddress: `0x${string}`,
	flags: Record<string, string>,
	chainId: number,
	profile: ChainProfile | undefined,
): Promise<void> {
	section("Paymaster timelock (G9)");
	const required =
		isMainnetChain(chainId, profile?.network) ||
		(flags["require-timelock"] ?? process.env.GIANO_REQUIRE_TIMELOCK) ===
			"true";
	const timelockFlag = flags.timelock ?? process.env.PAYMASTER_TIMELOCK;
	const delaysFlag =
		flags["timelock-delays"] ?? process.env.PAYMASTER_TIMELOCK_DELAYS;
	const paymaster = new Contract(paymasterAddress, gianoPaymasterAbi, provider);

	try {
		const timelock = timelockFlag
			? requireAddress(timelockFlag, "timelock")
			: undefined;
		const held: Partial<
			Record<(typeof TIMELOCKED_ROLES)[number], `0x${string}`[]>
		> = {};
		for (const name of TIMELOCKED_ROLES) {
			const role: string = await paymaster[name]();
			const count: bigint = await paymaster.getRoleMemberCount(role);
			const holders: string[] = [];
			for (let i = 0n; i < count; i++)
				holders.push(getAddress(await paymaster.getRoleMember(role, i)));
			held[name] = holders as `0x${string}`[];
		}
		const roleProblems = timelock
			? timelockedRoleProblems(held, timelock as `0x${string}`)
			: [];
		for (const name of TIMELOCKED_ROLES) {
			const holders = held[name] ?? [];
			if (timelock) {
				const problem = roleProblems.find((entry) => entry.role === name);
				report(
					problem ? "fail" : "ok",
					`${name} held by the timelock alone`,
					problem
						? `held by ${holders.join(", ") || "nobody"} — expected only ${getAddress(timelock)}`
						: timelock,
				);
				continue;
			}
			const keys: string[] = [];
			for (const holder of holders)
				if (!(await hasCode(provider, holder))) keys.push(holder);
			report(
				keys.length ? (required ? "fail" : "warn") : "info",
				`${name} holders`,
				keys.length
					? `${holders.join(", ")} — ${keys.join(", ")} ${keys.length === 1 ? "is a key" : "are keys"}, not a timelock`
					: holders.join(", ") || "none",
			);
		}
		if (!timelock) {
			report(
				required ? "fail" : "info",
				"timelock not verified",
				"pass --timelock <0x..> (or PAYMASTER_TIMELOCK) and --timelock-delays to assert the G9 topology",
			);
			return;
		}

		if (!(await hasCode(provider, timelock))) {
			report("fail", "timelock deployed", `no code at ${timelock}`);
			return;
		}
		const tl = new Contract(timelock, gianoTimelockAbi, provider);
		let minDelay: bigint;
		try {
			minDelay = await tl.getMinDelay();
			await tl.getEffectiveDelay(paymasterAddress, "0x00000000");
		} catch {
			report(
				"fail",
				"timelock is a GianoTimelock",
				`${timelock} does not answer getEffectiveDelay — a stock TimelockController has one delay for everything`,
			);
			return;
		}
		report("ok", "timelock is a GianoTimelock", timelock);

		// On-chain delays, effective (never below minDelay), as a policy.
		const actual = { minDelay: Number(minDelay) } as TimelockDelays;
		for (const name of TIMELOCKED_FUNCTION_NAMES)
			actual[name] = Number(
				await tl.getEffectiveDelay(paymasterAddress, paymasterSelector(name)),
			);

		const published: Partial<TimelockDelays> | undefined = delaysFlag
			? parseDelayList(delaysFlag, "--timelock-delays")
			: undefined;
		const short = published ? delayShortfalls(actual, published) : [];
		for (const name of ["minDelay", ...TIMELOCKED_FUNCTION_NAMES] as const) {
			const want = published?.[name];
			const ok = !short.some((entry) => entry.name === name);
			report(
				!ok ? "fail" : want === undefined ? "warn" : "ok",
				`${name} delay`,
				`${formatDuration(actual[name])}${want === undefined ? " (no published value to check against)" : ok ? ` ≥ published ${formatDuration(want)}` : ` — below the published ${formatDuration(want)}`}`,
			);
		}
		if (!published)
			report(
				"info",
				"unverified",
				"pass --timelock-delays minDelay=2d,upgradeToAndCall=7d,… (or PAYMASTER_TIMELOCK_DELAYS) so the delays are asserted",
			);
		const problems = delayPolicyProblems(actual);
		report(
			problems.length ? "fail" : "ok",
			"role changes wait at least as long as anything they could bypass",
			problems.join("; ") || undefined,
		);

		const proposers = (
			flags["timelock-proposers"] ??
			process.env.PAYMASTER_TIMELOCK_PROPOSERS ??
			""
		)
			.split(",")
			.map((p) => p.trim())
			.filter(Boolean);
		const proposerRole: string = await tl.PROPOSER_ROLE();
		for (const proposer of proposers) {
			const isProposer: boolean = await tl.hasRole(proposerRole, proposer);
			// A key, not a Safe, when it has no code or only an EIP-7702 delegation designator.
			const isContract = isContractAccount(await provider.getCode(proposer));
			report(
				!isProposer ? "fail" : isContract ? "ok" : "warn",
				"timelock proposer",
				`${getAddress(proposer)}${!isProposer ? " does not hold PROPOSER_ROLE" : isContract ? " (contract account, e.g. a Safe)" : " is a key (no code, or only an EIP-7702 delegation), not a Safe — one key can queue anything"}`,
			);
		}
		// Upstream grants DEFAULT_ADMIN_ROLE to the timelock itself; GianoTimelock passes no other admin.
		const selfAdmin: boolean = await tl.hasRole(
			"0x0000000000000000000000000000000000000000000000000000000000000000",
			timelock,
		);
		report(
			selfAdmin ? "ok" : "fail",
			"timelock administers itself",
			selfAdmin ? undefined : "the timelock is not its own admin",
		);
	} catch (error) {
		report("fail", "read the timelock topology", (error as Error).message);
	}
}
