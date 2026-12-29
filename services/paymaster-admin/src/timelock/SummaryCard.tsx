import {
	formatDuration,
	type TimelockRoleName,
} from "@appliedblockchain/giano-paymaster-sdk";
import { Button, DataList, HStack, Stack, Text } from "@chakra-ui/react";
import { LuRefreshCw } from "react-icons/lu";
import { InlineError, QueuedMarker, StatusText } from "../components/status";
import { Fact, SectionCard } from "../components/ui";
import { AddressLabel } from "../components/values";
import type { Holders } from "../hooks/useTimelockHolders";
import { queuedKeys } from "../lib/queued";
import { useConsole } from "../shell/ConsoleContext";

export function SummaryCard({
	holders: { holders, candidates, error, read },
}: {
	holders: Holders;
}) {
	const { timelock, timelockAccess, wallet } = useConsole();
	const { config, mayPropose, mayCancel, mayExecute } = timelockAccess;
	if (!timelock) return null;
	const roleLine = (role: TimelockRoleName, open?: boolean) =>
		open ? (
			<Text fontSize="sm">anyone (open)</Text>
		) : holders && holders[role].length > 0 ? (
			<Stack gap="1">
				{holders[role].map((holder) => (
					<AddressLabel key={holder} address={holder} label={role} />
				))}
			</Stack>
		) : (
			<Text fontSize="sm" color="fg.muted">
				{holders ? "none of the addresses checked" : "checking…"}
			</Text>
		);

	return (
		<SectionCard
			title="Timelock"
			subtitle="Every timelocked change is proposed, waits out its delay in public, then executes."
			action={
				<Button
					size="sm"
					variant="ghost"
					aria-label="Read the timelock again"
					onClick={() => void Promise.all([timelockAccess.reload(), read()])}
				>
					<LuRefreshCw />
				</Button>
			}
		>
			<Stack gap="4">
				<DataList.Root orientation="horizontal" size="sm">
					<Fact labelWidth="32" label="Address">
						<AddressLabel address={timelock.address} label="Timelock" />
					</Fact>
					<Fact labelWidth="32" label="Minimum delay">
						<HStack gap="2">
							<Text fontSize="sm">
								{config ? formatDuration(config.minDelay) : "…"}
							</Text>
							<QueuedMarker keys={queuedKeys.timelockDelay("min")} />
						</HStack>
					</Fact>
					<Fact labelWidth="32" label="Proposes">
						{roleLine("PROPOSER_ROLE")}
					</Fact>
					<Fact labelWidth="32" label="Cancels">
						{roleLine("CANCELLER_ROLE")}
					</Fact>
					<Fact labelWidth="32" label="Executes">
						{roleLine("EXECUTOR_ROLE", config?.executorsOpen)}
					</Fact>
					<Fact labelWidth="32" label="You may">
						{!wallet ? (
							<Text fontSize="sm" color="fg.muted">
								connect a wallet to act; anyone may build a proposal
							</Text>
						) : (
							<HStack gap="3" flexWrap="wrap" fontSize="sm">
								<StatusText tone={mayPropose ? "green" : "gray"}>
									{mayPropose ? "schedule" : "not schedule"}
								</StatusText>
								<StatusText tone={mayExecute ? "green" : "gray"}>
									{mayExecute === undefined
										? "execute: not read yet"
										: mayExecute
											? "execute"
											: "not execute"}
								</StatusText>
								<StatusText tone={mayCancel ? "green" : "gray"}>
									{mayCancel ? "cancel" : "not cancel"}
								</StatusText>
							</HStack>
						)}
					</Fact>
				</DataList.Root>
				{error && (
					<InlineError
						title="Could not check the timelock's roles"
						error={error}
						retry={() => void read()}
					/>
				)}
				<Text fontSize="xs" color="fg.muted">
					The timelock cannot list who holds its roles, so the console asks
					about the addresses it knows: {candidates.length} checked (the
					timelock, the paymaster, your wallet, and the deployment's configured
					addresses). Add an address to the config to have it checked.
				</Text>
			</Stack>
		</SectionCard>
	);
}
