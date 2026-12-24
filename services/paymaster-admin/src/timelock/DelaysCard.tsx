import { formatDuration } from "@appliedblockchain/giano-paymaster-sdk";
import { Badge, Button, HStack, Stack, Table, Text } from "@chakra-ui/react";
import { useState } from "react";
import { LuClock } from "react-icons/lu";
import { useWholeNumberInput, WholeNumberInput } from "../components/inputs";
import { QueuedMarker } from "../components/status";
import { SectionCard } from "../components/ui";
import { queuedKeys } from "../lib/queued";
import { MAX_UINT32 } from "../lib/validate";
import { useConsole } from "../shell/ConsoleContext";

export function DelaysCard() {
	const { timelockAccess, propose } = useConsole();
	const { config } = timelockAccess;
	return (
		<SectionCard
			title="Delays"
			subtitle="Each timelocked function waits its own delay, never less than the minimum. Changing a delay is itself timelocked."
		>
			{!config ? (
				<Text fontSize="sm" color="fg.muted">
					Reading the delays…
				</Text>
			) : (
				<>
					<Table.ScrollArea borderWidth="1px" rounded="md">
						<Table.Root size="sm">
							<Table.Header>
								<Table.Row>
									<Table.ColumnHeader>Function</Table.ColumnHeader>
									<Table.ColumnHeader textAlign="end">Delay</Table.ColumnHeader>
									<Table.ColumnHeader>Change</Table.ColumnHeader>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								<Table.Row>
									<Table.Cell>
										<Text fontSize="sm" fontWeight="medium">
											Minimum
										</Text>
										<Text fontSize="xs" color="fg.muted">
											every operation, and any function without its own
										</Text>
									</Table.Cell>
									<Table.Cell textAlign="end" fontFamily="mono" fontSize="sm">
										{formatDuration(config.minDelay)}
									</Table.Cell>
									<Table.Cell>
										<ChangeDelay
											current={config.minDelay}
											onPropose={(seconds) =>
												propose?.({ kind: "updateDelay", seconds })
											}
										/>
									</Table.Cell>
								</Table.Row>
								{config.functions.map((entry) => (
									<Table.Row key={entry.functionName}>
										<Table.Cell>
											<Text fontSize="sm" fontFamily="mono">
												{entry.functionName}
											</Text>
											<HStack gap="1" flexWrap="wrap">
												<Text fontSize="xs" color="fg.muted">
													{entry.role}
												</Text>
												{!config.holdsRole[entry.role] && (
													<Badge
														colorPalette="orange"
														size="sm"
														variant="outline"
													>
														not held by the timelock
													</Badge>
												)}
											</HStack>
											<Text fontSize="xs" color="fg.muted">
												{entry.why}
											</Text>
											<QueuedMarker
												keys={queuedKeys.timelockDelay(entry.selector)}
											/>
										</Table.Cell>
										<Table.Cell textAlign="end" fontFamily="mono" fontSize="sm">
											{formatDuration(entry.effectiveDelay)}
											{entry.functionDelay === 0n && (
												<Text fontSize="xs" color="fg.muted">
													the minimum
												</Text>
											)}
										</Table.Cell>
										<Table.Cell>
											<ChangeDelay
												current={entry.functionDelay}
												onPropose={(seconds) =>
													propose?.({
														kind: "setFunctionDelay",
														functionName: entry.functionName,
														selector: entry.selector,
														seconds,
													})
												}
											/>
										</Table.Cell>
									</Table.Row>
								))}
							</Table.Body>
						</Table.Root>
					</Table.ScrollArea>
					{Object.values(config.holdsRole).some((held) => !held) && (
						<Text fontSize="xs" color="orange.fg" mt="2">
							The timelock does not hold every timelocked role yet, so the
							functions marked "not held by the timelock" are still sent from
							whichever key holds them. The deploy CLI's handoff moves them.
						</Text>
					)}
				</>
			)}
		</SectionCard>
	);
}

/** A new delay in seconds and a Propose control: changing a delay is always a timelock operation. */
function ChangeDelay({
	current,
	onPropose,
}: {
	current: bigint;
	onPropose: (seconds: bigint) => void;
}) {
	const [open, setOpen] = useState(false);
	const seconds = useWholeNumberInput({ max: MAX_UINT32, unit: "seconds" });
	const value = seconds.value;
	if (!open)
		return (
			<Button
				size="xs"
				variant="ghost"
				colorPalette="timelock"
				onClick={() => setOpen(true)}
			>
				<LuClock /> Change
			</Button>
		);
	return (
		<Stack gap="2" minW="48">
			<WholeNumberInput
				input={seconds}
				label="New delay"
				unit="s"
				helper={
					value !== undefined
						? formatDuration(value)
						: `now ${formatDuration(current)}`
				}
			/>
			<HStack gap="2">
				<Button
					size="xs"
					variant="outline"
					colorPalette="timelock"
					disabled={value === undefined || value === current}
					onClick={() => value !== undefined && onPropose(value)}
				>
					<LuClock /> Propose
				</Button>
				<Button size="xs" variant="ghost" onClick={() => setOpen(false)}>
					Close
				</Button>
			</HStack>
		</Stack>
	);
}
