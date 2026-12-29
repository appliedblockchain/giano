import {
	formatDuration,
	safeTransactionBatch,
	type TimelockOperation,
	type TimelockOperationState,
} from "@appliedblockchain/giano-paymaster-sdk";
import { Box, Button, DataList, HStack, Stack, Text } from "@chakra-ui/react";
import { LuDownload } from "react-icons/lu";
import { ActionButton } from "../components/actions";
import { StatusText } from "../components/status";
import { ExecuteButton } from "../components/timelock";
import { Copyable, Fact, notifyError, notifySuccess } from "../components/ui";
import { TxLink } from "../components/values";
import { useScheduled } from "../hooks/useScheduled";
import { callSummary, downloadSafeBatch, relativeTime } from "../lib/proposals";
import { addressNames, useConsole } from "../shell/ConsoleContext";

const STATE: Record<
	TimelockOperationState,
	{ tone: "green" | "orange" | "red" | "gray"; label: string }
> = {
	waiting: { tone: "orange", label: "waiting" },
	ready: { tone: "green", label: "ready" },
	done: { tone: "gray", label: "done" },
	cancelled: { tone: "red", label: "cancelled" },
	unset: { tone: "gray", label: "unknown" },
};

export function OperationRow({ operation }: { operation: TimelockOperation }) {
	const context = useConsole();
	const { timelock, timelockAccess, deployment } = context;
	const scheduled = useScheduled(operation);
	if (!timelock) return null;
	const state = STATE[operation.state];
	const pending = operation.state === "waiting" || operation.state === "ready";
	const executorsOpen = timelockAccess.config?.executorsOpen ?? false;

	const saveBatch = (step: "execute" | "cancel") => {
		try {
			// The batch names the deployment's chain; the timelock was read from the RPC's. A Safe
			// would refuse a batch for another chain, or worse, accept it there.
			const rpcChain = timelockAccess.config?.chainId;
			if (rpcChain !== undefined && rpcChain !== deployment.chainId)
				throw new Error(
					`The RPC answers for chain ${rpcChain}, but this deployment is chain ${deployment.chainId}.`,
				);
			const batch = operation.complete
				? safeTransactionBatch(timelock.toProposal(operation), {
						chainId: deployment.chainId,
						step,
						description: `${step === "execute" ? "Execute" : "Cancel"} on timelock ${timelock.address}: ${summary(operation)}`,
					})
				: {
						version: "1.0" as const,
						chainId: String(deployment.chainId),
						createdAt: Date.now(),
						meta: {
							name: `Giano timelock cancel ${operation.id.slice(0, 10)}`,
							description: `Cancel on timelock ${timelock.address}: operation ${operation.id}`,
						},
						transactions: [
							{
								to: timelock.address,
								value: "0",
								data: timelock.cancelCalldata(operation.id),
							},
						],
					};
			const name = downloadSafeBatch(batch, step, operation.id);
			notifySuccess(`Saved the Safe ${step} batch`, name);
		} catch (cause) {
			notifyError(`Could not save the Safe ${step} batch`, cause);
		}
	};

	return (
		<Box
			id={operation.id}
			borderWidth="1px"
			rounded="lg"
			p="4"
			scrollMarginTop="8rem"
			data-testid={`operation-${operation.id}`}
		>
			<Stack gap="3">
				<HStack
					justify="space-between"
					align="flex-start"
					gap="3"
					flexWrap="wrap"
				>
					<Stack gap="1" minW="0">
						{operation.calls.map((call, index) => (
							<Text
								// biome-ignore lint/suspicious/noArrayIndexKey: a call's position is its identity in a batch
								key={index}
								fontSize="sm"
								fontWeight="medium"
							>
								{callSummary(call)}
							</Text>
						))}
					</Stack>
					<StatusText tone={state.tone}>{state.label}</StatusText>
				</HStack>
				<DataList.Root orientation="horizontal" size="sm">
					<Fact labelWidth="32" label="Id">
						<Copyable value={operation.id} label="Operation id" />
					</Fact>
					<Fact labelWidth="32" label="Scheduled">
						{operation.scheduledTransaction ? (
							<Stack gap="1">
								<Text fontSize="sm">
									{scheduled
										? `sent by ${addressNames(scheduled.by, context)[0] ?? scheduled.by} at ${new Date(scheduled.at * 1000).toLocaleString()}`
										: `in block ${operation.scheduledBlock}`}
								</Text>
								{scheduled && !addressNames(scheduled.by, context).length && (
									<Copyable value={scheduled.by} label="Sent by" />
								)}
								{scheduled && (
									<Text fontSize="xs" color="fg.muted">
										The transaction's sender: for a Safe proposer, the account
										that relayed it, not the Safe.
									</Text>
								)}
								<TxLink hash={operation.scheduledTransaction} />
							</Stack>
						) : (
							<Text fontSize="sm" color="fg.muted">
								before the blocks read
							</Text>
						)}
					</Fact>
					{operation.delay !== undefined && (
						<Fact labelWidth="32" label="Delay">
							{formatDuration(operation.delay)}
						</Fact>
					)}
					{operation.readyAt !== undefined && pending && (
						<Fact labelWidth="32" label="Ready">
							{operation.state === "ready"
								? "now"
								: operation.readyAt * 1000 <= Date.now()
									? `due since ${new Date(operation.readyAt * 1000).toLocaleString()}: executable from the chain's next block`
									: `${new Date(operation.readyAt * 1000).toLocaleString()} (${relativeTime(operation.readyAt)})`}
						</Fact>
					)}
					{operation.complete && (
						<>
							<Fact labelWidth="32" label="Salt">
								<Copyable value={operation.salt} label="Salt" />
							</Fact>
							<Fact labelWidth="32" label="Predecessor">
								{/^0x0+$/.test(operation.predecessor) ? (
									"none"
								) : (
									<Copyable value={operation.predecessor} label="Predecessor" />
								)}
							</Fact>
						</>
					)}
					{operation.executedTransaction && (
						<Fact labelWidth="32" label="Executed">
							<TxLink hash={operation.executedTransaction} />
						</Fact>
					)}
					{operation.cancelledTransaction && (
						<Fact labelWidth="32" label="Cancelled">
							<TxLink hash={operation.cancelledTransaction} />
						</Fact>
					)}
				</DataList.Root>
				{!operation.complete && (
					<Text fontSize="xs" color="fg.muted">
						Scheduled before the blocks read: its calls, salt and predecessor
						are not known here, so it cannot be executed from this console. Look
						further back to find its scheduling.
					</Text>
				)}
				{pending && (
					<HStack gap="2" flexWrap="wrap">
						<ExecuteButton
							operationId={operation.id}
							mayExecute={timelockAccess.mayExecute}
							size="sm"
						/>
						<ActionButton
							target={{
								gate: {
									allowed: timelockAccess.mayCancel,
									reason:
										"Needs the timelock's CANCELLER_ROLE: hand the cancel batch to the canceller.",
								},
							}}
							label="Cancel"
							destructive
							send={() => timelock.cancel(operation.id)}
							confirm={{
								title: "Cancel the timelock operation",
								effect: `${summary(operation)}. It will never execute; proposing it again starts a new delay.`,
								confirmLabel: "Cancel operation",
							}}
						/>
						{operation.state === "ready" &&
							operation.complete &&
							!executorsOpen && (
								<Button
									size="sm"
									variant="outline"
									onClick={() => saveBatch("execute")}
								>
									<LuDownload /> Safe batch (execute)
								</Button>
							)}
						<Button
							size="sm"
							variant="outline"
							onClick={() => saveBatch("cancel")}
						>
							<LuDownload /> Safe batch (cancel)
						</Button>
					</HStack>
				)}
			</Stack>
		</Box>
	);
}

function summary(operation: TimelockOperation): string {
	const text = operation.calls.map(callSummary).join("; ");
	return `${text.charAt(0).toUpperCase()}${text.slice(1)}`;
}
