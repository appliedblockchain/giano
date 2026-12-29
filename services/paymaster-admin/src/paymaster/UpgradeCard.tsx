import type { GianoPaymasterClient } from "@appliedblockchain/giano-paymaster-sdk";
import { Stack, Text } from "@chakra-ui/react";
import { ActionButton } from "../components/actions";
import {
	AddressInput,
	CalldataInput,
	useAddressInput,
	useCalldataInput,
} from "../components/inputs";
import { InlineError, QueuedMarker } from "../components/status";
import { Fact } from "../components/ui";
import { AddressLabel } from "../components/values";
import { useHasCode } from "../hooks/useHasCode";
import { shownImplementation } from "../hooks/useImplementation";
import { queuedKeys } from "../lib/queued";
import { useConsole } from "../shell/ConsoleContext";
import { Card, Facts } from "./shared";

/** What an upgrade's call is, in a sentence: its size and selector, or nothing. */
function describeCall(calldata: `0x${string}`): string {
	if (calldata === "0x") return "";
	const bytes = (calldata.length - 2) / 2;
	return `, after running a call of ${bytes} byte${bytes === 1 ? "" : "s"}${bytes >= 4 ? ` (selector ${calldata.slice(0, 10)})` : ""}`;
}

export function UpgradeCard({ client }: { client: GianoPaymasterClient }) {
	const { implementation: shared } = useConsole();
	const { read } = shared;
	const { implementation, error } = shownImplementation(shared, client.address);
	const next = useAddressInput();
	const data = useCalldataInput();
	const address = next.value;
	const calldata = data.value ?? "0x";
	const { hasCode, error: codeError } = useHasCode(client, address);
	const noCode = address !== undefined && hasCode === false;

	return (
		<Card
			title="Upgrade"
			subtitle="The paymaster is a UUPS proxy. An upgrade can do anything, including take tenant funds, so it waits out the timelock."
			needs="UPGRADER_ROLE"
		>
			{error && (
				<InlineError
					title="Could not read the implementation"
					error={error}
					retry={() => void read()}
					stale={implementation !== undefined}
				/>
			)}
			<Facts>
				<Fact label="Implementation">
					<Stack gap="1">
						{implementation ? (
							<AddressLabel address={implementation} label="Implementation" />
						) : (
							!error && <Text color="fg.muted">Reading…</Text>
						)}
						<QueuedMarker keys={queuedKeys.implementation} />
					</Stack>
				</Fact>
			</Facts>
			<AddressInput
				input={next}
				label="New implementation"
				helper={
					noCode
						? "No contract is deployed at this address on this chain."
						: codeError
							? `Could not check this address for a contract (${codeError}), so Upgrade waits. Retype it to check again.`
							: undefined
				}
			/>
			<CalldataInput
				input={data}
				label="Call after upgrading (optional)"
				helper="Run on the new implementation in the same transaction, e.g. a reinitialiser."
			/>
			<ActionButton
				target={{ operation: "upgradeToAndCall" }}
				label="Upgrade"
				destructive
				// Checked for Propose too: a wrong address would otherwise surface only when the operation
				// executes, after the timelock's delay.
				disabled={data.error !== undefined || noCode || hasCode === undefined}
				send={
					address ? () => client.upgradeToAndCall(address, calldata) : undefined
				}
				proposal={
					address
						? {
								kind: "upgradeToAndCall",
								implementation: address,
								data: calldata,
							}
						: undefined
				}
				confirm={
					address
						? {
								title: "Upgrade the paymaster",
								effect: `The proxy delegates to ${address} from this transaction on${describeCall(calldata)}. Check it is the audited release.`,
								confirmLabel: "Upgrade",
							}
						: undefined
				}
				onDone={() => {
					next.clear();
					data.clear();
				}}
			/>
		</Card>
	);
}
