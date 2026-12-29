import type { TenantView } from "@appliedblockchain/giano-paymaster-sdk";
import { SimpleGrid, Stack, Text } from "@chakra-ui/react";
import { InlineError } from "../components/status";
import { SectionCard } from "../components/ui";
import { useTimelockHolders } from "../hooks/useTimelockHolders";
import { useConsole } from "../shell/ConsoleContext";
import { DelaysCard } from "./DelaysCard";
import { OperationsCard } from "./OperationsCard";
import { ProposeCard } from "./ProposeCard";
import { SummaryCard } from "./SummaryCard";
import { TimelockRolesCard } from "./TimelockRolesCard";

/**
 * The paymaster's timelock, operable from here (openspec N4–N6, G9): who may propose, cancel and
 * execute; the delays and the timelock's own roles, each with a proposal to change them; and its
 * operations, with Execute and Cancel for a wallet that holds the role and the Safe batch for one
 * that does not.
 */
export function TimelockTab({ tenants }: { tenants: readonly TenantView[] }) {
	const { timelock, timelockAccess, timelockOperations } = useConsole();
	// Read once for the tab: the summary and the roles card show the same holders.
	const holders = useTimelockHolders();
	if (!timelock)
		return (
			<SectionCard
				title="Timelock"
				subtitle="Upgrades, role changes, withdrawal addresses and fees wait out a public delay on a handed-off deployment"
			>
				<Text fontSize="sm" color="fg.muted">
					No timelock is configured for this deployment. Set{" "}
					<Text as="span" fontFamily="mono">
						timelockAddress
					</Text>{" "}
					on it in the console config (in the entry&apos;s{" "}
					<Text as="span" fontFamily="mono">
						paymasterAdmin
					</Text>{" "}
					section of GIANO_DEPLOYMENTS) to see its delays and operations, and to
					propose and schedule changes.
				</Text>
			</SectionCard>
		);

	return (
		<Stack gap="4">
			{timelockAccess.error && (
				<InlineError
					title="Could not read the timelock"
					error={timelockAccess.error}
					retry={() => void timelockAccess.reload()}
					stale={timelockAccess.config !== undefined}
				/>
			)}
			<SummaryCard holders={holders} />
			<OperationsCard />
			<SimpleGrid columns={{ base: 1, xl: 2 }} gap="4" alignItems="start">
				<DelaysCard />
				<TimelockRolesCard holders={holders.holders} />
			</SimpleGrid>
			<ProposeCard tenants={tenants} />
			{timelockOperations.error && (
				<Text fontSize="xs" color="fg.muted">
					The operations list keeps what the last good read found.
				</Text>
			)}
		</Stack>
	);
}
