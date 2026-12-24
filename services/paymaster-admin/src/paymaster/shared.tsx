import {
	isTimelockedRole,
	type PaymasterRoleName,
} from "@appliedblockchain/giano-paymaster-sdk";
import { Badge, DataList, HStack, Stack, Text } from "@chakra-ui/react";
import type { ReactNode } from "react";
import { TimelockedTag } from "../components/status";
import { SectionCard } from "../components/ui";
import { useConsole } from "../shell/ConsoleContext";

/** Which role a card needs, whether it waits out the timelock, and whether this wallet holds it. */
function RoleLine({ role }: { role: PaymasterRoleName }) {
	const { myRoles, wallet } = useConsole();
	const held = myRoles.includes(role);
	return (
		<HStack gap="2" flexWrap="wrap" fontSize="xs" color="fg.muted">
			<Badge variant="outline" fontFamily="mono">
				{role}
			</Badge>
			{isTimelockedRole(role) ? (
				<TimelockedTag />
			) : (
				<Badge variant="subtle">immediate</Badge>
			)}
			<Text as="span">
				{!wallet
					? "no wallet connected"
					: held
						? "you hold it"
						: "you do not hold it"}
			</Text>
		</HStack>
	);
}

export function Card({
	title,
	subtitle,
	needs,
	children,
}: {
	title: string;
	subtitle: string;
	/** The role the card's writes need. */
	needs: PaymasterRoleName;
	children: ReactNode;
}) {
	return (
		<SectionCard title={title} subtitle={subtitle}>
			<Stack gap="4">
				<RoleLine role={needs} />
				{children}
			</Stack>
		</SectionCard>
	);
}

export function Facts({ children }: { children: ReactNode }) {
	return (
		<DataList.Root orientation="horizontal" size="sm">
			{children}
		</DataList.Root>
	);
}
