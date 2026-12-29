import { Alert, Stack, Text } from "@chakra-ui/react";
import { SectionCard } from "../../components/ui";
import type { SponsorshipSignerView } from "../../lib/platform-api";
import {
	describeSnapshot,
	previousSignerNote,
} from "../../lib/sponsorship-signer";

export function PreviousSigner({
	previous,
}: {
	previous: NonNullable<SponsorshipSignerView["previous"]>;
}) {
	const note = previousSignerNote(previous, new Date());
	return (
		<SectionCard
			title="Previous signer"
			subtitle={`Replaced at ${new Date(previous.switchedAt).toLocaleString()}. Removable after ${new Date(previous.removableAfter).toLocaleString()}.`}
		>
			<Stack gap="3">
				<Text fontFamily="mono" fontSize="xs" overflowWrap="anywhere">
					{describeSnapshot(previous)}
				</Text>
				<Alert.Root status={note.removable ? "info" : "warning"} size="sm">
					<Alert.Indicator />
					<Alert.Content>
						<Alert.Title>
							{note.removable
								? "The previous signer can be removed"
								: "Do not remove the previous signer yet"}
						</Alert.Title>
						<Alert.Description overflowWrap="anywhere">
							{note.text}
						</Alert.Description>
					</Alert.Content>
				</Alert.Root>
			</Stack>
		</SectionCard>
	);
}
