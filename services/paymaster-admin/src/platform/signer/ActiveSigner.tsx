import { Alert, Badge, Stack, Table, Text } from "@chakra-ui/react";
import type { ReactNode } from "react";
import type { SponsorshipSignerView } from "../../lib/platform-api";
import { signerStatus } from "../../lib/sponsorship-signer";
import { actorLabel } from "../shared";

export function ActiveSigner({ view }: { view: SponsorshipSignerView }) {
	const status = signerStatus(view);
	const { signer } = view;
	return (
		<Stack gap="3" data-testid="sponsorship-signer-active">
			{"title" in status ? (
				<Alert.Root status="warning" size="sm">
					<Alert.Indicator />
					<Alert.Content>
						<Alert.Title>{status.title}</Alert.Title>
						<Alert.Description>{status.text}</Alert.Description>
					</Alert.Content>
				</Alert.Root>
			) : (
				<Text fontSize="sm" color="fg.muted">
					{status.text}
				</Text>
			)}
			{signer && (
				<Table.ScrollArea borderWidth="1px" rounded="md">
					<Table.Root size="sm">
						<Table.Body>
							<Row label="Kind">
								{signer.kind === "hsm" ? "KMS key" : "Local key"}
							</Row>
							{signer.keyRef && (
								<Row label="Key ARN" mono>
									{signer.keyRef}
								</Row>
							)}
							<Row label="Address" mono>
								{signer.address.toLowerCase()}
							</Row>
							<Row label="Health">
								<Badge
									size="sm"
									variant="subtle"
									colorPalette={view.health === "ok" ? "green" : "red"}
								>
									{view.health === "ok"
										? "Signs"
										: "Unavailable: sponsorship requests are refused"}
								</Badge>
							</Row>
							<Row label="Changed">
								{signer.source === "environment"
									? "Set by the environment"
									: `${actorLabel(signer.updatedBy ?? "")} · ${
											signer.updatedAt
												? new Date(signer.updatedAt).toLocaleString()
												: ""
										}`}
							</Row>
						</Table.Body>
					</Table.Root>
				</Table.ScrollArea>
			)}
		</Stack>
	);
}

function Row({
	label,
	mono,
	children,
}: {
	label: string;
	mono?: boolean;
	children: ReactNode;
}) {
	return (
		<Table.Row>
			<Table.Cell width="10rem" color="fg.muted">
				{label}
			</Table.Cell>
			<Table.Cell
				fontFamily={mono ? "mono" : undefined}
				fontSize={mono ? "xs" : undefined}
				overflowWrap="anywhere"
			>
				{children}
			</Table.Cell>
		</Table.Row>
	);
}
