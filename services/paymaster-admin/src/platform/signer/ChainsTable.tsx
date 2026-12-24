import { Badge, Table } from "@chakra-ui/react";
import type { SponsorshipSignerChain } from "../../lib/platform-api";
import { Link, TAB_PATHS } from "../../lib/router";
import { registrationLabel } from "../../lib/sponsorship-signer";

export function ChainsTable({ chains }: { chains: SponsorshipSignerChain[] }) {
	return (
		<Table.ScrollArea borderWidth="1px" rounded="md">
			<Table.Root size="sm">
				<Table.Header>
					<Table.Row>
						<Table.ColumnHeader>Chain</Table.ColumnHeader>
						<Table.ColumnHeader>Paymaster</Table.ColumnHeader>
						<Table.ColumnHeader>Registration</Table.ColumnHeader>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{chains.map((chain) => (
						<Table.Row key={chain.chainId}>
							<Table.Cell>
								{chain.name} ({chain.chainId})
							</Table.Cell>
							<Table.Cell
								fontFamily="mono"
								fontSize="xs"
								overflowWrap="anywhere"
							>
								{chain.paymaster}
							</Table.Cell>
							<Table.Cell>
								<Badge
									size="sm"
									variant="subtle"
									colorPalette={
										chain.registered === true
											? "green"
											: chain.registered === false
												? "red"
												: "orange"
									}
								>
									{registrationLabel(chain.registered)}
								</Badge>
							</Table.Cell>
						</Table.Row>
					))}
				</Table.Body>
			</Table.Root>
		</Table.ScrollArea>
	);
}

export function PaymasterLink() {
	return (
		<Link
			to={TAB_PATHS.paymaster}
			fontSize="sm"
			color="brand.fg"
			fontWeight="medium"
		>
			Open the Paymaster tab to add or remove a signer
		</Link>
	);
}
