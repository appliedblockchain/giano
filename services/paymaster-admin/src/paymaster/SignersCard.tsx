import type { GianoPaymasterClient } from "@appliedblockchain/giano-paymaster-sdk";
import { Alert, HStack, Stack } from "@chakra-ui/react";
import { LuTrash2 } from "react-icons/lu";
import type { Address } from "viem";
import { ActionButton } from "../components/actions";
import { AddressInput, useAddressInput } from "../components/inputs";
import { AddressLabel } from "../components/values";
import { Card } from "./shared";

export function SignersCard({
	client,
	signers,
}: {
	client: GianoPaymasterClient;
	signers: readonly Address[];
}) {
	const signer = useAddressInput();
	const address = signer.value;
	return (
		<Card
			title="Sponsorship signing keys"
			subtitle="Only these keys can authorise a sponsorship. Removing one takes effect immediately."
			needs="SIGNER_ADMIN_ROLE"
		>
			{signers.length === 0 ? (
				<Alert.Root status="error" size="sm">
					<Alert.Indicator />
					<Alert.Content>
						<Alert.Title>No signing keys</Alert.Title>
						<Alert.Description overflowWrap="anywhere">
							Nothing can be sponsored until one is added.
						</Alert.Description>
					</Alert.Content>
				</Alert.Root>
			) : (
				<Stack gap="3">
					{signers.map((key) => (
						<HStack
							key={key}
							justify="space-between"
							align="flex-start"
							gap="3"
						>
							<AddressLabel address={key} label="Signing key" />
							<ActionButton
								target={{ role: "SIGNER_ADMIN_ROLE" }}
								label="Remove"
								icon={<LuTrash2 />}
								size="xs"
								destructive
								send={() => client.removeSigner(key)}
								confirm={{
									title: "Remove a signing key",
									effect: `Authorisations signed by ${key} stop validating at once, including any already handed to a client and not yet used.${signers.length === 1 ? " It is the only key: nothing can be sponsored until another is added." : ""}`,
									confirmLabel: "Remove key",
								}}
							/>
						</HStack>
					))}
				</Stack>
			)}
			<AddressInput input={signer} label="Add a signing key" />
			<ActionButton
				target={{ role: "SIGNER_ADMIN_ROLE" }}
				label="Add signing key"
				send={address ? () => client.addSigner(address) : undefined}
				onDone={signer.clear}
			/>
		</Card>
	);
}
