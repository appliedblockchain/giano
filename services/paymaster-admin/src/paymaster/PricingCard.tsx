import type { GianoPaymasterClient } from "@appliedblockchain/giano-paymaster-sdk";
import { Stack } from "@chakra-ui/react";
import { ActionButton } from "../components/actions";
import { AmountInput, useAmountInput } from "../components/inputs";
import { QueuedMarker } from "../components/status";
import { Fact } from "../components/ui";
import { Amount } from "../components/values";
import { queuedKeys } from "../lib/queued";
import { Card, Facts } from "./shared";

export function PricingCard({
	client,
	defaultFeeWei,
}: {
	client: GianoPaymasterClient;
	defaultFeeWei: bigint;
}) {
	// 0 is a fee: free sponsorship.
	const fee = useAmountInput(undefined, undefined, { allowZero: true });
	const feeWei = fee.value;
	return (
		<Card
			title="Pricing"
			subtitle="The platform fee charged per sponsored operation, unless a tenant has an override."
			needs="FEE_ADMIN_ROLE"
		>
			<Facts>
				<Fact label="Default fee">
					<Stack gap="1">
						<Amount wei={defaultFeeWei} decimals={6} />
						<QueuedMarker keys={queuedKeys.defaultFee} />
					</Stack>
				</Fact>
			</Facts>
			<AmountInput input={fee} label="New default fee" />
			<ActionButton
				target={{ operation: "setDefaultFee" }}
				label="Set default fee"
				send={
					feeWei !== undefined ? () => client.setDefaultFee(feeWei) : undefined
				}
				proposal={
					feeWei !== undefined ? { kind: "setDefaultFee", feeWei } : undefined
				}
				onDone={fee.clear}
			/>
		</Card>
	);
}
