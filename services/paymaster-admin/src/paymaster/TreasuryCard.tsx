import type { GianoPaymasterClient } from "@appliedblockchain/giano-paymaster-sdk";
import { ActionButton } from "../components/actions";
import {
	AddressInput,
	AmountInput,
	useAddressInput,
	useAmountInput,
} from "../components/inputs";
import { Fact } from "../components/ui";
import { Amount } from "../components/values";
import { useConsole } from "../shell/ConsoleContext";
import { Card, Facts } from "./shared";

export function TreasuryCard({
	client,
	treasuryWei,
}: {
	client: GianoPaymasterClient;
	treasuryWei: bigint;
}) {
	const to = useAddressInput();
	const amount = useAmountInput(treasuryWei, "the treasury");
	const address = to.value;
	const wei = amount.value;
	const { deployment } = useConsole();
	return (
		<Card
			title="Treasury"
			subtitle="Platform fees accrued. Withdrawal is capped at what has accrued, which keeps tenant balances out of reach."
			needs="FEE_COLLECTOR_ROLE"
		>
			<Facts>
				<Fact label="Accrued">
					<Amount wei={treasuryWei} />
				</Fact>
			</Facts>
			<AddressInput input={to} label="Withdraw to" />
			<AmountInput input={amount} label="Amount" max={treasuryWei} />
			<ActionButton
				target={{ role: "FEE_COLLECTOR_ROLE" }}
				label="Withdraw fees"
				destructive
				send={
					address && wei ? () => client.withdrawFees(address, wei) : undefined
				}
				confirm={
					address && wei
						? {
								title: "Withdraw from the treasury",
								effect: `${amount.text} ${deployment.nativeCurrency.symbol} leaves the paymaster for ${address}. It cannot be pulled back.`,
								confirmLabel: "Withdraw",
							}
						: undefined
				}
				onDone={() => {
					to.clear();
					amount.clear();
				}}
			/>
		</Card>
	);
}
