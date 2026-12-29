import type {
	GianoPaymasterClient,
	PaymasterOverview,
} from "@appliedblockchain/giano-paymaster-sdk";
import { SimpleGrid, Stack } from "@chakra-ui/react";
import { ParametersCard } from "./ParametersCard";
import { PauseCard } from "./PauseCard";
import { PricingCard } from "./PricingCard";
import { SignersCard } from "./SignersCard";
import { StakeCard } from "./StakeCard";
import { TreasuryCard } from "./TreasuryCard";
import { UpgradeCard } from "./UpgradeCard";

/**
 * Every paymaster setting, one card per area (openspec K4): each names the role it needs, whether
 * that role is timelocked, and whether the connected wallet holds it. Every write goes through the
 * shared write rules, so a control the wallet cannot use is shown disabled with the reason rather
 * than hidden.
 */
export function PaymasterTab({
	client,
	overview,
}: {
	client: GianoPaymasterClient;
	overview: PaymasterOverview;
}) {
	return (
		<Stack gap="4">
			<PauseCard client={client} paused={overview.config.paused} />
			<SimpleGrid columns={{ base: 1, lg: 2 }} gap="4" alignItems="start">
				<SignersCard client={client} signers={overview.signers} />
				<PricingCard
					client={client}
					defaultFeeWei={overview.config.defaultFeeWei}
				/>
				<ParametersCard
					client={client}
					postOpGasAllowance={overview.config.postOpGasAllowance}
					penaltyBps={overview.config.penaltyBps}
				/>
				<TreasuryCard
					client={client}
					treasuryWei={overview.solvency.treasuryWei}
				/>
				<StakeCard client={client} stake={overview.stake} />
				<UpgradeCard client={client} />
			</SimpleGrid>
		</Stack>
	);
}
