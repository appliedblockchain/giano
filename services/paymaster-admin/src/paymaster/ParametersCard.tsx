import type { GianoPaymasterClient } from "@appliedblockchain/giano-paymaster-sdk";
import { ActionButton } from "../components/actions";
import {
	useInput,
	useWholeNumberInput,
	WholeNumberInput,
} from "../components/inputs";
import { Fact } from "../components/ui";
import { MAX_UINT32, parsePenaltyBps } from "../lib/validate";
import { Card, Facts } from "./shared";

export function ParametersCard({
	client,
	postOpGasAllowance,
	penaltyBps,
}: {
	client: GianoPaymasterClient;
	postOpGasAllowance: number;
	penaltyBps: number;
}) {
	const gas = useWholeNumberInput({ max: MAX_UINT32, unit: "gas" });
	const penalty = useInput(parsePenaltyBps);
	const gasValue = gas.value;
	const penaltyValue = penalty.value;
	return (
		<Card
			title="Operational parameters"
			subtitle="Bounds on the costs settlement cannot observe, charged as an upper bound on purpose."
			needs="PARAM_ADMIN_ROLE"
		>
			<Facts>
				<Fact label="Post-op gas allowance">
					{postOpGasAllowance.toLocaleString()} gas
				</Fact>
				<Fact label="Unused-gas penalty">
					{penaltyBps} bps ({(penaltyBps / 100).toFixed(2)}%)
				</Fact>
			</Facts>
			<WholeNumberInput
				input={gas}
				label="New post-op gas allowance"
				unit="gas"
				helper="Gas units charged for the settlement step's own gas."
			/>
			<ActionButton
				target={{ role: "PARAM_ADMIN_ROLE" }}
				label="Set post-op gas allowance"
				send={
					gasValue !== undefined
						? () => client.setPostOpGasAllowance(Number(gasValue))
						: undefined
				}
				onDone={gas.clear}
			/>
			<WholeNumberInput
				input={penalty}
				label="New unused-gas penalty"
				unit="bps"
				helper="Basis points of the execution gas limit, at most 5000 (50%)."
			/>
			<ActionButton
				target={{ role: "PARAM_ADMIN_ROLE" }}
				label="Set penalty"
				send={
					penaltyValue !== undefined
						? () => client.setPenaltyBps(Number(penaltyValue))
						: undefined
				}
				onDone={penalty.clear}
			/>
		</Card>
	);
}
