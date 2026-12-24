import type {
	ManagementController,
	ManagementFlow,
	ManagementState,
} from "@appliedblockchain/giano-wallet-kit";
import { AddFlow, type AddVariant } from "./AddFlow";
import { AddressFlow } from "./AddressFlow";
import { ClaimFlow } from "./ClaimFlow";
import { InviteFlow } from "./InviteFlow";
import { JoinFlow } from "./JoinFlow";
import { RemoveFlow } from "./RemoveFlow";
import { RepairFlow } from "./RepairFlow";
import { RefusalNotice } from "./shared";

/** The controller's active flow, wherever the management screens start one. */
export function FlowView({
	flow,
	state,
	actions,
	addVariant = "this-device",
}: {
	flow: ManagementFlow;
	state: ManagementState;
	actions: ManagementController;
	addVariant?: AddVariant;
}) {
	if (flow.type === "add")
		return <AddFlow flow={flow} state={state} variant={addVariant} />;
	if (flow.type === "address") return <AddressFlow flow={flow} state={state} />;
	if (flow.type === "remove") return <RemoveFlow flow={flow} state={state} />;
	if (flow.type === "claim") return <ClaimFlow flow={flow} />;
	if (flow.type === "invite") return <InviteFlow flow={flow} />;
	// The member signs in from here once approved, which is the controller's action.
	if (flow.type === "join") return <JoinFlow flow={flow} actions={actions} />;
	if (flow.type === "repair") return <RepairFlow flow={flow} />;
	// flow.type === 'refused': a sponsorship refusal met before any passkey prompt (WM-68)
	return (
		<>
			<RefusalNotice
				reason={flow.reason}
				message={flow.message}
				ruleResults={flow.ruleResults}
			/>
			<div className="actions">
				<button type="button" onClick={flow.dismiss}>
					Back
				</button>
			</div>
		</>
	);
}
