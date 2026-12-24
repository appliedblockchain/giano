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
		return (
			<AddFlow
				flow={flow}
				state={state}
				actions={actions}
				variant={addVariant}
			/>
		);
	if (flow.type === "address")
		return <AddressFlow flow={flow} state={state} actions={actions} />;
	if (flow.type === "remove")
		return <RemoveFlow flow={flow} state={state} actions={actions} />;
	if (flow.type === "claim") return <ClaimFlow flow={flow} actions={actions} />;
	if (flow.type === "invite")
		return <InviteFlow flow={flow} actions={actions} />;
	if (flow.type === "join") return <JoinFlow flow={flow} actions={actions} />;
	if (flow.type === "repair")
		return <RepairFlow flow={flow} actions={actions} />;
	// flow.type === 'refused': a sponsorship refusal met before any passkey prompt (WM-68)
	return (
		<>
			<RefusalNotice
				reason={flow.reason}
				message={flow.message}
				ruleResults={flow.ruleResults}
			/>
			<div className="actions">
				<button type="button" onClick={flow.back}>
					Back
				</button>
			</div>
		</>
	);
}
