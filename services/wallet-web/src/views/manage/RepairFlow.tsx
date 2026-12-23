import type {
	ManagementController,
	ManagementFlow,
	OwnerPresence,
	RepairResult,
} from "@appliedblockchain/giano-wallet-kit";
import { PasskeyDeviceGuidance } from "../PasskeyDeviceGuidance";
import { ServiceError } from "../service-error";
import { ChainProgressList, FlowShell, RefusalNotice } from "./shared";

/**
 * Renders the kit's `repair` flow: adds owners where they are missing because the wallet was not
 * deployed on that network when they were added (QA-1 bug 5). The plan, the acknowledgement gate and
 * the per-network re-reads are the kit's; the wording is this wallet's.
 */

/** How an owner is named in a repair: its name, its address, or its kind, with its fingerprint. */
export function presenceLabel(owner: OwnerPresence): string {
	if (owner.name) return owner.name;
	if (owner.kind === "address" && owner.address) return owner.address;
	return owner.kind === "address" ? "External address" : "Passkey";
}

export function RepairFlow({
	flow,
	actions,
}: {
	flow: Extract<ManagementFlow, { type: "repair" }>;
	actions: ManagementController;
}) {
	if (flow.step === "preparing") {
		return (
			<FlowShell title="Add missing owners">
				<p>
					<span className="spinner" /> Checking that this change is covered…
				</p>
			</FlowShell>
		);
	}

	if (flow.step === "confirm") {
		return (
			<FlowShell title="Review: add missing owners">
				<p>These owners are added on the networks named:</p>
				<div data-testid="manage-repair-plan">
					{flow.plan.steps.map((step) => (
						<div
							className="owner-row"
							key={step.owner.ownerBytes}
							data-testid="manage-repair-step"
							data-fingerprint={step.owner.fingerprint}
						>
							<div className="owner-head">
								<span className="owner-name">{presenceLabel(step.owner)}</span>
							</div>
							<div className="owner-meta">
								Add on: {step.addOn.map((chain) => chain.chainName).join(", ")}
							</div>
							<div className="owner-foot">
								<span className="owner-fp">{step.owner.fingerprint}</span>
							</div>
						</div>
					))}
				</div>
				{flow.plan.blockedChains.length > 0 ? (
					<BlockedNote chains={flow.plan.blockedChains} />
				) : null}
				<p data-testid="manage-repair-notice">{flow.notice}</p>
				<p className="note">
					Each owner on each network takes its own passkey prompt.
				</p>
				<label
					style={{
						display: "flex",
						gap: 8,
						fontSize: 13,
						alignItems: "flex-start",
					}}
				>
					<input
						type="checkbox"
						checked={flow.acknowledged}
						onChange={(event) => flow.acknowledge(event.target.checked)}
						data-testid="manage-repair-understood"
					/>
					<span>Every owner listed should own this account.</span>
				</label>
				<div className="actions">
					<button type="button" onClick={flow.back}>
						Back
					</button>
					<button
						type="button"
						className="primary"
						onClick={flow.approve}
						disabled={!flow.acknowledged}
						data-testid="manage-repair-approve"
					>
						Add owners
					</button>
				</div>
			</FlowShell>
		);
	}

	if (flow.step === "applying") {
		return (
			<FlowShell
				title={`Adding owner ${flow.index + 1} of ${flow.total}: ${presenceLabel(flow.owner)}`}
			>
				<p>Confirm each network's passkey prompt. Progress per network:</p>
				<PasskeyDeviceGuidance />
				<ChainProgressList progress={flow.chains} />
			</FlowShell>
		);
	}

	if (flow.step === "done") {
		const anyAdded = flow.results.some(
			(result) => result.appliedChainIds.length > 0,
		);
		return (
			<FlowShell
				title={
					flow.ok
						? "Missing owners added"
						: anyAdded
							? "Some owners added — attention needed"
							: "Nothing was added"
				}
			>
				{flow.refusal ? (
					<RefusalNotice
						reason={flow.refusal.reason}
						message={flow.refusal.message}
						ruleResults={flow.refusal.ruleResults}
					/>
				) : null}
				{flow.results.map((result) => (
					<RepairResultView key={result.owner.ownerBytes} result={result} />
				))}
				<div className="actions">
					<button
						type="button"
						className="primary"
						onClick={() => actions.dismissFlow()}
						data-testid="manage-flow-done"
					>
						Back to the list
					</button>
				</div>
			</FlowShell>
		);
	}

	// flow.step === 'error'
	return (
		<FlowShell title="Something went wrong">
			<ServiceError
				message={flow.message}
				code={flow.code}
				testId="manage-flow-error"
			/>
			<div className="actions">
				<button type="button" onClick={() => actions.dismissFlow()}>
					Back
				</button>
			</div>
		</FlowShell>
	);
}

function RepairResultView({ result }: { result: RepairResult }) {
	return (
		<div
			className="owner-row"
			data-testid="manage-repair-result"
			data-ok={String(result.ok)}
		>
			<div className="owner-head">
				<span className="owner-name">{presenceLabel(result.owner)}</span>
			</div>
			{result.attempted ? (
				<ChainProgressList progress={result.chains} />
			) : (
				<div className="owner-meta">
					Not attempted: an earlier owner could not be added, so the repair
					stopped. Nothing was signed for this one.
				</div>
			)}
		</div>
	);
}

/** Networks the signed-in passkey cannot repair, because it is not an owner there itself. */
export function BlockedNote({
	chains,
}: {
	chains: readonly { chainName: string }[];
}) {
	const names = chains.map((chain) => chain.chainName).join(", ");
	return (
		<p className="note" data-testid="manage-repair-blocked">
			The passkey you are signed in with is not an owner on {names} either, so
			it cannot add owners there. Sign in with a passkey that is an owner there,
			such as the one this account was created with, to add them.
		</p>
	);
}
