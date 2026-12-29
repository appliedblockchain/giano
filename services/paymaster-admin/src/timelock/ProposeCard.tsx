import type { TenantView } from "@appliedblockchain/giano-paymaster-sdk";
import { CallForm } from "../components/CallForm";
import { SectionCard } from "../components/ui";
import { useConsole } from "../shell/ConsoleContext";

export function ProposeCard({ tenants }: { tenants: readonly TenantView[] }) {
	const { propose } = useConsole();
	if (!propose) return null;
	return (
		<SectionCard
			title="Propose a change"
			subtitle="Builds the proposal: add more calls to it in the dialog, set its salt, delay and predecessor, and schedule it or save the Safe batch."
		>
			<CallForm
				tenants={tenants}
				actionLabel="Build proposal"
				onAdd={propose}
			/>
		</SectionCard>
	);
}
