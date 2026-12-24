import type { GianoPaymasterClient } from "@appliedblockchain/giano-paymaster-sdk";
import { HStack } from "@chakra-ui/react";
import { LuPause, LuPlay } from "react-icons/lu";
import { ActionButton } from "../components/actions";
import { StatusText } from "../components/status";
import { Card } from "./shared";

export function PauseCard({
	client,
	paused,
}: {
	client: GianoPaymasterClient;
	paused: boolean;
}) {
	return (
		<Card
			title="Pause"
			subtitle="Stops new sponsorships and nothing else: tenant withdrawals keep working while paused."
			needs="PAUSER_ROLE"
		>
			<HStack gap="4" flexWrap="wrap">
				<StatusText tone={paused ? "red" : "green"}>
					{paused ? "Paused: sponsoring nothing" : "Accepting new sponsorships"}
				</StatusText>
				<ActionButton
					target={{ role: "PAUSER_ROLE" }}
					label={paused ? "Unpause" : "Pause"}
					icon={paused ? <LuPlay /> : <LuPause />}
					destructive={!paused}
					send={() => (paused ? client.unpause() : client.pause())}
					confirm={
						paused
							? undefined
							: {
									title: "Pause the paymaster",
									effect:
										"Every new sponsorship is refused until it is unpaused, for every tenant on this chain. Tenant withdrawals keep working.",
									confirmLabel: "Pause",
								}
					}
				/>
			</HStack>
		</Card>
	);
}
