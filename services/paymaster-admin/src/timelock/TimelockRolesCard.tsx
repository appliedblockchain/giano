import {
	TIMELOCK_ROLE_NAMES,
	type TimelockRoleName,
} from "@appliedblockchain/giano-paymaster-sdk";
import {
	Box,
	Button,
	HStack,
	NativeSelect,
	Stack,
	Text,
} from "@chakra-ui/react";
import { useState } from "react";
import { LuClock } from "react-icons/lu";
import { isAddressEqual } from "viem";
import { AddressInput, useAddressInput } from "../components/inputs";
import { QueuedMarker } from "../components/status";
import { SectionCard } from "../components/ui";
import { AddressLabel } from "../components/values";
import type { Holders } from "../hooks/useTimelockHolders";
import { queuedKeys } from "../lib/queued";
import { useConsole } from "../shell/ConsoleContext";

/** What each of the timelock's roles lets its holders do, for a warning before the last one goes. */
const TIMELOCK_ROLE_DOES: Record<TimelockRoleName, string> = {
	PROPOSER_ROLE: "schedule operations",
	CANCELLER_ROLE: "cancel operations",
	EXECUTOR_ROLE: "execute ready operations",
};

export function TimelockRolesCard({
	holders,
}: {
	holders: Holders["holders"];
}) {
	const { propose, timelockAccess } = useConsole();
	const executorsOpen = timelockAccess.config?.executorsOpen ?? false;
	const [role, setRole] = useState<TimelockRoleName>("PROPOSER_ROLE");
	const account = useAddressInput();
	const grantee = account.value;
	return (
		<SectionCard
			title="The timelock's own roles"
			subtitle="Who may propose, cancel and execute. Changing them is a timelock operation, executed by the timelock itself."
		>
			<Stack gap="4">
				{TIMELOCK_ROLE_NAMES.map((name) => (
					<Stack key={name} gap="1">
						<HStack gap="2">
							<Text fontSize="sm" fontFamily="mono" fontWeight="medium">
								{name}
							</Text>
							<QueuedMarker keys={queuedKeys.timelockRole(name)} />
						</HStack>
						{name === "EXECUTOR_ROLE" && executorsOpen ? (
							<Text fontSize="xs" color="fg.muted">
								anyone (open): the zero address holds it
							</Text>
						) : holders?.[name].length ? (
							holders[name].map((holder) => (
								<HStack key={holder} gap="2" flexWrap="wrap">
									<AddressLabel address={holder} label={name} />
									<Button
										size="xs"
										variant="ghost"
										colorPalette="timelock"
										onClick={() =>
											propose?.({
												kind: "revokeTimelockRole",
												role: name,
												account: holder,
											})
										}
									>
										<LuClock /> Propose revoke
									</Button>
									{holders[name].length === 1 && (
										<Text fontSize="xs" color="orange.fg" flexBasis="100%">
											The only holder found: revoking it leaves nobody able to{" "}
											{TIMELOCK_ROLE_DOES[name]}, unless another address the
											console does not check holds it.
										</Text>
									)}
								</HStack>
							))
						) : (
							<Text fontSize="xs" color="fg.muted">
								{holders ? "none of the addresses checked" : "checking…"}
							</Text>
						)}
					</Stack>
				))}
				<Stack gap="2" borderTopWidth="1px" pt="3">
					<NativeSelect.Root size="sm" width="auto" maxW="xs">
						<NativeSelect.Field
							aria-label="Timelock role"
							value={role}
							onChange={(event) =>
								setRole(event.currentTarget.value as TimelockRoleName)
							}
						>
							{TIMELOCK_ROLE_NAMES.map((name) => (
								<option key={name} value={name}>
									{name}
								</option>
							))}
						</NativeSelect.Field>
						<NativeSelect.Indicator />
					</NativeSelect.Root>
					<AddressInput input={account} label="Grant to" />
					<Box>
						<Button
							size="sm"
							variant="outline"
							colorPalette="timelock"
							disabled={
								!grantee ||
								(holders?.[role] ?? []).some(
									(holder) => grantee && isAddressEqual(holder, grantee),
								)
							}
							onClick={() =>
								grantee &&
								propose?.({ kind: "grantTimelockRole", role, account: grantee })
							}
						>
							<LuClock /> Propose grant
						</Button>
					</Box>
				</Stack>
			</Stack>
		</SectionCard>
	);
}
