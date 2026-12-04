import { Button, HStack, Input, Stack, Text } from "@chakra-ui/react";
import { useEffect, useState } from "react";
import { LuUserPlus } from "react-icons/lu";
import { redactInviteUrl } from "../lib/invites";
import { useDemo, useSectionEntries } from "../state/store";
import { HexWithCopy, KeyValues, Outcomes, SectionCard } from "./primitives";
import { Field } from "./ui/field";

type Invite = { inviteUrl: string; expiresAt: string };

/**
 * Member invites (security level 1, openspec member-invites): the signed-in admin invites a member
 * from the application. The application gives a display-only label and gets back the link to
 * deliver, for example by email. It learns nothing else: not the owners, and not whether the member
 * is later approved. Off for a tenant until a platform admin turns it on.
 */
export function InviteMemberCard() {
	const { selected, account, run, isChainDisabled } = useDemo();
	const entries = useSectionEntries("invites");
	const [label, setLabel] = useState("Maria (maria@example.com)");
	const [busy, setBusy] = useState(false);
	const [invite, setInvite] = useState<Invite | null>(null);

	// The link belongs to the admin who created it: drop it when the account or the chain changes.
	// biome-ignore lint/correctness/useExhaustiveDependencies: the dependencies are the trigger, not inputs
	useEffect(() => {
		setInvite(null);
	}, [account, selected.chainId]);

	const send = async () => {
		setBusy(true);
		setInvite(null);
		try {
			const outcome = await run(
				{
					section: "invites",
					label: "Invite a member",
					method: "giano_inviteMember",
					params: { label },
					account,
					noBalances: true,
				},
				async (api) => {
					const created = await api.provider.inviteMember({ label });
					// Set the ledger result first: runAction keeps a result the action has set, so the
					// stored entry holds the redacted link while the card still receives the full one.
					api.update({
						result: {
							inviteUrl: redactInviteUrl(created.inviteUrl),
							expiresAt: created.expiresAt,
						},
						note: `link expires ${new Date(created.expiresAt).toLocaleString()}`,
					});
					return created;
				},
			);
			if (outcome.result) setInvite(outcome.result);
		} finally {
			setBusy(false);
		}
	};

	return (
		<SectionCard
			id="invites"
			title="Invite a member"
			description="The signed-in admin invites a member, who sets up a passkey from the link at any time; the admin approves it later in wallet management. The application only delivers the link. Off until a Giano platform admin turns member invites on for the tenant."
			sdk={[
				[
					"provider.inviteMember({ label })",
					"asks the admin to confirm, then resolves with { inviteUrl, expiresAt } (giano_inviteMember); 4200 with data.reason invites-not-enabled when the tenant does not allow invites",
				],
			]}
		>
			<Stack gap="3">
				<Field
					label="Who the invite is for"
					helperText="Display only: the admin sees it on the consent and approval screens, and it becomes the passkey's name. 1 to 120 characters; the wallet refuses anything else with -32602, so an empty or longer label shows that refusal."
				>
					<Input
						value={label}
						onChange={(event) => setLabel(event.target.value)}
						data-testid="invite-label-input"
					/>
				</Field>
				<HStack gap="4" flexWrap="wrap">
					<Button
						colorPalette="brand"
						onClick={() => void send()}
						disabled={!account || busy || isChainDisabled(selected.chainId)}
						loading={busy}
						loadingText="Waiting for the admin…"
						data-testid="invite-member"
					>
						<LuUserPlus /> Invite a member
					</Button>
					{!account ? (
						<Text fontSize="sm" color="fg.muted">
							Connect first: only the signed-in admin can invite.
						</Text>
					) : null}
				</HStack>
				{invite ? (
					<Stack gap="2" data-testid="invite-result">
						<KeyValues
							items={[
								[
									"Invite link",
									<HexWithCopy key="url" value={invite.inviteUrl} />,
								],
								["Expires", new Date(invite.expiresAt).toLocaleString()],
							]}
						/>
						<Text fontSize="sm" color="fg.muted">
							Send this link to the member only, for example by email. The token
							in it is the only thing that identifies the invite: do not log it
							or pass it to analytics. The member opens it, creates a passkey,
							and waits for the admin's approval in Manage wallet.
						</Text>
					</Stack>
				) : null}
			</Stack>
			<Outcomes entries={entries} />
		</SectionCard>
	);
}
