import { Alert, Button, HStack, Stack, Text } from "@chakra-ui/react";
import { useState } from "react";
import { notifySuccess } from "../../components/ui";
import { describeError } from "../../lib/format";
import type {
	ApiResult,
	SponsorshipSignerSwitched,
	SponsorshipSignerView,
} from "../../lib/platform-api";
import {
	type CheckedSigner,
	type SwitchOutcome,
	switchConfirmation,
	switchOutcome,
	switchUnanswered,
	type UnknownSwitchOutcome,
} from "../../lib/sponsorship-signer";
import { ActionDialog, usePlatformAction } from "../LifecycleDialogs";
import { log } from "./log";

export function ConfirmSwitchDialog({
	view,
	checked,
	onClose,
	onOutcome,
	onRefresh,
}: {
	view: SponsorshipSignerView;
	checked: CheckedSigner;
	onClose: () => void;
	onOutcome: (
		outcome: SwitchOutcome,
		switched?: SponsorshipSignerSwitched,
	) => void;
	onRefresh: () => void;
}) {
	const { act, busy, error } = usePlatformAction();
	// A switch that wallet-api may have stored: the dialog and the page both say to refresh first.
	const [unknown, setUnknown] = useState<UnknownSwitchOutcome>();

	const confirm = async () => {
		log("switching", { version: view.version, input: checked.input });
		setUnknown(undefined);
		let result: ApiResult<SponsorshipSignerSwitched> | undefined;
		try {
			result = await act((api) =>
				api.switchSponsorshipSigner(view.version, checked.input),
			);
		} catch (cause) {
			// act() rethrows a network or decoding failure; the switch may still have committed
			console.error(
				"[paymaster-admin] sponsorship signer: switch failed",
				cause,
			);
			const outcome = switchUnanswered(describeError(cause));
			setUnknown(outcome);
			return onOutcome(outcome);
		}
		const outcome = switchOutcome(result);
		if (!outcome.switched) {
			console.error(
				`[paymaster-admin] sponsorship signer: ${outcome.title}`,
				result && !result.ok ? result.error : outcome.message,
			);
			if (outcome.unknown) setUnknown(outcome);
			return onOutcome(outcome);
		}
		log("switched", result?.ok ? result.value : undefined);
		notifySuccess(outcome.title, outcome.description);
		onOutcome(outcome, result?.ok ? result.value : undefined);
	};

	return (
		<ActionDialog
			open
			onClose={onClose}
			title="Switch the sponsorship signer"
			confirmLabel="Switch"
			busy={busy}
			error={error}
			onConfirm={() => void confirm()}
		>
			<Stack gap="3">
				<Text fontSize="sm" overflowWrap="anywhere">
					{switchConfirmation(view, checked.check)}
				</Text>
				<Text fontSize="sm" color="fg.muted">
					Keep the current address on each paymaster until the previous signer
					is removable: operations it signed may still be in progress.
				</Text>
				{unknown && (
					<Alert.Root status="warning" size="sm">
						<Alert.Indicator />
						<Alert.Content>
							<Alert.Title>{unknown.title}</Alert.Title>
							<Alert.Description overflowWrap="anywhere">
								{/* With an answer, the dialog already shows wallet-api's message above. */}
								{error ? unknown.hint : `${unknown.message} ${unknown.hint}`}
							</Alert.Description>
						</Alert.Content>
						<Button
							size="xs"
							variant="outline"
							alignSelf="center"
							onClick={() => {
								onClose();
								onRefresh();
							}}
						>
							Refresh
						</Button>
					</Alert.Root>
				)}
				{error?.error === "version-mismatch" && (
					<HStack>
						<Text fontSize="sm" color="red.fg">
							Refresh to read the current signer, then check the key again.
						</Text>
						<Button
							size="xs"
							variant="outline"
							onClick={() => {
								onClose();
								onRefresh();
							}}
						>
							Refresh
						</Button>
					</HStack>
				)}
			</Stack>
		</ActionDialog>
	);
}
