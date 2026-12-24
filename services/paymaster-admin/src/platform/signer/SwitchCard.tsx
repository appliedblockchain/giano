import {
	Alert,
	Button,
	Field,
	HStack,
	Input,
	NativeSelect,
	Stack,
	Text,
} from "@chakra-ui/react";
import { useState } from "react";
import { SectionCard } from "../../components/ui";
import { describeError } from "../../lib/format";
import type {
	SponsorshipSignerCheck,
	SponsorshipSignerSwitched,
	SponsorshipSignerView,
} from "../../lib/platform-api";
import { usePlatform } from "../../lib/platform-session";
import {
	type CheckedSigner,
	KMS_KEY_ARN_FORMAT,
	type SignerForm,
	type SwitchOutcome,
	sameInput,
	signerFormInput,
	switchBlocker,
	unregisteredChains,
} from "../../lib/sponsorship-signer";
import { ChainsTable, PaymasterLink } from "./ChainsTable";
import { ConfirmSwitchDialog } from "./ConfirmSwitchDialog";
import { log } from "./log";

export function SwitchCard({
	view,
	onSwitched,
	onRefresh,
}: {
	view: SponsorshipSignerView;
	onSwitched: (view: SponsorshipSignerSwitched) => void;
	onRefresh: () => void;
}) {
	const { run } = usePlatform();
	const [form, setForm] = useState<SignerForm>({ kind: "hsm", keyRef: "" });
	const [checking, setChecking] = useState(false);
	const [checkError, setCheckError] = useState<string>();
	const [checked, setChecked] = useState<CheckedSigner>();
	const [confirming, setConfirming] = useState(false);
	const [outcome, setOutcome] = useState<SwitchOutcome & { at: string }>();

	const input = signerFormInput(form, view.local);
	const blocker = switchBlocker(view, input, checked);
	// A check counts only while the form still names the key it checked.
	const current =
		checked && input.ok && sameInput(checked.input, input.input)
			? checked
			: undefined;

	const check = async () => {
		if (!input.ok) return;
		const sent = input.input;
		log("checking", sent);
		setChecking(true);
		setCheckError(undefined);
		setChecked(undefined);
		try {
			const result = await run((api) => api.checkSponsorshipSigner(sent));
			if (!result) return; // the session ended
			if (!result.ok) {
				console.error(
					"[paymaster-admin] sponsorship signer: check refused",
					result.error,
				);
				return setCheckError(result.error.message);
			}
			log("checked", result.value);
			setChecked({ input: sent, check: result.value });
		} catch (cause) {
			console.error(
				"[paymaster-admin] sponsorship signer: check failed",
				cause,
			);
			setCheckError(describeError(cause));
		} finally {
			setChecking(false);
		}
	};

	return (
		<SectionCard
			title="Switch the signer"
			subtitle="Check a key first: wallet-api signs a probe with it and reads each paymaster. Switch stores it, with the version this page read."
		>
			<Stack gap="3">
				{outcome && <OutcomeNote outcome={outcome} />}
				{view.environmentChoosesSigner && (
					<Alert.Root status="info" size="sm">
						<Alert.Indicator />
						<Alert.Content>
							<Alert.Description>{blocker}</Alert.Description>
						</Alert.Content>
					</Alert.Root>
				)}
				<HStack align="end" gap="3" wrap="wrap">
					<Field.Root width="auto">
						<Field.Label fontSize="sm">Kind</Field.Label>
						<NativeSelect.Root size="sm" width="12rem">
							<NativeSelect.Field
								aria-label="Signer kind"
								value={form.kind}
								onChange={(event) => {
									// Read the value now: React clears currentTarget after the handler, and may run
									// the updater later (StrictMode runs it twice).
									const kind = event.currentTarget.value as SignerForm["kind"];
									setForm((current) => ({ ...current, kind }));
								}}
							>
								<option value="hsm">KMS key</option>
								<option value="local" disabled={!view.local.available}>
									{view.local.available
										? `Local key (${view.local.address?.toLowerCase() ?? ""})`
										: "Local key (none in wallet-api)"}
								</option>
							</NativeSelect.Field>
							<NativeSelect.Indicator />
						</NativeSelect.Root>
					</Field.Root>
					{form.kind === "hsm" && (
						<Field.Root flex="1" minWidth="20rem">
							<Field.Label fontSize="sm">Key ARN</Field.Label>
							<Input
								size="sm"
								fontFamily="mono"
								placeholder={KMS_KEY_ARN_FORMAT}
								value={form.keyRef}
								onChange={(event) =>
									setForm((current) => ({
										...current,
										keyRef: event.target.value,
									}))
								}
							/>
						</Field.Root>
					)}
					<Button
						size="sm"
						variant="outline"
						disabled={!input.ok}
						loading={checking}
						onClick={() => void check()}
					>
						Check
					</Button>
					<Button
						size="sm"
						colorPalette="brand"
						disabled={blocker !== undefined}
						onClick={() => setConfirming(true)}
					>
						Switch
					</Button>
				</HStack>
				{!input.ok && form.keyRef.trim() !== "" && (
					<Text fontSize="sm" color="red.fg">
						{input.problem}
					</Text>
				)}
				{checkError && (
					<Text fontSize="sm" color="red.fg" overflowWrap="anywhere">
						The check was refused: {checkError}
					</Text>
				)}
				{current && <CheckResult check={current.check} blocker={blocker} />}
			</Stack>
			{confirming && current && !blocker && (
				<ConfirmSwitchDialog
					view={view}
					checked={current}
					onClose={() => setConfirming(false)}
					onOutcome={(next, switched) => {
						setOutcome({ ...next, at: new Date().toLocaleTimeString() });
						if (switched) {
							setConfirming(false);
							setChecked(undefined);
							setForm({ kind: "hsm", keyRef: "" });
							onSwitched(switched);
						}
					}}
					onRefresh={onRefresh}
				/>
			)}
		</SectionCard>
	);
}

function CheckResult({
	check,
	blocker,
}: {
	check: SponsorshipSignerCheck;
	blocker: string | undefined;
}) {
	return (
		<Stack gap="2" data-testid="sponsorship-signer-check">
			<Text fontSize="sm">
				Address:{" "}
				<Text as="span" fontFamily="mono" fontSize="xs">
					{check.address?.toLowerCase() ?? "unknown"}
				</Text>{" "}
				·{" "}
				{check.probe.passed
					? "the key signed the probe"
					: `the key did not sign the probe: ${check.probe.message ?? "no address"}`}
			</Text>
			{check.chains.length > 0 && <ChainsTable chains={check.chains} />}
			{blocker && (
				<Text fontSize="sm" color="red.fg" overflowWrap="anywhere">
					{blocker}
				</Text>
			)}
			{check.kind === "hsm" && unregisteredChains(check.chains).length > 0 && (
				<PaymasterLink />
			)}
		</Stack>
	);
}

function OutcomeNote({ outcome }: { outcome: SwitchOutcome & { at: string } }) {
	return (
		<Alert.Root
			status={
				outcome.switched ? "success" : outcome.unknown ? "warning" : "error"
			}
			size="sm"
			data-testid="sponsorship-signer-outcome"
		>
			<Alert.Indicator />
			<Alert.Content>
				<Alert.Title>
					{outcome.title} ({outcome.at})
				</Alert.Title>
				<Alert.Description overflowWrap="anywhere">
					{outcome.switched
						? outcome.description
						: [outcome.message, outcome.hint].filter(Boolean).join(" ")}
				</Alert.Description>
			</Alert.Content>
		</Alert.Root>
	);
}
