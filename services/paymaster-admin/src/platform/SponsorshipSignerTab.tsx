import {
	Alert,
	Badge,
	Button,
	Field,
	HStack,
	Input,
	NativeSelect,
	Stack,
	Table,
	Text,
} from "@chakra-ui/react";
import { type ReactNode, useCallback, useEffect, useState } from "react";
import { LuRefreshCw } from "react-icons/lu";
import { notifySuccess, SectionCard } from "../components/ui";
import type {
	ApiResult,
	SponsorshipSignerChain,
	SponsorshipSignerCheck,
	SponsorshipSignerHistoryEntry,
	SponsorshipSignerSwitched,
	SponsorshipSignerView,
} from "../lib/platform-api";
import { usePlatform } from "../lib/platform-session";
import { Link, TAB_PATHS } from "../lib/router";
import {
	type CheckedSigner,
	describeSnapshot,
	KMS_KEY_ARN_FORMAT,
	previousSignerNote,
	registrationLabel,
	type SignerForm,
	SignerReads,
	type SwitchOutcome,
	sameInput,
	signerFormInput,
	signerStatus,
	switchBlocker,
	switchConfirmation,
	switchOutcome,
	switchUnanswered,
	type UnknownSwitchOutcome,
	unregisteredChains,
} from "../lib/sponsorship-signer";
import { ActionDialog, usePlatformAction } from "./LifecycleDialogs";
import { actorLabel } from "./shared";

const log = (message: string, data?: unknown) =>
	console.log(`[paymaster-admin] sponsorship signer: ${message}`, data ?? "");

const failure = (cause: unknown) =>
	cause instanceof Error ? cause.message : String(cause);

/**
 * The sponsorship signer (openspec hsm-signing-keys, design D6): the key wallet-api signs each
 * sponsorship with. The stored signer comes first, then the environment's; a platform admin checks a
 * key here and switches to it. wallet-api checks the key and each paymaster again before it stores it.
 */
export function SponsorshipSignerTab() {
	const { run } = usePlatform();
	const [view, setView] = useState<SponsorshipSignerView>();
	const [loading, setLoading] = useState(false);
	const [loadError, setLoadError] = useState<string>();

	// A Refresh that started before a switch can answer after it: its older view must not replace the
	// switch's answer.
	const [reads] = useState(() => new SignerReads());

	const load = useCallback(async () => {
		const ticket = reads.start();
		setLoading(true);
		try {
			const result = await run((api) => api.sponsorshipSigner());
			if (!result) return; // the session ended; the area is back on sign-in
			if (!reads.current(ticket)) return log("dropped a stale read");
			if (!result.ok) {
				console.error(
					"[paymaster-admin] sponsorship signer: could not read",
					result.error,
				);
				return setLoadError(result.error.message);
			}
			setLoadError(undefined);
			setView(result.value);
			log("read", result.value);
		} catch (cause) {
			if (!reads.current(ticket)) return log("dropped a stale read", cause);
			console.error(
				"[paymaster-admin] sponsorship signer: could not read",
				cause,
			);
			setLoadError(failure(cause));
		} finally {
			setLoading(false);
		}
	}, [run, reads]);

	useEffect(() => {
		void load();
	}, [load]);

	return (
		<Stack gap="4">
			<SectionCard
				title="Sponsorship signer"
				subtitle="The key wallet-api signs each sponsorship with. Its address must be a signer on every sponsoring chain's paymaster. A stored signer comes before the environment's."
				action={
					<Button
						size="sm"
						variant="ghost"
						onClick={() => void load()}
						loading={loading}
						aria-label="Refresh sponsorship signer"
					>
						<LuRefreshCw />
					</Button>
				}
			>
				{loadError ? (
					<Alert.Root status="error" size="sm">
						<Alert.Indicator />
						<Alert.Content>
							<Alert.Title>Could not read the sponsorship signer</Alert.Title>
							<Alert.Description overflowWrap="anywhere">
								{loadError}
							</Alert.Description>
						</Alert.Content>
					</Alert.Root>
				) : view ? (
					<ActiveSigner view={view} />
				) : (
					<Text color="fg.muted">Reading…</Text>
				)}
			</SectionCard>
			{view && view.chains.length > 0 && (
				<SectionCard
					title="Paymasters"
					subtitle="Whether the active address is a signer on each sponsoring chain's paymaster. A signer admin adds or removes signers in the Paymaster tab."
				>
					<ChainsTable chains={view.chains} />
					<PaymasterLink />
				</SectionCard>
			)}
			{view?.previous && <PreviousSigner previous={view.previous} />}
			{view && (
				<SwitchCard
					view={view}
					onSwitched={(next) => {
						reads.switched();
						setLoadError(undefined);
						setView(next);
					}}
					onRefresh={() => void load()}
				/>
			)}
			{view && (
				<SectionCard title="History" subtitle="Every switch, newest first.">
					{/* A new version mounts a new history, so a read started before the switch can
					    neither replace nor extend the new one. */}
					<SignerHistory key={view.version} />
				</SectionCard>
			)}
		</Stack>
	);
}

function ActiveSigner({ view }: { view: SponsorshipSignerView }) {
	const status = signerStatus(view);
	const { signer } = view;
	return (
		<Stack gap="3" data-testid="sponsorship-signer-active">
			{"title" in status ? (
				<Alert.Root status="warning" size="sm">
					<Alert.Indicator />
					<Alert.Content>
						<Alert.Title>{status.title}</Alert.Title>
						<Alert.Description>{status.text}</Alert.Description>
					</Alert.Content>
				</Alert.Root>
			) : (
				<Text fontSize="sm" color="fg.muted">
					{status.text}
				</Text>
			)}
			{signer && (
				<Table.ScrollArea borderWidth="1px" rounded="md">
					<Table.Root size="sm">
						<Table.Body>
							<Row label="Kind">
								{signer.kind === "hsm" ? "KMS key" : "Local key"}
							</Row>
							{signer.keyRef && (
								<Row label="Key ARN" mono>
									{signer.keyRef}
								</Row>
							)}
							<Row label="Address" mono>
								{signer.address.toLowerCase()}
							</Row>
							<Row label="Health">
								<Badge
									size="sm"
									variant="subtle"
									colorPalette={view.health === "ok" ? "green" : "red"}
								>
									{view.health === "ok"
										? "Signs"
										: "Unavailable: sponsorship requests are refused"}
								</Badge>
							</Row>
							<Row label="Changed">
								{signer.source === "environment"
									? "Set by the environment"
									: `${actorLabel(signer.updatedBy ?? "")} · ${
											signer.updatedAt
												? new Date(signer.updatedAt).toLocaleString()
												: ""
										}`}
							</Row>
						</Table.Body>
					</Table.Root>
				</Table.ScrollArea>
			)}
		</Stack>
	);
}

function Row({
	label,
	mono,
	children,
}: {
	label: string;
	mono?: boolean;
	children: ReactNode;
}) {
	return (
		<Table.Row>
			<Table.Cell width="10rem" color="fg.muted">
				{label}
			</Table.Cell>
			<Table.Cell
				fontFamily={mono ? "mono" : undefined}
				fontSize={mono ? "xs" : undefined}
				overflowWrap="anywhere"
			>
				{children}
			</Table.Cell>
		</Table.Row>
	);
}

function ChainsTable({ chains }: { chains: SponsorshipSignerChain[] }) {
	return (
		<Table.ScrollArea borderWidth="1px" rounded="md">
			<Table.Root size="sm">
				<Table.Header>
					<Table.Row>
						<Table.ColumnHeader>Chain</Table.ColumnHeader>
						<Table.ColumnHeader>Paymaster</Table.ColumnHeader>
						<Table.ColumnHeader>Registration</Table.ColumnHeader>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{chains.map((chain) => (
						<Table.Row key={chain.chainId}>
							<Table.Cell>
								{chain.name} ({chain.chainId})
							</Table.Cell>
							<Table.Cell
								fontFamily="mono"
								fontSize="xs"
								overflowWrap="anywhere"
							>
								{chain.paymaster}
							</Table.Cell>
							<Table.Cell>
								<Badge
									size="sm"
									variant="subtle"
									colorPalette={
										chain.registered === true
											? "green"
											: chain.registered === false
												? "red"
												: "orange"
									}
								>
									{registrationLabel(chain.registered)}
								</Badge>
							</Table.Cell>
						</Table.Row>
					))}
				</Table.Body>
			</Table.Root>
		</Table.ScrollArea>
	);
}

function PaymasterLink() {
	return (
		<Link
			to={TAB_PATHS.paymaster}
			fontSize="sm"
			color="brand.fg"
			fontWeight="medium"
		>
			Open the Paymaster tab to add or remove a signer
		</Link>
	);
}

function PreviousSigner({
	previous,
}: {
	previous: NonNullable<SponsorshipSignerView["previous"]>;
}) {
	const note = previousSignerNote(previous, new Date());
	return (
		<SectionCard
			title="Previous signer"
			subtitle={`Replaced at ${new Date(previous.switchedAt).toLocaleString()}. Removable after ${new Date(previous.removableAfter).toLocaleString()}.`}
		>
			<Stack gap="3">
				<Text fontFamily="mono" fontSize="xs" overflowWrap="anywhere">
					{describeSnapshot(previous)}
				</Text>
				<Alert.Root status={note.removable ? "info" : "warning"} size="sm">
					<Alert.Indicator />
					<Alert.Content>
						<Alert.Title>
							{note.removable
								? "The previous signer can be removed"
								: "Do not remove the previous signer yet"}
						</Alert.Title>
						<Alert.Description overflowWrap="anywhere">
							{note.text}
						</Alert.Description>
					</Alert.Content>
				</Alert.Root>
			</Stack>
		</SectionCard>
	);
}

function SwitchCard({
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
			setCheckError(failure(cause));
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

function ConfirmSwitchDialog({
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
			const outcome = switchUnanswered(failure(cause));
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

/**
 * The switches, newest first. The tab keys it by the signer's version: a switch mounts a new one, which
 * reads the history again, and the answers to the old one's reads go nowhere.
 */
function SignerHistory() {
	const { run } = usePlatform();
	const [entries, setEntries] = useState<SponsorshipSignerHistoryEntry[]>();
	const [next, setNext] = useState<string | null>(null);
	const [loadingMore, setLoadingMore] = useState(false);
	const [error, setError] = useState<string>();

	const read = useCallback(
		async (before?: string) => {
			let result:
				| ApiResult<{
						entries: SponsorshipSignerHistoryEntry[];
						next: string | null;
				  }>
				| undefined;
			try {
				result = await run((api) => api.sponsorshipSignerHistory(before));
			} catch (cause) {
				// run() rethrows a network or decoding failure: show it, never leave "Reading…"
				console.error(
					"[paymaster-admin] sponsorship signer: could not read the history",
					cause,
				);
				return setError(failure(cause));
			}
			if (!result) return;
			if (!result.ok) {
				console.error(
					"[paymaster-admin] sponsorship signer: could not read the history",
					result.error,
				);
				return setError(result.error.message);
			}
			setError(undefined);
			setEntries((current) =>
				before
					? [...(current ?? []), ...result.value.entries]
					: result.value.entries,
			);
			setNext(result.value.next);
			log("history read", { before, count: result.value.entries.length });
		},
		[run],
	);

	useEffect(() => {
		void read();
	}, [read]);

	const loadMore = async () => {
		if (!next) return;
		setLoadingMore(true);
		try {
			await read(next);
		} finally {
			setLoadingMore(false);
		}
	};
	const failed = error && (
		<Text fontSize="sm" color="red.fg">
			Could not read the history: {error}
		</Text>
	);
	if (!entries)
		return failed || <Text color="fg.muted">Reading the history…</Text>;
	return (
		<Stack gap="2">
			{entries.length === 0 && (
				<Text color="fg.muted" fontSize="sm">
					No switch yet.
				</Text>
			)}
			{entries.map((entry) => (
				<Stack key={entry.id} gap="0" fontSize="xs">
					<Text>
						<b>Switched</b> by {actorLabel(entry.actor)} ·{" "}
						{new Date(entry.createdAt).toLocaleString()}
					</Text>
					<Text fontFamily="mono" color="fg.muted" overflowWrap="anywhere">
						{describeSnapshot(entry.before)} → {describeSnapshot(entry.after)}
					</Text>
				</Stack>
			))}
			{next && (
				<Button
					size="xs"
					variant="ghost"
					alignSelf="start"
					loading={loadingMore}
					onClick={() => void loadMore()}
				>
					Load older entries
				</Button>
			)}
			{failed}
		</Stack>
	);
}
