import {
	Button,
	HStack,
	IconButton,
	Input,
	SegmentGroup,
	Stack,
	Text,
} from "@chakra-ui/react";
import { useCallback, useEffect, useRef, useState } from "react";
import { LuFuel, LuPlus, LuRefreshCw, LuSend, LuTrash2 } from "react-icons/lu";
import {
	encodeFunctionData,
	getAddress,
	isAddress,
	isHex,
	parseEther,
	parseUnits,
	toHex,
} from "viem";
import { type BatchCall, submitCalls } from "../lib/batch";
import { erc20Abi, testErc20Abi } from "../lib/erc20";
import { type Address, formatEth, type Hex } from "../lib/format";
import type { Payer } from "../lib/receipt";
import { submitTransaction, waitForReceipt } from "../lib/run";
import { useDemo, useSectionEntries, useSettledCount } from "../state/store";
import {
	ActionPicker,
	Mono,
	Outcomes,
	SectionCard,
	StatusText,
} from "./primitives";
import { ClipboardIconButton, ClipboardRoot } from "./ui/clipboard";
import { Field } from "./ui/field";

type Preset =
	| "self"
	| "value"
	| "unlisted"
	| "custom"
	| "batch"
	| "batch-unlisted";

const PRESETS: Array<{ value: Preset; label: string }> = [
	{ value: "self", label: "Send 0 ETH to self" },
	{ value: "value", label: "Send value to an address" },
	{ value: "unlisted", label: "Call an unlisted contract (refusal expected)" },
	{ value: "custom", label: "Arbitrary target + calldata" },
	{ value: "batch", label: "Batch: several calls, one approval" },
	{
		value: "batch-unlisted",
		label: "Batch with an unlisted contract (refusal expected)",
	},
];

const isBatch = (preset: Preset) =>
	preset === "batch" || preset === "batch-unlisted";

/** One editable row of the batch: the inputs as typed, checked only when the batch is sent. */
type CallRow = { key: number; to: string; value: string; data: string };
let nextRowKey = 0;
const row = (to = "", value = "0", data = ""): CallRow => ({
	key: nextRowKey++,
	to,
	value,
	data,
});

function presetLabel(preset: Preset): string {
	const option = PRESETS.find((candidate) => candidate.value === preset);
	if (!option) throw new Error(`unknown preset: ${preset}`);
	return option.label;
}

/** A contract no tenant allow-lists, called with a valid-looking selector: reaches the paymaster's allowlist rule and is refused by it. */
const UNLISTED: Address = "0x000000000000000000000000000000000000dEaD";
const TRANSFER_SELECTOR: Hex = "0xa9059cbb";

/**
 * R12/D5: the user declares the expected payer; the receipt says who paid; a disagreement stays flagged.
 * R7: refusal and insufficient balance are first-class outcomes, not omissions.
 */
export function TransactionsCard() {
	const { state, registry, selected, account, run, isChainDisabled } =
		useDemo();
	const entries = useSectionEntries("transactions");
	const [preset, setPreset] = useState<Preset>("self");
	const [payer, setPayer] = useState<Payer>("sponsored");
	const [to, setTo] = useState("");
	const [value, setValue] = useState("0");
	const [data, setData] = useState("");
	const [busy, setBusy] = useState(false);
	const [calls, setCalls] = useState<CallRow[]>([]);
	const [filling, setFilling] = useState(false);
	/** The selection (variant, chain, account) the rows were last filled for; Send waits until it is the current one. */
	const [filledFor, setFilledFor] = useState<string>();
	/** Bumped by every fill: a fill that is no longer the latest leaves the rows and the spinner alone. */
	const fillGeneration = useRef(0);
	const defaultToken = selected.config.defaultToken;
	const selectionKey = `${preset}:${selected.chainId}:${account ?? ""}`;

	/**
	 * The batch's starting point: mint 100 demo tokens to this account, then transfer 1 of them to it.
	 * The token is the chain's default (Giano's test ERC-20, which every tenant sponsors); the second
	 * call spends what the first one mints, so it only succeeds because both run in one operation.
	 * The unlisted variant adds a call to a contract no tenant allow-lists, so the whole batch is refused.
	 */
	const fillBatch = useCallback(
		async (withUnlisted: boolean) => {
			// A newer fill (another chain, account or variant, or Reset) supersedes any fill still in flight.
			const generation = ++fillGeneration.current;
			const isCurrent = () => generation === fillGeneration.current;
			if (!account) {
				setFilling(false);
				return;
			}
			const filledKey = `${withUnlisted ? "batch-unlisted" : "batch"}:${selected.chainId}:${account}`;
			const extra = withUnlisted ? [row(UNLISTED, "0", TRANSFER_SELECTOR)] : [];
			const entry = registry.get(selected.chainId);
			if (!defaultToken || !entry) {
				setCalls([row(account), ...extra]);
				setFilledFor(filledKey);
				setFilling(false);
				return;
			}
			setFilling(true);
			try {
				const decimals = await entry.publicClient
					.readContract({
						address: defaultToken,
						abi: erc20Abi,
						functionName: "decimals",
					})
					.catch(() => 18);
				if (!isCurrent()) return;
				setCalls([
					row(
						defaultToken,
						"0",
						encodeFunctionData({
							abi: testErc20Abi,
							functionName: "mint",
							args: [parseUnits("100", decimals)],
						}),
					),
					row(
						defaultToken,
						"0",
						encodeFunctionData({
							abi: testErc20Abi,
							functionName: "transfer",
							args: [account, parseUnits("1", decimals)],
						}),
					),
					...extra,
				]);
				setFilledFor(filledKey);
			} finally {
				if (isCurrent()) setFilling(false);
			}
		},
		[account, defaultToken, registry, selected.chainId],
	);
	// A chain switch or a reconnect may change the token and the account: start the batch over.
	useEffect(() => {
		if (isBatch(preset)) void fillBatch(preset === "batch-unlisted");
	}, [preset, fillBatch]);
	const updateRow = (key: number, patch: Partial<CallRow>) =>
		setCalls((rows) =>
			rows.map((candidate) =>
				candidate.key === key ? { ...candidate, ...patch } : candidate,
			),
		);

	useEffect(() => {
		if (preset === "self" && account) setTo(account);
		if (preset === "unlisted") {
			setTo(UNLISTED);
			setData(TRANSFER_SELECTOR);
			setValue("0");
		}
	}, [preset, account]);

	/** The rows on screen were filled for another chain, account or variant, or their fill has not finished. */
	const batchPending =
		isBatch(preset) && (filling || filledFor !== selectionKey);
	const disabled =
		!account || busy || batchPending || isChainDisabled(selected.chainId);
	const receiptsAtRisk = state.preflight?.receiptsAtRisk ?? false;

	/** Every call checked before the wallet is asked: one bad row refuses the whole batch here. */
	const sendBatch = async () => {
		if (!account || batchPending) return;
		const parsed: BatchCall[] = [];
		const problems: string[] = [];
		calls.forEach((call, index) => {
			const n = index + 1;
			if (!isAddress(call.to)) {
				problems.push(`call ${n}: "${call.to}" is not a valid address`);
				return;
			}
			if (call.data && !isHex(call.data)) {
				problems.push(`call ${n}: calldata "${call.data}" is not hex`);
				return;
			}
			try {
				parsed.push({
					to: getAddress(call.to),
					value: toHex(parseEther(call.value || "0")),
					...(call.data ? { data: call.data as Hex } : {}),
				});
			} catch {
				problems.push(`call ${n}: "${call.value}" is not a valid ETH amount`);
			}
		});
		if (parsed.length === 0 && problems.length === 0)
			problems.push("the batch has no calls");
		if (problems.length > 0) {
			await run(
				{
					section: "transactions",
					label: "Batch (invalid calls)",
					method: "wallet_sendCalls",
					params: [{ calls }],
					account,
					noBalances: true,
				},
				async () => {
					throw new Error(
						`${problems.join("; ")} — refused before reaching the wallet`,
					);
				},
			);
			return;
		}
		setBusy(true);
		try {
			await run(
				{
					section: "transactions",
					label: `${presetLabel(preset)} (${parsed.length} call${parsed.length === 1 ? "" : "s"})`,
					method: "wallet_sendCalls",
					params: [{ calls: parsed }],
					account,
					declaredPayer: payer,
					expected: preset === "batch-unlisted",
					sponsoredSend: payer === "sponsored",
					token: defaultToken,
				},
				(api) => submitCalls(api, account, selected.chainId, parsed),
			);
		} finally {
			setBusy(false);
		}
	};

	const send = async () => {
		if (!account) return;
		if (isBatch(preset)) return sendBatch();
		if (!isAddress(to)) {
			await run(
				{
					section: "transactions",
					label: "Send (invalid address)",
					method: "eth_sendTransaction",
					params: [{ to }],
					account,
					noBalances: true,
				},
				async () => {
					throw new Error(
						`"${to}" is not a valid address — refused before reaching the wallet`,
					);
				},
			);
			return;
		}
		if (data && !isHex(data)) {
			await run(
				{
					section: "transactions",
					label: "Send (invalid calldata)",
					method: "eth_sendTransaction",
					params: [{ to, data }],
					account,
					noBalances: true,
				},
				async () => {
					throw new Error(
						`calldata "${data}" is not hex — refused before reaching the wallet`,
					);
				},
			);
			return;
		}
		let wei: bigint;
		try {
			wei = parseEther(value || "0");
		} catch (error) {
			await run(
				{
					section: "transactions",
					label: "Send (invalid amount)",
					method: "eth_sendTransaction",
					params: [{ to, value }],
					account,
					noBalances: true,
				},
				async () => {
					throw new Error(
						`"${value}" is not a valid ETH amount — refused before reaching the wallet: ${error instanceof Error ? error.message.split("\n")[0] : String(error)}`,
					);
				},
			);
			return;
		}
		const tx = {
			to: getAddress(to),
			value: toHex(wei),
			...(data ? { data: data as Hex } : {}),
		};
		setBusy(true);
		try {
			await run(
				{
					section: "transactions",
					label: presetLabel(preset),
					method: "eth_sendTransaction",
					params: [tx],
					account,
					declaredPayer: payer,
					expected: preset === "unlisted",
					sponsoredSend: payer === "sponsored",
				},
				(api) => submitTransaction(api, tx),
			);
		} finally {
			setBusy(false);
		}
	};

	const keepWaiting = (hash: string) =>
		run(
			{
				section: "transactions",
				label: "Keep waiting for receipt",
				method: "waitForUserOperationReceipt",
				params: [hash],
				account,
				declaredPayer: payer,
			},
			(api) => waitForReceipt(api, hash),
		);
	const timedOutHash = entries.find(
		(entry) => entry.status === "timed-out" && entry.userOpHash,
	)?.userOpHash;

	return (
		<SectionCard
			id="transactions"
			title="Send"
			description="Send value or call a contract. Declare who you expect to pay for gas; the receipt says who did, and a disagreement stays flagged on the entry."
			sdk={[
				[
					"eth_sendTransaction",
					"the wallet builds, sponsors (or not), signs with the passkey and submits a user operation; returns its hash",
				],
				[
					"waitForUserOperationReceipt",
					"polls the wallet origin's public receipt endpoint; the receipt carries the paymaster that paid",
				],
				[
					"wallet_sendCalls",
					"EIP-5792: the wallet shows every call on one screen, asks for the passkey once and sends them as one user operation, so all run or none does; returns the batch id (the user operation's hash)",
				],
				[
					"wallet_getCapabilities / wallet_getCallsStatus",
					"answered by the connector without a popup: whether atomic batches are supported, then the batch's status (100 pending, 200 success, 500 reverted) until it is final",
				],
				[
					"publicClient.getBalance",
					"native balance before and after, read dApp-side",
				],
			]}
		>
			<HStack gap="4" align="flex-end" flexWrap="wrap">
				<Field label="Action">
					<ActionPicker
						label="Action"
						value={preset}
						options={PRESETS}
						onChange={setPreset}
					/>
				</Field>
				<Field
					label="Gas payer"
					helperText={
						payer === "sponsored"
							? "The wallet's paymaster covers the fee; the receipt carries a paymaster address."
							: "Needs native balance on this chain; refusals and AA21 errors are recorded in full."
					}
				>
					<SegmentGroup.Root
						size="sm"
						value={payer}
						onValueChange={(details) =>
							details.value && setPayer(details.value as Payer)
						}
						data-testid="payer"
					>
						<SegmentGroup.Indicator />
						<SegmentGroup.Items
							items={[
								{ value: "sponsored", label: "Sponsored by the app" },
								{ value: "self-paid", label: "Paid by this account" },
							]}
						/>
					</SegmentGroup.Root>
				</Field>
			</HStack>

			{(preset === "value" || preset === "custom") && (
				<HStack gap="3" align="flex-start" flexWrap="wrap">
					<Field label="To" flex="2" minW="64">
						<Input
							fontFamily="mono"
							value={to}
							placeholder="0x…"
							onChange={(event) => setTo(event.target.value)}
						/>
					</Field>
					<Field label="Value (ETH)" w="32">
						<Input
							fontFamily="mono"
							value={value}
							onChange={(event) => setValue(event.target.value)}
						/>
					</Field>
					{preset === "custom" && (
						<Field label="Calldata (hex)" flex="1" minW="48">
							<Input
								fontFamily="mono"
								value={data}
								placeholder="0x"
								onChange={(event) => setData(event.target.value)}
							/>
						</Field>
					)}
				</HStack>
			)}
			{preset === "self" && (
				<Text fontSize="sm" color="fg.muted">
					Sends 0 ETH to your own account: the simplest possible operation,
					sponsored as wallet management by the platform.
				</Text>
			)}
			{preset === "unlisted" && (
				<Text fontSize="sm" color="fg.muted">
					Calls a contract no tenant allow-lists. The wallet refuses sponsorship
					before asking for your passkey; closing the popup returns 4001 here.
				</Text>
			)}
			{isBatch(preset) && (
				<Stack gap="3" data-testid="batch-calls">
					<Text fontSize="sm" color="fg.muted">
						{preset === "batch"
							? "Mints 100 demo tokens, then transfers 1 of them to yourself: the transfer spends what the mint creates, so it only works because both calls run in one operation."
							: "The last call targets a contract no tenant allow-lists. The batch is one user operation, so the whole batch is refused sponsorship; closing the popup returns 4001 here."}{" "}
						Edit, add or remove calls; the wallet reviews them on one screen and
						asks for your passkey once.
					</Text>
					{calls.map((call, index) => (
						<HStack
							key={call.key}
							gap="3"
							align="flex-end"
							flexWrap="wrap"
							data-testid="batch-call"
						>
							<Field label={`Call ${index + 1}: to`} flex="2" minW="64">
								<Input
									fontFamily="mono"
									value={call.to}
									placeholder="0x…"
									onChange={(event) =>
										updateRow(call.key, { to: event.target.value })
									}
								/>
							</Field>
							<Field label="Value (ETH)" w="28">
								<Input
									fontFamily="mono"
									value={call.value}
									onChange={(event) =>
										updateRow(call.key, { value: event.target.value })
									}
								/>
							</Field>
							<Field label="Calldata (hex)" flex="2" minW="48">
								<Input
									fontFamily="mono"
									value={call.data}
									placeholder="0x"
									onChange={(event) =>
										updateRow(call.key, { data: event.target.value })
									}
								/>
							</Field>
							<IconButton
								aria-label={`Remove call ${index + 1}`}
								variant="ghost"
								colorPalette="gray"
								onClick={() =>
									setCalls((rows) =>
										rows.filter((candidate) => candidate.key !== call.key),
									)
								}
							>
								<LuTrash2 />
							</IconButton>
						</HStack>
					))}
					<HStack gap="2">
						<Button
							size="sm"
							variant="outline"
							onClick={() => setCalls((rows) => [...rows, row(account ?? "")])}
						>
							<LuPlus /> Add call
						</Button>
						<Button
							size="sm"
							variant="ghost"
							colorPalette="gray"
							loading={filling}
							onClick={() => void fillBatch(preset === "batch-unlisted")}
						>
							<LuRefreshCw /> Reset calls
						</Button>
						{!defaultToken && (
							<StatusText tone="orange">
								This chain has no demo token: the batch starts with one empty
								call to yourself.
							</StatusText>
						)}
					</HStack>
				</Stack>
			)}

			<HStack gap="4" flexWrap="wrap">
				<Button
					colorPalette="brand"
					onClick={() => void send()}
					disabled={disabled}
					loading={busy}
					loadingText="Awaiting wallet…"
					data-testid="send"
				>
					<LuSend /> Send
				</Button>
				<BalanceAndFunding />
			</HStack>

			{receiptsAtRisk && (
				<StatusText tone="orange">
					The wallet origin did not answer this origin&apos;s fetch (preflight):
					a send may succeed but its receipt will not be readable from here.
				</StatusText>
			)}
			{timedOutHash && (
				<HStack gap="3">
					<StatusText tone="orange">
						A receipt did not arrive within the connector&apos;s deadline.
					</StatusText>
					<Button
						size="xs"
						variant="outline"
						onClick={() => void keepWaiting(timedOutHash)}
					>
						<LuRefreshCw /> Keep waiting for {timedOutHash.slice(0, 10)}…
					</Button>
				</HStack>
			)}

			<Outcomes entries={entries} />
		</SectionCard>
	);
}

/** Native balance with refresh, and the devnet funding affordance that hides itself when the node refuses. */
export function BalanceAndFunding() {
	const { registry, selected, account, run } = useDemo();
	const settled = useSettledCount();
	const [balance, setBalance] = useState<bigint | undefined>();
	const [faucet, setFaucet] = useState<"unknown" | "available" | "unavailable">(
		"unknown",
	);
	const entry = registry.get(selected.chainId);

	const refresh = useCallback(async () => {
		if (!entry || !account) return setBalance(undefined);
		setBalance(
			await entry.publicClient
				.getBalance({ address: account })
				.catch(() => undefined),
		);
	}, [entry, account]);
	// biome-ignore lint/correctness/useExhaustiveDependencies: `settled` is a trigger: balances are re-read after every operation settles
	useEffect(() => {
		void refresh();
	}, [refresh, settled]);
	// biome-ignore lint/correctness/useExhaustiveDependencies: `selected.chainId` is a trigger: a chain switch resets the faucet state
	useEffect(() => {
		setFaucet("unknown");
	}, [selected.chainId]);

	const fund = () =>
		run(
			{
				section: "transactions",
				label: "Fund from devnet",
				method: "anvil_setBalance",
				params: [account, "0x8ac7230489e80000"],
				account,
				noBalances: false,
			},
			async (api) => {
				try {
					// A development-node method: on anything but a devnet it does not exist, and the control hides.
					const result = await api.entry.publicClient.request({
						method: "anvil_setBalance",
						params: [account, "0x8ac7230489e80000"],
					} as never);
					setFaucet("available");
					return result ?? "balance set to 10 ETH";
				} catch (error) {
					setFaucet("unavailable");
					throw error;
				}
			},
		);

	if (!account) return null;
	return (
		<HStack gap="2" flexWrap="wrap">
			<Text fontSize="sm" color="fg.muted">
				Balance on {selected.config.name}
			</Text>
			<Mono size="sm">{formatEth(balance)}</Mono>
			<Button
				size="xs"
				variant="ghost"
				colorPalette="gray"
				onClick={() => void refresh()}
				aria-label="Refresh balance"
			>
				<LuRefreshCw />
			</Button>
			{faucet !== "unavailable" ? (
				<Button
					size="sm"
					variant="ghost"
					colorPalette="gray"
					onClick={() => void fund()}
				>
					<LuFuel /> Fund from devnet
				</Button>
			) : (
				<HStack gap="1">
					<Text fontSize="xs" color="fg.muted">
						Fund this address from a faucet for {selected.config.name}:
					</Text>
					<Mono muted>{account}</Mono>
					<ClipboardRoot value={account}>
						<ClipboardIconButton
							aria-label="Copy address"
							variant="ghost"
							size="2xs"
						/>
					</ClipboardRoot>
				</HStack>
			)}
		</HStack>
	);
}
