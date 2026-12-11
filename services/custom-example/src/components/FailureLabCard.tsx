import { Button, SimpleGrid, Stack, Text } from "@chakra-ui/react";
import { useState } from "react";
import { LuFlaskConical } from "react-icons/lu";
import {
	invalidParams,
	originNotAllowed,
	popupBlocked as popupBlockedError,
	refusedThenClosed,
	selfPaidNoFunds,
	unsupportedChain,
	userRejected,
} from "../lib/expected-errors";
import type { Address, Hex } from "../lib/format";
import { submitTransaction } from "../lib/run";
import { useDemo, useSectionEntries } from "../state/store";
import { Outcomes, SectionCard } from "./primitives";

/**
 * R7: each control provokes one failure path on purpose and records the typed error — class, code,
 * message, data — with what it means and what to do about it.
 */
/** A contract no tenant allow-lists, and a valid-looking transfer selector: reaches the paymaster's allow-list rule and is refused by it. */
const UNLISTED: Address = "0x000000000000000000000000000000000000dEaD";
const TRANSFER_SELECTOR: Hex = "0xa9059cbb";
/**
 * Chrome keeps a click's transient user activation for about 5 s, so a shorter delay still opens the
 * popup (QA-1 bug 4). 6 s is past that window.
 */
const ACTIVATION_EXPIRED_MS = 6_000;

export function FailureLabCard() {
	const {
		config,
		registry,
		selected,
		account,
		run,
		revoke,
		addAdHocChain,
		recordViolation,
		isChainDisabled,
	} = useDemo();
	const entries = useSectionEntries("failure-lab", 6);
	const [busy, setBusy] = useState<string | null>(null);
	const wrap = (key: string, fn: () => Promise<unknown>) => async () => {
		setBusy(key);
		try {
			await fn();
		} finally {
			setBusy(null);
		}
	};

	/** The wallet call fires 6 s after the click, once the user activation has expired: POPUP_BLOCKED. */
	const popupBlocked = wrap("popup", () =>
		run(
			{
				section: "failure-lab",
				label: `Connect ${ACTIVATION_EXPIRED_MS / 1000} s after the click (POPUP_BLOCKED expected)`,
				method: "eth_requestAccounts",
				chainId: selected.chainId,
				expected: true,
				expectedError: popupBlockedError,
				noBalances: true,
			},
			async (api) => {
				await new Promise((resolve) =>
					setTimeout(resolve, ACTIVATION_EXPIRED_MS),
				);
				const accounts = await api.provider.request<string[]>({
					method: "eth_requestAccounts",
				});
				api.update({
					note: "the browser allowed the popup outside a user gesture; recorded as-is",
				});
				return accounts;
			},
		),
	);

	/** A chain the wallet does not serve: refused in the handshake with 4902, before any passkey prompt. */
	const unserved = wrap("unserved", async () => {
		const chainId = 99_999;
		if (!registry.get(chainId))
			addAdHocChain(chainId, config.chains[0].rpcUrl, "unserved (99999)", {
				select: false,
				probe: true,
			});
		await run(
			{
				section: "failure-lab",
				label: "Connect on chain 99999 (4902 expected)",
				method: "eth_requestAccounts",
				chainId,
				expected: true,
				expectedError: unsupportedChain,
				noBalances: true,
			},
			async (api) => {
				const accounts = await api.provider.request<string[]>({
					method: "eth_requestAccounts",
				});
				recordViolation(
					"failure-lab",
					"the wallet granted an unserved chain",
					`chain 99999 connected: ${JSON.stringify(accounts)}`,
					chainId,
				);
				return accounts;
			},
		);
	});

	/** A provider against the OTHER tenant's wallet origin, which does not allow-list this dApp: origin-not-allowed. */
	const disallowedOrigin = wrap("origin", () =>
		run(
			{
				section: "failure-lab",
				label: `Connect via ${config.otherWalletUrl} (origin-not-allowed expected)`,
				method: "eth_requestAccounts",
				chainId: selected.chainId,
				params: { walletUrl: config.otherWalletUrl },
				expected: true,
				expectedError: originNotAllowed,
				noBalances: true,
			},
			async () => {
				const otherWalletUrl = config.otherWalletUrl;
				if (!otherWalletUrl)
					throw new Error("GIANO_OTHER_WALLET_URL is not set");
				const foreign = registry.foreignProvider(
					otherWalletUrl,
					selected.chainId,
				);
				try {
					const accounts = await foreign.request<string[]>({
						method: "eth_requestAccounts",
					});
					recordViolation(
						"failure-lab",
						"a wallet origin that does not allow-list this dApp accepted the connection",
						`${config.otherWalletUrl} granted ${JSON.stringify(accounts)}`,
					);
					return accounts;
				} finally {
					foreign.disconnect();
				}
			},
		),
	);

	/** Send 0 ETH; the user chooses Reject in the wallet → 4001. */
	const rejectInWallet = wrap("reject", () =>
		run(
			{
				section: "failure-lab",
				label: "Send 0 ETH to self — choose Reject in the wallet",
				method: "eth_sendTransaction",
				params: [{ to: account, value: "0x0" }],
				chainId: selected.chainId,
				account,
				expected: true,
				expectedError: userRejected,
				noBalances: true,
			},
			(api) =>
				api.provider.request<string>({
					method: "eth_sendTransaction",
					params: [{ to: account, value: "0x0" }],
				}),
		),
	);

	const invalidAddress = wrap("addr", () =>
		run(
			{
				section: "failure-lab",
				label: "Send to 0x1234 (invalid address, -32602 expected)",
				method: "eth_sendTransaction",
				params: [{ to: "0x1234", value: "0x0" }],
				chainId: selected.chainId,
				account,
				expected: true,
				expectedError: invalidParams,
				noBalances: true,
			},
			(api) =>
				api.provider.request<string>({
					method: "eth_sendTransaction",
					params: [{ to: "0x1234" as Address, value: "0x0" }],
				}),
		),
	);

	/**
	 * Data that is not hex. It goes to another address, not the user's own account: the wallet
	 * refuses any request that makes the account call itself, and that refusal would hide the
	 * invalid-hex failure this control is here to show.
	 */
	const invalidHex = wrap("hex", () =>
		run(
			{
				section: "failure-lab",
				label: 'Send with data "hello" (invalid hex, -32602 expected)',
				method: "eth_sendTransaction",
				params: [{ to: UNLISTED, value: "0x0", data: "hello" }],
				chainId: selected.chainId,
				account,
				expected: true,
				expectedError: invalidParams,
				noBalances: true,
			},
			(api) =>
				api.provider.request<string>({
					method: "eth_sendTransaction",
					params: [{ to: UNLISTED, value: "0x0", data: "hello" }],
				}),
		),
	);

	/** A contract no tenant allow-lists, called with valid calldata and sponsorship expected: refused in the wallet before approval. */
	const unlistedContract = wrap("unlisted", () =>
		run(
			{
				section: "failure-lab",
				label:
					"Call an unlisted contract, sponsored (4001 or popup closed expected)",
				method: "eth_sendTransaction",
				params: [{ to: UNLISTED, value: "0x0", data: TRANSFER_SELECTOR }],
				chainId: selected.chainId,
				account,
				declaredPayer: "sponsored",
				sponsoredSend: true,
				expected: true,
				expectedError: refusedThenClosed,
			},
			(api) =>
				submitTransaction(api, {
					to: UNLISTED,
					value: "0x0",
					data: TRANSFER_SELECTOR,
				}),
		),
	);

	/**
	 * Self-paid with no balance. Only demonstrable on a chain the wallet serves unsponsored: there the
	 * EntryPoint refuses with AA21. On a sponsored chain the wallet sponsors anyway and the entry is
	 * flagged as "payer differs from declaration" instead — the dApp cannot opt out (finding G1).
	 */
	const selfPaidNoBalance = wrap("selfpaid", () =>
		run(
			{
				section: "failure-lab",
				label:
					"Send 0 ETH to self, declared self-paid (AA21 on an unsponsored chain; payer mismatch on a sponsored one)",
				method: "eth_sendTransaction",
				params: [{ to: account, value: "0x0" }],
				chainId: selected.chainId,
				account,
				declaredPayer: "self-paid",
				expected: true,
				expectedError: selfPaidNoFunds,
			},
			async (api) => {
				if (!account) throw new Error("no connected account");
				// Precondition the dApp CAN check: the account must hold nothing on this chain, or the
				// operation would simply be paid for. The one it cannot check — whether the wallet serves
				// this chain unsponsored (G1) — is attributed from the receipt afterwards instead.
				const balance = await api.entry.publicClient.getBalance({
					address: account,
				});
				if (balance > 0n) {
					api.update({
						note: `precondition not met: the account holds ${balance.toString()} wei on ${selected.config.name}; nothing was submitted. Use a fresh account or an empty one to reproduce AA21.`,
					});
					throw new Error(
						`account balance is ${balance.toString()} wei, not zero — the self-paid failure needs an empty account`,
					);
				}
				return submitTransaction(api, { to: account, value: "0x0" });
			},
		),
	);

	const disabled = isChainDisabled(selected.chainId);
	const controls: Array<{
		key: string;
		title: string;
		description: string;
		label: string;
		onClick: () => Promise<void>;
		needsAccount?: boolean;
		hidden?: boolean;
	}> = [
		{
			key: "popup",
			title: "Popup blocked",
			description: `Issues the wallet call ${ACTIVATION_EXPIRED_MS / 1000} s after the click. Chrome keeps a click's user activation for about 5 s, so by then the browser blocks the popup.`,
			label: "Delayed connect",
			onClick: popupBlocked,
		},
		{
			key: "unserved",
			title: "Unserved chain",
			description:
				"Connects a provider for chain 99999 over the same wallet origin. Refused in the handshake, no passkey prompt.",
			label: "Connect on 99999",
			onClick: unserved,
		},
		{
			key: "origin",
			title: "Disallowed origin",
			description: config.otherWalletUrl
				? `Connects against ${new URL(config.otherWalletUrl).host}, which does not allow-list this dApp.`
				: "Set GIANO_OTHER_WALLET_URL to enable.",
			label: "Connect via other tenant",
			onClick: disallowedOrigin,
			hidden: !config.otherWalletUrl,
		},
		{
			key: "reject",
			title: "User rejection",
			description: "Send 0 ETH, then choose Reject in the wallet: 4001.",
			label: "Send and reject",
			onClick: rejectInWallet,
			needsAccount: true,
		},
		{
			key: "unlisted",
			title: "Sponsorship refused",
			description:
				"Calls a contract no tenant allow-lists, sponsored. The wallet refuses before the passkey prompt; closing it returns 4001 here.",
			label: "Call unlisted contract",
			onClick: unlistedContract,
			needsAccount: true,
		},
		{
			key: "selfpaid",
			title: "Self-paid, no balance",
			description:
				"Requires an empty account (checked first; nothing is sent otherwise). On an unsponsored chain the EntryPoint refuses (AA21); on a sponsored chain the wallet pays anyway and the entry is flagged as a payer mismatch — the dApp cannot tell in advance (G1).",
			label: "Send self-paid",
			onClick: selfPaidNoBalance,
			needsAccount: true,
		},
		{
			key: "revoke",
			title: "Revoke, then read",
			description:
				"wallet_revokePermissions followed by eth_accounts, which must answer [].",
			label: "Revoke + eth_accounts",
			onClick: wrap("revoke", () => revoke(undefined, "failure-lab")),
			needsAccount: true,
		},
		{
			key: "addr",
			title: "Invalid address",
			description:
				"eth_sendTransaction to 0x1234. The wallet refuses it with -32602 before opening any screen.",
			label: "Send to 0x1234",
			onClick: invalidAddress,
			needsAccount: true,
		},
		{
			key: "hex",
			title: "Invalid calldata",
			description:
				'eth_sendTransaction with data "hello". The wallet refuses it with -32602 before opening any screen.',
			label: "Send bad hex",
			onClick: invalidHex,
			needsAccount: true,
		},
	];

	return (
		<SectionCard
			id="failure-lab"
			title="Failure lab"
			description="Each control provokes one failure path on purpose and records the typed error: class, code, message, data."
			sdk={[
				[
					"TransportError · POPUP_BLOCKED",
					"the browser refused the popup (no user gesture, or a COOP header)",
				],
				[
					"UnsupportedChainError · 4902",
					"the wallet does not serve the requested chain; carries supportedChainIds",
				],
				[
					"HandshakeRefusedError · origin-not-allowed",
					"this dApp origin is not in the tenant's allow-list",
				],
				[
					"TransportRpcError · -32602",
					"invalid params: refused by the wallet before any screen opens",
				],
				[
					"TransportRpcError · 4001",
					"rejected by the user — or refused in the wallet before approval",
				],
				[
					"wallet_revokePermissions",
					"drops the session; eth_accounts must answer [] afterwards",
				],
			]}
		>
			<SimpleGrid columns={{ base: 1, md: 2, lg: 3 }} gap="3">
				{controls
					.filter((control) => !control.hidden)
					.map((control) => (
						<Stack
							key={control.key}
							gap="2"
							p="4"
							borderWidth="1px"
							rounded="l2"
						>
							<Text fontSize="sm" fontWeight="medium">
								{control.title}
							</Text>
							<Text fontSize="xs" color="fg.muted">
								{control.description}
							</Text>
							<Button
								size="sm"
								variant="outline"
								alignSelf="flex-start"
								onClick={() => void control.onClick()}
								disabled={
									disabled ||
									(control.needsAccount && !account) ||
									busy !== null
								}
								loading={busy === control.key}
								loadingText={
									control.key === "popup"
										? `Waiting ${ACTIVATION_EXPIRED_MS / 1000} s…`
										: "Awaiting wallet…"
								}
								data-testid={`lab-${control.key}`}
							>
								<LuFlaskConical /> {control.label}
							</Button>
						</Stack>
					))}
			</SimpleGrid>
			<Outcomes entries={entries} />
		</SectionCard>
	);
}
