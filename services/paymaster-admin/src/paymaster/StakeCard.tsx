import {
	formatDuration,
	type GianoPaymasterClient,
	type PaymasterOverview,
} from "@appliedblockchain/giano-paymaster-sdk";
import { Text } from "@chakra-ui/react";
import { useEffect, useRef } from "react";
import { ActionButton } from "../components/actions";
import {
	AddressInput,
	AmountInput,
	useAddressInput,
	useAmountInput,
	useWholeNumberInput,
	WholeNumberInput,
} from "../components/inputs";
import { StatusText } from "../components/status";
import { Fact } from "../components/ui";
import { Amount } from "../components/values";
import { useChainNow } from "../hooks/useChainNow";
import { MAX_UINT32 } from "../lib/validate";
import { Card, Facts } from "./shared";

export function StakeCard({
	client,
	stake,
}: {
	client: GianoPaymasterClient;
	stake: PaymasterOverview["stake"];
}) {
	const now = useChainNow(client);
	// With stake already locked, 0 is a value: the EntryPoint takes addStake with no value, which
	// locks an unlocking stake again or raises only the delay, without sending more funds.
	const amount = useAmountInput(undefined, undefined, {
		allowZero: stake.stakeWei > 0n,
	});
	const onChainDelay = stake.unstakeDelaySec
		? String(stake.unstakeDelaySec)
		: "86400";
	const delay = useWholeNumberInput(
		{ max: MAX_UINT32, unit: "seconds" },
		onChainDelay,
	);
	// The field shows the on-chain delay until the operator edits it, so another operator raising it
	// does not leave Add stake disabled as "too short" until the field is retyped.
	const shown = useRef(onChainDelay);
	const { text: delayText, setText: setDelayText } = delay;
	useEffect(() => {
		if (delayText === shown.current) setDelayText(onChainDelay);
		shown.current = onChainDelay;
	}, [onChainDelay, delayText, setDelayText]);
	const to = useAddressInput();
	const wei = amount.value;
	const delayValue = delay.value;
	const address = to.value;
	const unlocking = stake.withdrawTime > 0;
	const withdrawable = unlocking && now >= stake.withdrawTime;
	const delayZero = delayValue === 0n;
	const delayTooShort =
		delayValue !== undefined && delayValue < BigInt(stake.unstakeDelaySec);

	return (
		<Card
			title="Stake"
			subtitle="Bundlers reject an unstaked validating paymaster, which reaches a client as an unexplained failure."
			needs="STAKE_ADMIN_ROLE"
		>
			<Facts>
				<Fact label="Locked">
					{stake.staked || stake.stakeWei > 0n ? (
						<Amount wei={stake.stakeWei} />
					) : (
						"Not staked"
					)}
				</Fact>
				<Fact label="Unstake delay">
					{stake.unstakeDelaySec ? formatDuration(stake.unstakeDelaySec) : "—"}
				</Fact>
				<Fact label="State">
					{!unlocking ? (
						<StatusText tone={stake.staked ? "green" : "orange"}>
							{stake.staked ? "Staked and locked" : "Not staked"}
						</StatusText>
					) : withdrawable ? (
						<StatusText tone="orange">Unlocked: withdrawable now</StatusText>
					) : (
						<StatusText tone="orange">
							Unlocking: withdrawable from{" "}
							{new Date(stake.withdrawTime * 1000).toLocaleString()}
						</StatusText>
					)}
				</Fact>
			</Facts>

			<AmountInput
				input={amount}
				label="Add stake"
				helper={
					stake.stakeWei > 0n
						? "0 locks the stake again, or sets a longer delay, without adding funds."
						: undefined
				}
			/>
			<WholeNumberInput
				input={delay}
				label="Unstake delay"
				unit="seconds"
				helper={
					delayZero
						? "The EntryPoint requires an unstake delay above 0."
						: delayTooShort
							? `The EntryPoint refuses a shorter delay than the current ${formatDuration(stake.unstakeDelaySec)}.`
							: delayValue !== undefined
								? `${formatDuration(delayValue)}. Adding stake locks it again.`
								: undefined
				}
			/>
			<ActionButton
				target={{ role: "STAKE_ADMIN_ROLE" }}
				label="Add stake"
				send={
					wei !== undefined &&
					delayValue !== undefined &&
					!delayZero &&
					!delayTooShort
						? () => client.addStake(wei, Number(delayValue))
						: undefined
				}
				onDone={amount.clear}
			/>

			{stake.staked && !unlocking && (
				<ActionButton
					target={{ role: "STAKE_ADMIN_ROLE" }}
					label="Unlock stake"
					destructive
					send={() => client.unlockStake()}
					confirm={{
						title: "Unlock the stake",
						effect: `Bundlers stop accepting this paymaster as soon as it is unlocked, so sponsorship stops for every tenant. The stake can be withdrawn after ${formatDuration(stake.unstakeDelaySec)}; adding stake locks it again.`,
						confirmLabel: "Unlock",
					}}
				/>
			)}
			{unlocking && (
				<>
					<AddressInput input={to} label="Withdraw stake to" />
					<ActionButton
						target={{ role: "STAKE_ADMIN_ROLE" }}
						label="Withdraw stake"
						destructive
						disabled={!withdrawable}
						send={address ? () => client.withdrawStake(address) : undefined}
						confirm={
							address
								? {
										title: "Withdraw the stake",
										effect: `The whole stake goes to ${address}. The paymaster stays unstaked, and bundlers keep refusing it, until stake is added again.`,
										confirmLabel: "Withdraw stake",
									}
								: undefined
						}
						onDone={to.clear}
					/>
					{!withdrawable && (
						<Text fontSize="xs" color="fg.muted">
							Possible from{" "}
							{new Date(stake.withdrawTime * 1000).toLocaleString()}.
						</Text>
					)}
				</>
			)}
		</Card>
	);
}
