import type { SignedInAccount } from "@appliedblockchain/giano-wallet-kit";
import { addedFromLabel } from "./manage/shared";

/** An address as "0x1234…abcd", for a place where the whole one is not needed to decide. */
export const shortAddress = (address: string) =>
	`${address.slice(0, 6)}…${address.slice(-4)}`;

/**
 * An account as its user can recognise it: the passkey's name, else the device it was made on, and the
 * shortened address. Giano knows no email or other name for a user.
 */
export function AccountLabel({
	account,
	testId,
}: {
	account: SignedInAccount;
	testId: string;
}) {
	const { credential } = account;
	const passkey =
		credential?.name ??
		addedFromLabel({ addedFrom: credential?.addedFrom ?? null });
	return (
		<span
			className="v plain"
			style={{ overflowWrap: "anywhere" }}
			title={account.address}
			data-testid={testId}
		>
			{passkey ? `${passkey} · ` : ""}
			{shortAddress(account.address)}
		</span>
	);
}
