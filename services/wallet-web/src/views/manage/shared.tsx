import type {
	ChainProgress,
	ManagementChainStatus,
	ManagementNotice,
	PasskeyAddedFrom,
	PasskeyStorage,
	SponsorshipRefusalReason,
	SponsorshipRuleResult,
} from "@appliedblockchain/giano-wallet-kit";
import type { ReactNode } from "react";
import { renderSVG } from "uqr";
import { serviceErrorText, useRawErrorLog } from "../service-error";
import { refusalCopy, refusalRowText } from "../sponsorship-copy";

/** The WM-48/WM-49 copy: who can act on the refusal, keyed off the machine-readable reason. */
export function RefusalNotice({
	reason,
	message,
	ruleResults,
}: {
	reason: SponsorshipRefusalReason;
	message: string;
	ruleResults: readonly SponsorshipRuleResult[];
}) {
	useRawErrorLog(message, reason);
	const copy = refusalCopy(reason, ruleResults);
	return (
		<div
			className="card"
			data-testid="manage-sponsorship-refusal"
			data-reason={reason}
		>
			<h2>{copy.title}</h2>
			<p>{copy.body}</p>
			<p>
				<b>{copy.action}</b>
			</p>
		</div>
	);
}

/** Per-chain progress (WM-44): visible until every served chain has answered. */
export function ChainProgressList({ progress }: { progress: ChainProgress[] }) {
	return (
		<div data-testid="manage-chain-progress">
			{progress.map((row) => (
				<ChainProgressRow key={row.chainId} row={row} />
			))}
		</div>
	);
}

function ChainProgressRow({ row }: { row: ChainProgress }) {
	useRawErrorLog(row.detail, row.code);
	return (
		<div
			className="kv"
			data-testid={`manage-chain-progress-${row.chainId}`}
			data-state={row.state}
		>
			<span className="k">
				{row.chainName} ({row.chainId})
			</span>
			{/* Prose ("not deployed — skipped"), so wrapped between words, not monospace. */}
			<span className="v plain">{describeProgress(row)}</span>
		</div>
	);
}

function describeProgress(row: ChainProgress): string {
	switch (row.state) {
		case "waiting":
			return "waiting…";
		case "checking":
			return "checking…";
		case "skipped":
			return row.detail ?? "skipped";
		case "refused":
			// The notice above the list explains one refusal in full, and the networks may refuse for
			// different reasons, so each row names its own.
			return `refused: ${refusalRowText(row.code) ?? "the network fee is not covered here"}`;
		case "submitted":
			return "submitted — waiting for confirmation…";
		case "confirmed":
			return "confirmed ✓";
		case "failed":
			return `failed: ${failureText(row)}`;
	}
}

/**
 * What a network's row says about its failure. The general texts are about a change that has not
 * started, but a row can fail after the user signed, here or on another network.
 */
function failureText(row: ChainProgress): string {
	// Sent, but its confirmation could not be read. A reverted operation has a hash and no code.
	if (row.userOpHash && row.code)
		return "The change was sent, but could not be confirmed. It may still apply: check the owner list before you try again.";
	if (row.code === "sponsorship-unavailable")
		return "Sponsorship could not be checked, so the change was not applied on this network.";
	return (
		refusalRowText(row.code) ??
		serviceErrorText(row.detail ?? "unknown error", row.code)
	);
}

/**
 * A claim code as both devices show it: uppercase, separators dropped, a hyphen after the fourth
 * character ("3X8K-GVVG"). wallet-api strips separators, so the formatted code submits as is.
 */
export function formatClaimCode(code: string): string {
	const bare = code.toUpperCase().replace(/[^0-9A-Z]/g, "");
	return bare.length > 4 ? `${bare.slice(0, 4)}-${bare.slice(4)}` : bare;
}

/** "A", "A and B", "A, B and C". */
function listNames(names: string[]): string {
	if (names.length <= 1) return names.join("");
	return `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/**
 * Where a new owner can act after an addition: the networks the change confirmed on, and the
 * networks it skipped because the wallet is not deployed there. An account deployed later starts
 * with its original owners only, so the new owner cannot use the wallet there until the owners
 * are brought up to date from a device that already can.
 */
export function AppliedChainsNote({
	subject,
	progress,
}: {
	/** Who was added, as the sentence's subject: "The other device", "The member". */
	subject: string;
	progress: ChainProgress[];
}) {
	const applied = progress
		.filter((row) => row.state === "confirmed")
		.map((row) => row.chainName);
	const skipped = progress
		.filter((row) => row.state === "skipped")
		.map((row) => row.chainName);
	if (applied.length === 0) return null;
	return (
		<div data-testid="manage-applied-chains-note">
			<p>
				{subject} can now sign in and use this account on{" "}
				<b>{listNames(applied)}</b>.
			</p>
			{skipped.length > 0 ? (
				<p data-testid="manage-skipped-chains-note">
					It can't use the account on <b>{listNames(skipped)}</b> yet: the
					account is not deployed there, so the change was skipped. Once the
					account is deployed on{" "}
					{skipped.length === 1 ? "that network" : "one of them"}, manage your
					account on a device that already works there and bring the owners up
					to date.
				</p>
			) : null}
		</div>
	);
}

/** Names every served chain the change will be attempted on (WM-43). */
export function ChainsNotice({ chains }: { chains: ManagementChainStatus[] }) {
	const names = chains.map((chain) => `${chain.chainName} (${chain.chainId})`);
	return (
		<p data-testid="manage-chains-notice">
			This change applies on every network supported here:{" "}
			<b>{names.join(", ")}</b>. A network where the account is not deployed yet
			is skipped and stated.
		</p>
	);
}

export function FlowShell({
	title,
	children,
}: {
	title: string;
	children: ReactNode;
}) {
	return (
		<div className="card">
			<h2>{title}</h2>
			{children}
		</div>
	);
}

export const inputStyle = {
	width: "100%",
	marginTop: 4,
	borderRadius: 8,
	border: "1px solid var(--border)",
	padding: "8px",
	background: "var(--bg)",
	color: "var(--fg)",
} as const;

/**
 * The device and browser a passkey was added from, as "iPhone · Safari" (PS-1). Null when nothing
 * was recorded. Self-reported by that browser: display only.
 */
export function addedFromLabel(row: {
	addedFrom: PasskeyAddedFrom | null;
}): string | null {
	const parts = [row.addedFrom?.device, row.addedFrom?.browser].filter(
		(part): part is string => !!part,
	);
	return parts.length > 0 ? parts.join(" · ") : null;
}

/**
 * The pairing link as a QR code (PS-2), for a phone to scan. Black on white with a quiet border,
 * whatever the theme, because camera apps read dark-on-light codes most reliably. The SVG is
 * generated here from the link, so it holds nothing but the code's own markup.
 */
/** The QR code's displayed size, in CSS pixels: large enough for a phone camera at arm's length. */
const QR_SIZE = 200;

export function PairingQr({ url }: { url: string }) {
	// uqr's SVG has a viewBox and no size; give it one, or a shrink-to-fit box may squeeze it.
	const svg = renderSVG(url, {
		ecc: "M",
		border: 2,
		pixelSize: 6,
		whiteColor: "#ffffff",
		blackColor: "#000000",
	}).replace("<svg ", `<svg width="${QR_SIZE}" height="${QR_SIZE}" `);
	return (
		<div
			style={{
				background: "#ffffff",
				borderRadius: 8,
				padding: 8,
				width: "fit-content",
				margin: "8px auto",
				lineHeight: 0,
			}}
			data-testid="manage-claim-qr"
			// biome-ignore lint/security/noDangerouslySetInnerHtml: uqr builds this SVG locally from the pairing link; no outside markup reaches it.
			dangerouslySetInnerHTML={{ __html: svg }}
		/>
	);
}

/** Transports that mean a separate, roaming authenticator, such as a USB or NFC security key. */
const ROAMING_TRANSPORTS = new Set(["usb", "nfc", "ble"]);

/**
 * Where a passkey is stored, in a few words (PS-1): "Apple Passwords · synced", "Security key · this
 * device only", "This device only". The provider when its authenticator named one, a security key when
 * it is a roaming single-device key, and whether it is synced. Null for a row with no registry entry
 * (or a wallet-api that predates storage).
 * Display only: never an input to any decision.
 */
export function storageLabel(row: {
	storage?: PasskeyStorage | null;
	transports?: string[] | null;
}): string | null {
	if (!row.storage) return null;
	const { provider, synced, deviceType } = row.storage;
	if (provider === null && synced === null && deviceType === null) {
		return "Where it is stored was not recorded";
	}
	const securityKey =
		provider === null &&
		deviceType === "singleDevice" &&
		!!row.transports?.some((transport) => ROAMING_TRANSPORTS.has(transport));
	const where = provider ?? (securityKey ? "Security key" : null);
	const sync = synced
		? "synced"
		: deviceType === "singleDevice"
			? "this device only"
			: deviceType === "multiDevice"
				? "not synced"
				: null;
	const label = [where, sync]
		.filter((part): part is string => part !== null)
		.join(" · ");
	return label.charAt(0).toUpperCase() + label.slice(1);
}

/** Why the user is looking at sign-in (G5), in words. */
export const NOTICES: Record<ManagementNotice, string> = {
	"session-ended": "Your session ended. Sign in again.",
	"signed-out-everywhere": "You're signed out on every device.",
	"signed-out-everywhere-unconfirmed":
		"You're signed out on this device, but we couldn't confirm the others. They may still be signed in. Sign in and try again once you're back online.",
};
