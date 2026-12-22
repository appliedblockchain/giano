import type {
	ApiError,
	ApiResult,
	SponsorshipSignerChain,
	SponsorshipSignerCheck,
	SponsorshipSignerInput,
	SponsorshipSignerSnapshot,
	SponsorshipSignerSwitched,
	SponsorshipSignerView,
} from "./platform-api";

/**
 * The logic of the *Sponsorship signer* tab (openspec hsm-signing-keys, design D6), kept out of the
 * component so the tests can run it in node.
 */

/** The same rule as wallet-api's `src/services/kms-key-arn.ts`: a key ARN, never an alias ARN. */
const KMS_KEY_ARN =
	/^arn:(aws[a-z-]*):kms:([a-z]{2}(?:-[a-z]+)+-\d+):(\d{12}):key\/((?:mrk-[0-9a-f]{32})|(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}))$/;
const KMS_ALIAS_ARN = /^arn:aws[a-z-]*:kms:[^:]*:[^:]*:alias\//;

export const KMS_KEY_ARN_FORMAT =
	"arn:<partition>:kms:<region>:<account>:key/<key id>";

export type SignerStatus =
	| { state: "not-configured"; title: string; text: string }
	| { state: "environment-key-unavailable"; title: string; text: string }
	| { state: "environment"; text: string }
	| { state: "stored"; text: string };

/**
 * Which signer is active: the stored one, the environment's, or none (design D3). With none, wallet-api's
 * `signerMissing` says why: the environment names no signer, or KMS does not give its key's address.
 */
export function signerStatus(view: SponsorshipSignerView): SignerStatus {
	if (!view.signer && view.signerMissing === "environment-key-unavailable")
		return {
			state: "environment-key-unavailable",
			title: "The environment's KMS key is unavailable",
			text: "No signer is stored, and KMS does not give the address of the key that SPONSORSHIP_SIGNER_KEY_REF names. wallet-api sponsors no operation until KMS answers, and refuses the first switch until then, so that the history keeps that key. Check the key in KMS and its IAM policy, then refresh.",
		};
	if (!view.signer)
		return {
			state: "not-configured",
			title: "Sponsorship is not configured",
			text: "Sponsorship is not configured: no signer is stored, and the environment names none. wallet-api sponsors no operation until a signer is set. Check a key below and switch to it.",
		};
	if (view.signer.source === "environment")
		return {
			state: "environment",
			text: view.environmentChoosesSigner
				? "The environment's signer (SPONSORSHIP_SIGNER_KIND and SPONSORSHIP_SIGNER_KEY_REF). wallet-api runs in a TEE, so its environment always chooses the signer."
				: "The environment's signer (SPONSORSHIP_SIGNER_KIND and SPONSORSHIP_SIGNER_KEY_REF). No signer is stored yet: the first switch stores one, and the stored signer then comes first.",
		};
	return {
		state: "stored",
		text: `Stored signer, version ${view.version}. It comes before the environment's signer.`,
	};
}

/** A signer in one line: its kind, its key ARN for a KMS key, and its address. */
export function describeSnapshot(
	snapshot: SponsorshipSignerSnapshot | null,
): string {
	if (!snapshot) return "none";
	const kind =
		snapshot.kind === "hsm" ? `KMS key ${snapshot.keyRef}` : "local key";
	return `${kind} (${snapshot.address.toLowerCase()})`;
}

export type PreviousSignerNote = { removable: boolean; text: string };

/** Whether the previous signer's address may leave the paymasters yet, and what the tab says about it. */
export function previousSignerNote(
	previous: NonNullable<SponsorshipSignerView["previous"]>,
	now: Date,
): PreviousSignerNote {
	const address = previous.address.toLowerCase();
	const after = new Date(previous.removableAfter);
	if (now.getTime() < after.getTime())
		return {
			removable: false,
			text: `Do not remove ${address} from a paymaster's signers before ${after.toLocaleString()}. Removing it earlier can fail operations already in progress: they were sponsored with its signature before the switch.`,
		};
	return {
		removable: true,
		text: `${address} can now be removed from each paymaster's signers in the Paymaster tab. No operation signed by it is still valid.`,
	};
}

export type SignerForm = { kind: "hsm" | "local"; keyRef: string };

export type SignerFormResult =
	| { ok: true; input: SponsorshipSignerInput }
	| { ok: false; problem: string };

/** The check or switch input the form describes, or why it cannot be sent. */
export function signerFormInput(
	form: SignerForm,
	local: SponsorshipSignerView["local"],
): SignerFormResult {
	if (form.kind === "local")
		return local.available
			? { ok: true, input: { kind: "local" } }
			: { ok: false, problem: "wallet-api has no local key." };
	const keyRef = form.keyRef.trim();
	if (!keyRef) return { ok: false, problem: "Enter the KMS key ARN." };
	if (KMS_ALIAS_ARN.test(keyRef))
		return {
			ok: false,
			problem: `An alias ARN is refused, because an alias can move to another key. Enter the key ARN (${KMS_KEY_ARN_FORMAT}).`,
		};
	if (!KMS_KEY_ARN.test(keyRef))
		return {
			ok: false,
			problem: `Not a KMS key ARN. Expected ${KMS_KEY_ARN_FORMAT}, the key id a UUID or an mrk- id.`,
		};
	return { ok: true, input: { kind: "hsm", keyRef } };
}

export function sameInput(
	a: SponsorshipSignerInput,
	b: SponsorshipSignerInput,
): boolean {
	if (a.kind !== b.kind) return false;
	return a.kind === "local" || a.keyRef === (b as { keyRef: string }).keyRef;
}

export function registrationLabel(registered: boolean | null): string {
	if (registered === true) return "Signer";
	if (registered === false) return "Not a signer";
	return "Unknown: the chain did not answer";
}

/** A check and the input it checked; the switch is allowed only while the form still says the same. */
export type CheckedSigner = {
	input: SponsorshipSignerInput;
	check: SponsorshipSignerCheck;
};

/**
 * Why the switch cannot be sent, or undefined when it can. wallet-api checks all of this again; the
 * tab only says it before the admin confirms.
 */
export function switchBlocker(
	view: SponsorshipSignerView,
	form: SignerFormResult,
	checked: CheckedSigner | undefined,
): string | undefined {
	if (view.environmentChoosesSigner)
		return "wallet-api runs in a TEE, so its environment chooses the sponsorship signer: wallet-api refuses a switch here. Set SPONSORSHIP_SIGNER_KIND and SPONSORSHIP_SIGNER_KEY_REF and restart wallet-api.";
	if (!form.ok) return form.problem;
	if (!checked || !sameInput(checked.input, form.input))
		return "Check the key first.";
	const { check } = checked;
	if (!check.probe.passed || !check.address)
		return `The key did not pass the signing probe: ${check.probe.message ?? "no address"}.`;
	const missing = unregisteredChains(check.chains);
	if (check.kind === "hsm" && missing.length > 0)
		return `Its address ${check.address.toLowerCase()} is not a signer on ${missing
			.map((chain) => `${chain.name} (${chain.chainId})`)
			.join(", ")}. Add it in the Paymaster tab first.`;
	return undefined;
}

export function unregisteredChains(
	chains: SponsorshipSignerChain[],
): SponsorshipSignerChain[] {
	return chains.filter((chain) => chain.registered === false);
}

/** The confirmation before a switch: it names the old and the new address. */
export function switchConfirmation(
	view: SponsorshipSignerView,
	check: SponsorshipSignerCheck,
): string {
	const from = view.signer
		? describeSnapshot(view.signer)
		: view.signerMissing === "environment-key-unavailable"
			? "no signer (the environment's KMS key is unavailable)"
			: "no signer (sponsorship is not configured)";
	const to = describeSnapshot({
		kind: check.kind,
		keyRef: check.keyRef,
		address: check.address ?? "",
	});
	return `Switch the sponsorship signer from ${from} to ${to}? The next sponsorship request on every wallet-api replica is signed with the new key.`;
}

export type SwitchOutcome =
	| {
			switched: true;
			title: string;
			description: string;
			unconfirmedChains: number[];
	  }
	| {
			switched: false;
			unknown: false;
			title: string;
			message: string;
			hint?: string;
	  }
	| {
			/** wallet-api may have stored the new signer: the page must be refreshed before a new switch. */
			switched: false;
			unknown: true;
			title: string;
			message: string;
			hint: string;
	  };

/** A switch whose answer does not say whether wallet-api stored the new signer. */
export type UnknownSwitchOutcome = Extract<SwitchOutcome, { unknown: true }>;

const REFRESH_BEFORE_RETRY =
	"The signer may already be switched. Refresh to read the current signer before you switch again.";

/**
 * Whether a refusal proves that nothing was stored. Every refusal wallet-api sends before it writes is a 4xx,
 * or a 503 `environment-signer-unavailable` from the write itself. Any other 5xx can come after the write
 * (wallet-api reads the view again before it answers), or from a proxy in front of it.
 */
function definiteRefusal(error: ApiError): boolean {
	return error.status < 500 || error.error === "environment-signer-unavailable";
}

/**
 * What a switch's answer means for the page and the console. `undefined` is the session that ended:
 * nothing was switched, and the console is back on sign-in.
 */
export function switchOutcome(
	result: ApiResult<SponsorshipSignerSwitched> | undefined,
): SwitchOutcome {
	if (!result)
		return {
			switched: false,
			unknown: false,
			title: "Not switched: the session ended",
			message: "Sign in again, then check the key and switch again.",
		};
	if (!result.ok && !definiteRefusal(result.error))
		return {
			switched: false,
			unknown: true,
			title: "Switch outcome unknown: refresh before trying again",
			message: `wallet-api answered ${result.error.status}: ${result.error.message}`,
			hint: REFRESH_BEFORE_RETRY,
		};
	if (!result.ok)
		return {
			switched: false,
			unknown: false,
			title: "Not switched",
			message: result.error.message,
			hint:
				result.error.error === "version-mismatch"
					? "Refresh to read the current signer, then check the key and switch again."
					: result.error.error === "not-a-signer"
						? "Add the address in the Paymaster tab, then check the key again."
						: undefined,
		};
	const view = result.value;
	const unconfirmed = result.value.unconfirmedChains;
	const address = view.signer?.address.toLowerCase() ?? "";
	return {
		switched: true,
		title: `Sponsorship signer switched to ${address}`,
		description:
			`Version ${view.version}.` +
			unconfirmedNote(unconfirmed, view.signer?.kind ?? "hsm"),
		unconfirmedChains: unconfirmed,
	};
}

/**
 * A switch that got no answer it can read: the request failed in the network, or the answer was not JSON.
 * wallet-api may have stored the new signer, so the page says so until the next switch.
 */
export function switchUnanswered(failure: string): UnknownSwitchOutcome {
	return {
		switched: false,
		unknown: true,
		title: "Switch outcome unknown: refresh before trying again",
		message: `The switch did not get an answer: ${failure}.`,
		hint: REFRESH_BEFORE_RETRY,
	};
}

/**
 * What the chains that did not answer the signer check mean. wallet-api waits for the check only for a
 * KMS key; a local key is only warned about and keeps being sponsored (design D4).
 */
function unconfirmedNote(
	unconfirmed: number[],
	kind: SponsorshipSignerSnapshot["kind"],
): string {
	if (unconfirmed.length === 0) return "";
	const chains =
		unconfirmed.length === 1
			? `Chain ${unconfirmed[0]} did not answer the signer check`
			: `Chains ${unconfirmed.join(", ")} did not answer the signer check`;
	if (kind === "hsm")
		return unconfirmed.length === 1
			? ` ${chains}: it is not sponsored until the address is confirmed there.`
			: ` ${chains}: they are not sponsored until the address is confirmed there.`;
	return ` ${chains}. wallet-api still sponsors with a local key there: where the address is not a signer, the paymaster rejects the operations.`;
}

/**
 * Orders the tab's reads against its switches, so an answer that is older than the view shown never
 * replaces it. A read takes a ticket when it starts; a newer read, or a switch's answer, makes every
 * read in flight stale, and the tab drops a stale read's view and its error. The order the tab started
 * them in decides, not the view's `version`: that is 0 (or absent) when no signer is stored, and a read
 * that failed has none.
 */
export class SignerReads {
	#latest = 0;

	/** A read starts: its ticket. */
	start(): number {
		this.#latest += 1;
		return this.#latest;
	}

	/** A switch's answer is shown: every read in flight started before it, so each is stale. */
	switched(): void {
		this.#latest += 1;
	}

	/** Whether the read with this ticket may still replace the view shown (or show its error). */
	current(ticket: number): boolean {
		return ticket === this.#latest;
	}
}
