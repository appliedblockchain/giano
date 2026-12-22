import { describe, expect, it } from "vitest";
import type {
	SponsorshipSignerCheck,
	SponsorshipSignerView,
} from "./platform-api";
import { parseRoute } from "./router";
import {
	type CheckedSigner,
	previousSignerNote,
	registrationLabel,
	SignerReads,
	signerFormInput,
	signerStatus,
	switchBlocker,
	switchConfirmation,
	switchOutcome,
	switchUnanswered,
} from "./sponsorship-signer";

const KEY_ARN =
	"arn:aws:kms:eu-west-2:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab";
const OTHER_KEY_ARN =
	"arn:aws:kms:eu-west-2:123456789012:key/mrk-0123456789abcdef0123456789abcdef";
const OLD = "0x1111111111111111111111111111111111111111";
const NEW = "0x2222222222222222222222222222222222222222";
const PAYMASTER = "0xb2c7081be89d88f1da020530ebd5c14b8871615a";

function view(
	over: Partial<SponsorshipSignerView> = {},
): SponsorshipSignerView {
	return {
		environmentChoosesSigner: false,
		version: 3,
		signer: {
			kind: "hsm",
			keyRef: KEY_ARN,
			address: OLD,
			source: "stored",
			updatedAt: "2026-12-14T10:00:00.000Z",
			updatedBy: "platform-admin:alice",
		},
		signerMissing: null,
		health: "ok",
		chains: [
			{ chainId: 8453, name: "Base", paymaster: PAYMASTER, registered: true },
		],
		local: { available: false, address: null },
		previous: null,
		...over,
	};
}

function check(
	over: Partial<SponsorshipSignerCheck> = {},
): SponsorshipSignerCheck {
	return {
		kind: "hsm",
		keyRef: OTHER_KEY_ARN,
		address: NEW,
		probe: { passed: true, message: null },
		chains: [
			{ chainId: 8453, name: "Base", paymaster: PAYMASTER, registered: true },
		],
		...over,
	};
}

const hsmForm = signerFormInput(
	{ kind: "hsm", keyRef: OTHER_KEY_ARN },
	{ available: false, address: null },
);
const checked = (c = check()): CheckedSigner => ({
	input: { kind: "hsm", keyRef: OTHER_KEY_ARN },
	check: c,
});

describe("The console shows and switches the sponsorship signer", () => {
	it("Scenario: Previous signer not yet removable — the tab warns", () => {
		const previous = {
			kind: "hsm" as const,
			keyRef: KEY_ARN,
			address: OLD,
			switchedAt: "2026-12-14T10:00:00.000Z",
			removableAfter: "2026-12-14T10:30:00.000Z",
		};
		const before = previousSignerNote(
			previous,
			new Date("2026-12-14T10:10:00.000Z"),
		);
		expect(before.removable).toBe(false);
		expect(before.text).toContain(OLD);
		expect(before.text).toMatch(/can fail operations already in progress/);
		const after = previousSignerNote(
			previous,
			new Date("2026-12-14T10:30:00.000Z"),
		);
		expect(after.removable).toBe(true);
		expect(after.text).not.toMatch(/in progress/);
	});

	it("Scenario: A switch refused by wallet-api — a failed check shows wallet-api's message, and nothing is switched", () => {
		const message =
			"the key did not pass the signing probe, so the signer was not switched: AccessDeniedException";
		const outcome = switchOutcome({
			ok: false,
			error: { status: 422, error: "probe-failed", message },
		});
		expect(outcome).toMatchObject({ switched: false, message });
		expect(outcome.title).not.toMatch(/switched to/);
	});

	it("Scenario: A switch refused by wallet-api — a key not registered on a chain says to add it in the Paymaster tab", () => {
		const message = `the key's address ${NEW} is not a signer on chain 8453 (paymaster ${PAYMASTER}): add it in the Paymaster tab first`;
		const outcome = switchOutcome({
			ok: false,
			error: {
				status: 422,
				error: "not-a-signer",
				message,
				address: NEW,
				chains: [{ chainId: 8453, paymaster: PAYMASTER }],
			},
		});
		expect(outcome).toMatchObject({ switched: false, message });
		expect(outcome.switched || outcome.hint).toMatch(/Paymaster tab/);
	});

	it("Scenario: A switch refused by wallet-api — a version conflict shows wallet-api's message and says to refresh", () => {
		const message =
			"the sponsorship signer is at version 4, not 3: someone else changed it. Reload and try again";
		const outcome = switchOutcome({
			ok: false,
			error: { status: 412, error: "version-mismatch", message, version: 4 },
		});
		expect(outcome).toMatchObject({ switched: false, message });
		expect(outcome.switched || outcome.hint).toMatch(/Refresh/);
	});

	it("Scenario: A switch refused by wallet-api — the session ended, and nothing is switched", () => {
		const outcome = switchOutcome(undefined);
		expect(outcome.switched).toBe(false);
		expect(outcome.title).toMatch(/session ended/);
	});

	it("Scenario: A switch refused by wallet-api — an unavailable environment key is a refusal, not an unknown outcome", () => {
		const message =
			"KMS does not give the address of the environment's signer key, so the first switch is refused";
		const outcome = switchOutcome({
			ok: false,
			error: { status: 503, error: "environment-signer-unavailable", message },
		});
		expect(outcome).toMatchObject({ switched: false, unknown: false, message });
		expect(outcome.title).toBe("Not switched");
	});

	it("Scenario: A switch whose outcome is unknown — an unexpected 5xx says to refresh, not that nothing was switched", () => {
		// wallet-api stores the signer, then reads the view again: a failure there answers 500 after the write.
		const internal = switchOutcome({
			ok: false,
			error: {
				status: 500,
				error: "Internal Server Error",
				message: "connection terminated",
			},
		});
		expect(internal).toMatchObject({ switched: false, unknown: true });
		expect(internal.title).not.toMatch(/^Not switched/);
		expect(internal.title).toMatch(/unknown/);
		expect(!internal.switched && internal.message).toMatch(
			/500: connection terminated/,
		);
		expect(!internal.switched && internal.hint).toMatch(
			/may already be switched.*Refresh/,
		);
		// A proxy in front of wallet-api: no JSON code, so the client names it `request`.
		const proxy = switchOutcome({
			ok: false,
			error: { status: 502, error: "request", message: "502 Bad Gateway" },
		});
		expect(proxy).toMatchObject({ switched: false, unknown: true });
	});

	it("Scenario: A switch whose outcome is unknown — no answer says the signer may be switched and to refresh", () => {
		const outcome = switchUnanswered("Failed to fetch");
		expect(outcome).toMatchObject({ switched: false, unknown: true });
		expect(outcome.title).toMatch(/unknown/);
		expect(outcome.message).toMatch(/did not get an answer: Failed to fetch/);
		expect(outcome.hint).toMatch(/may already be switched.*Refresh/);
	});

	it("Scenario: Not configured — the tab says so and offers the switch form", () => {
		const none = view({
			signer: null,
			signerMissing: "not-configured",
			version: 0,
		});
		const status = signerStatus(none);
		expect(status.state).toBe("not-configured");
		expect(status.text).toMatch(/Sponsorship is not configured/);
		// The form is offered: a checked key can be switched to.
		expect(switchBlocker(none, hsmForm, checked())).toBeUndefined();
		expect(switchConfirmation(none, check())).toMatch(
			/from no signer \(sponsorship is not configured\) to KMS key .* \(0x2222/,
		);
	});

	it("Scenario: Environment's key unavailable — the tab says so, not that sponsorship is not configured", () => {
		const unavailable = view({
			signer: null,
			signerMissing: "environment-key-unavailable",
			health: "unavailable",
			version: 0,
		});
		const status = signerStatus(unavailable);
		expect(status).toMatchObject({
			state: "environment-key-unavailable",
			title: "The environment's KMS key is unavailable",
		});
		expect(status.text).toMatch(/SPONSORSHIP_SIGNER_KEY_REF/);
		expect(status.text).not.toMatch(/not configured/);
		expect(switchConfirmation(unavailable, check())).toMatch(
			/from no signer \(the environment's KMS key is unavailable\) to KMS key/,
		);
	});
});

describe("sponsorship signer status", () => {
	it("shows the environment's signer before the first switch", () => {
		const env = view({
			version: 0,
			signer: {
				kind: "hsm",
				keyRef: KEY_ARN,
				address: OLD,
				source: "environment",
				updatedAt: null,
				updatedBy: null,
			},
		});
		expect(signerStatus(env)).toMatchObject({ state: "environment" });
		expect(signerStatus(env).text).toMatch(/first switch stores one/);
		expect(
			signerStatus({ ...env, environmentChoosesSigner: true }).text,
		).toMatch(/runs in a TEE, so its environment always chooses the signer/);
	});

	it("shows a stored signer with its version", () => {
		expect(signerStatus(view())).toEqual({
			state: "stored",
			text: expect.stringMatching(/version 3/),
		});
	});

	it("labels each chain's registration", () => {
		expect(registrationLabel(true)).toBe("Signer");
		expect(registrationLabel(false)).toBe("Not a signer");
		expect(registrationLabel(null)).toMatch(/did not answer/);
	});
});

describe("sponsorship signer form", () => {
	const noLocal = { available: false, address: null };

	it("accepts a key ARN and a multi-Region key ARN, trimmed", () => {
		expect(
			signerFormInput({ kind: "hsm", keyRef: ` ${KEY_ARN}\n` }, noLocal),
		).toEqual({ ok: true, input: { kind: "hsm", keyRef: KEY_ARN } });
		expect(
			signerFormInput({ kind: "hsm", keyRef: OTHER_KEY_ARN }, noLocal),
		).toEqual({ ok: true, input: { kind: "hsm", keyRef: OTHER_KEY_ARN } });
	});

	it("refuses an alias ARN, a bare key id and an empty field", () => {
		const alias = signerFormInput(
			{
				kind: "hsm",
				keyRef: "arn:aws:kms:eu-west-2:123456789012:alias/sponsorship",
			},
			noLocal,
		);
		expect(alias).toMatchObject({ ok: false });
		expect(!alias.ok && alias.problem).toMatch(/alias ARN is refused/);
		const bare = signerFormInput(
			{ kind: "hsm", keyRef: "1234abcd-12ab-34cd-56ef-1234567890ab" },
			noLocal,
		);
		expect(!bare.ok && bare.problem).toMatch(/Not a KMS key ARN/);
		const empty = signerFormInput({ kind: "hsm", keyRef: "  " }, noLocal);
		expect(!empty.ok && empty.problem).toMatch(/Enter the KMS key ARN/);
	});

	it("offers local only when wallet-api has a local key", () => {
		expect(signerFormInput({ kind: "local", keyRef: "" }, noLocal)).toEqual({
			ok: false,
			problem: "wallet-api has no local key.",
		});
		expect(
			signerFormInput(
				{ kind: "local", keyRef: "" },
				{ available: true, address: NEW },
			),
		).toEqual({ ok: true, input: { kind: "local" } });
	});
});

describe("sponsorship signer switch", () => {
	it("allows a switch only after a passing check of the same input", () => {
		expect(switchBlocker(view(), hsmForm, undefined)).toBe(
			"Check the key first.",
		);
		const otherForm = signerFormInput(
			{ kind: "hsm", keyRef: KEY_ARN },
			{ available: false, address: null },
		);
		expect(switchBlocker(view(), otherForm, checked())).toBe(
			"Check the key first.",
		);
		expect(switchBlocker(view(), hsmForm, checked())).toBeUndefined();
		expect(
			switchBlocker(
				view(),
				hsmForm,
				checked(
					check({
						address: null,
						probe: { passed: false, message: "AccessDeniedException" },
					}),
				),
			),
		).toMatch(/did not pass the signing probe: AccessDeniedException/);
	});

	it("refuses a KMS key that is not a signer on a chain, and says where to add it", () => {
		const blocker = switchBlocker(
			view(),
			hsmForm,
			checked(
				check({
					chains: [
						{
							chainId: 8453,
							name: "Base",
							paymaster: PAYMASTER,
							registered: false,
						},
						{
							chainId: 84532,
							name: "Base Sepolia",
							paymaster: PAYMASTER,
							registered: null,
						},
					],
				}),
			),
		);
		expect(blocker).toMatch(
			/not a signer on Base \(8453\)\. Add it in the Paymaster tab/,
		);
		expect(blocker).not.toMatch(/84532/);
	});

	it("refuses every switch in a TEE, where the environment chooses the signer", () => {
		expect(
			switchBlocker(
				view({ environmentChoosesSigner: true }),
				hsmForm,
				checked(),
			),
		).toMatch(/runs in a TEE.*refuses a switch here/);
	});

	it("names the old and the new address in the confirmation", () => {
		const text = switchConfirmation(view(), check());
		expect(text).toContain(`KMS key ${KEY_ARN} (${OLD})`);
		expect(text).toContain(`KMS key ${OTHER_KEY_ARN} (${NEW})`);
		expect(
			switchConfirmation(
				view(),
				check({ kind: "local", keyRef: null, address: NEW }),
			),
		).toContain(`to local key (${NEW})`);
	});

	it("reports a switch with its version and the chains that did not answer", () => {
		const switched = view({
			version: 4,
			signer: {
				kind: "hsm",
				keyRef: OTHER_KEY_ARN,
				address: NEW,
				source: "stored",
				updatedAt: "2026-12-14T11:00:00.000Z",
				updatedBy: "platform-admin:alice",
			},
		});
		expect(
			switchOutcome({
				ok: true,
				value: { ...switched, unconfirmedChains: [] },
			}),
		).toEqual({
			switched: true,
			title: `Sponsorship signer switched to ${NEW}`,
			description: "Version 4.",
			unconfirmedChains: [],
		});
		const partial = switchOutcome({
			ok: true,
			value: { ...switched, unconfirmedChains: [84532] },
		});
		expect(partial.switched && partial.description).toMatch(
			/Chain 84532 did not answer the signer check: it is not sponsored until/,
		);
		const two = switchOutcome({
			ok: true,
			value: { ...switched, unconfirmedChains: [84532, 11155111] },
		});
		expect(two.switched && two.description).toMatch(
			/Chains 84532, 11155111 did not answer the signer check: they are not/,
		);
	});

	it("does not say a local key's unconfirmed chains are not sponsored: wallet-api only warns for it", () => {
		const switched = view({
			version: 4,
			signer: {
				kind: "local",
				keyRef: null,
				address: NEW,
				source: "stored",
				updatedAt: "2026-12-14T11:00:00.000Z",
				updatedBy: "platform-admin:alice",
			},
		});
		const one = switchOutcome({
			ok: true,
			value: { ...switched, unconfirmedChains: [84532] },
		});
		expect(one.switched && one.description).toMatch(
			/Chain 84532 did not answer the signer check\. wallet-api still sponsors with a local key there/,
		);
		expect(one.switched && one.description).not.toMatch(/not sponsored/);
		const two = switchOutcome({
			ok: true,
			value: { ...switched, unconfirmedChains: [84532, 11155111] },
		});
		expect(two.switched && two.description).toMatch(
			/Chains 84532, 11155111 did not answer the signer check\. wallet-api still sponsors/,
		);
		expect(two.switched && two.description).not.toMatch(/not sponsored/);
	});
});

describe("sponsorship signer reads", () => {
	it("drops a Refresh that started before a switch and answered after it", () => {
		const reads = new SignerReads();
		const refresh = reads.start(); // slow: wallet-api probes KMS and every chain
		reads.switched(); // the PUT answered with version 4 and the tab shows it
		// The GET answers with version 3: it must not replace the switch's answer.
		expect(reads.current(refresh)).toBe(false);
	});

	it("drops a read that a newer read overtook, and keeps the newest", () => {
		const reads = new SignerReads();
		const first = reads.start();
		const second = reads.start();
		expect(reads.current(first)).toBe(false);
		expect(reads.current(second)).toBe(true);
	});

	it("keeps a read that started after the switch, whatever its version", () => {
		const reads = new SignerReads();
		reads.start();
		reads.switched();
		const after = reads.start();
		expect(reads.current(after)).toBe(true);
	});

	it("keeps the only read in flight", () => {
		const reads = new SignerReads();
		expect(reads.current(reads.start())).toBe(true);
	});
});

describe("sponsorship signer route", () => {
	it("routes /sponsorship-signer to its tab", () => {
		expect(parseRoute("/sponsorship-signer")).toEqual({
			tab: "sponsorship-signer",
		});
	});
});
