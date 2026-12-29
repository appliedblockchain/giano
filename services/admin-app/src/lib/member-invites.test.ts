import { describe, expect, it } from "vitest";
import {
	hasFingerprintOption,
	type InviteForm,
	invitesPatch,
} from "./member-invites";

const on: InviteForm = {
	memberInvites: true,
	inviteHours: "168",
	inviteFingerprintCheck: true,
};
const off: InviteForm = { ...on, memberInvites: false };
const supported = { fingerprintOption: true };

describe("the member-invite part of a tenant save", () => {
	it("sends nothing when nothing was changed", () => {
		expect(invitesPatch(on, on, supported)).toEqual({});
		expect(invitesPatch(off, off, supported)).toEqual({});
	});

	it("sends only the fingerprint check when only it changed, so invites another admin turned off stay off", () => {
		expect(
			invitesPatch({ ...on, inviteFingerprintCheck: false }, on, supported),
		).toEqual({ memberInvites: { fingerprintCheck: false } });
	});

	it("sends only the lifetime when only it changed", () => {
		expect(invitesPatch({ ...on, inviteHours: "24" }, on, supported)).toEqual({
			memberInvites: { ttlSeconds: 86400 },
		});
	});

	it("turns invites on with the ticked check, so one another admin turned off meanwhile is back on", () => {
		expect(invitesPatch(on, off, supported)).toEqual({
			memberInvites: { enabled: true, fingerprintCheck: true },
		});
	});

	it("turns invites on without the check only when the admin unticks it", () => {
		expect(
			invitesPatch({ ...on, inviteFingerprintCheck: false }, off, supported),
		).toEqual({ memberInvites: { enabled: true, fingerprintCheck: false } });
		// Already off when the form opened: left as stored, so a check turned on since stays on.
		const unchecked = { ...off, inviteFingerprintCheck: false };
		expect(
			invitesPatch({ ...unchecked, memberInvites: true }, unchecked, supported),
		).toEqual({ memberInvites: { enabled: true } });
	});

	it("sends only the switch when invites are turned off, whatever else was edited first", () => {
		expect(
			invitesPatch(
				{ ...off, inviteHours: "24", inviteFingerprintCheck: false },
				on,
				supported,
			),
		).toEqual({ memberInvites: { enabled: false } });
	});

	it("never sends the fingerprint check to a wallet-api from before the option", () => {
		expect(hasFingerprintOption({})).toBe(false);
		expect(
			hasFingerprintOption({ memberInvites: { enabled: true, ttlSeconds: 1 } }),
		).toBe(false);
		expect(
			hasFingerprintOption({
				memberInvites: { enabled: true, ttlSeconds: 1, fingerprintCheck: true },
			}),
		).toBe(true);
		const old = { fingerprintOption: false };
		expect(invitesPatch(on, off, old)).toEqual({
			memberInvites: { enabled: true },
		});
		expect(
			invitesPatch({ ...on, inviteFingerprintCheck: false }, on, old),
		).toEqual({});
	});
});
