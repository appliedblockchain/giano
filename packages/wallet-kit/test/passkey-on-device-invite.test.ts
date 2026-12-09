import { afterEach, describe, expect, it } from "vitest";
import {
	INVITE_JOIN_WINDOW_MS,
	inviteJoinOnDevice,
	recordInviteJoin,
} from "../src/passkey-on-device";

const TOKEN = "test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx";

describe("the record of an invite this device joined", () => {
	afterEach(() => localStorage.removeItem("giano:invite-joins"));

	it("keeps the label while the record is in its window", async () => {
		await recordInviteJoin(TOKEN, "AAAA-BBBB-CCCC-DDDD", "Maria", 1_000);
		expect(await inviteJoinOnDevice(TOKEN, 2_000)).toEqual({
			fingerprint: "AAAA-BBBB-CCCC-DDDD",
			label: "Maria",
		});
	});

	it("deletes a record past its window when it is read, label and all", async () => {
		await recordInviteJoin(TOKEN, "AAAA-BBBB-CCCC-DDDD", "Maria", 1_000);
		expect(
			await inviteJoinOnDevice(TOKEN, 1_000 + INVITE_JOIN_WINDOW_MS + 1),
		).toBeNull();
		expect(localStorage.getItem("giano:invite-joins")).toBeNull();
	});
});
