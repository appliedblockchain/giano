import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
	type AppUser,
	checkAddress,
	connectParamsFor,
	INITIAL_APP_STATE,
	linkAddress,
	signOutOf,
} from "../src/lib/app-users.ts";

const A = "0xAAaAAAAAaaaaaAAaaAAAaaAaAaaaaaaaaAaAAAaa";
const B = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ana: AppUser = { id: "ana", name: "Ana", address: A };
const ben: AppUser = { id: "ben", name: "Ben" };

describe("connectParamsFor", () => {
	it("asks for the account on record, and for a new one when there is none", () => {
		assert.deepEqual(connectParamsFor(ana, "auto"), {
			passkeyUserName: "Ana",
			loginHint: A,
		});
		assert.deepEqual(connectParamsFor(ben, "auto"), {
			passkeyUserName: "Ben",
			prompt: "create",
		});
	});

	it("sends only what the chosen mode names", () => {
		assert.deepEqual(connectParamsFor(ana, "none"), { passkeyUserName: "Ana" });
		assert.deepEqual(connectParamsFor(ben, "login-hint"), {
			passkeyUserName: "Ben",
		});
		assert.equal(connectParamsFor(ana, "create").loginHint, undefined);
		assert.equal(
			connectParamsFor(ana, "select-account").prompt,
			"select_account",
		);
	});
});

describe("checkAddress", () => {
	it("accepts the account on record in any letter case, and a new user's own", () => {
		assert.deepEqual(checkAddress([ana, ben], ana, A.toLowerCase()), {
			ok: true,
		});
		assert.deepEqual(checkAddress([ana, ben], ben, B), { ok: true });
	});

	it("refuses another user's account, also at sign-up", () => {
		const check = checkAddress([ana, ben], ben, A.toLowerCase());
		assert.match(check.ok ? "" : check.reason, /belongs to Ana/);
	});

	it("refuses an account that is not the one on record", () => {
		assert.equal(checkAddress([ana, ben], ana, B).ok, false);
	});
});

it("linkAddress records the account for that user alone", () => {
	const { users } = linkAddress(INITIAL_APP_STATE, "ben", B);
	assert.deepEqual(
		users.map(({ address }) => address),
		[undefined, B],
	);
});

it("signOutOf finds signOut, and nothing on an older connector", async () => {
	assert.equal(signOutOf({ disconnect() {} }), undefined);
	const provider = {
		ended: true,
		async signOut() {
			return { ended: this.ended };
		},
	};
	assert.deepEqual(await signOutOf(provider)?.(), { ended: true });
});
