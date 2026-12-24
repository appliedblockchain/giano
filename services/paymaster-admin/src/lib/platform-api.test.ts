import { afterEach, describe, expect, it, vi } from "vitest";
import {
	PlatformUnauthorized,
	platformApi,
	type SponsorshipSignerSwitched,
} from "./platform-api";

type Sent = { url: string; method: string; headers: Headers; body: unknown };

/** Stubs fetch with one answer, and records what the client sent. */
function answer(status: number, body: unknown): Sent[] {
	const sent: Sent[] = [];
	vi.stubGlobal(
		"fetch",
		vi.fn(async (input: string, init?: RequestInit) => {
			sent.push({
				url: input,
				method: init?.method ?? "GET",
				headers: new Headers(init?.headers),
				body: init?.body ? JSON.parse(String(init.body)) : undefined,
			});
			return new Response(JSON.stringify(body), {
				status,
				headers: { "content-type": "application/json" },
			});
		}),
	);
	return sent;
}

const KEY_ARN =
	"arn:aws:kms:eu-west-2:123456789012:key/0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";
const NEW = "0x00000000000000000000000000000000000000b2";

const switched: SponsorshipSignerSwitched = {
	environmentChoosesSigner: false,
	version: 4,
	signer: {
		kind: "hsm",
		keyRef: KEY_ARN,
		address: NEW,
		source: "stored",
		updatedAt: "2026-12-14T12:00:00.000Z",
		updatedBy:
			"platform-admin:alice:0x00000000000000000000000000000000000000a1",
	},
	signerMissing: null,
	health: "ok",
	chains: [
		{
			chainId: 8453,
			name: "Base",
			paymaster: "0x00000000000000000000000000000000000000c3",
			registered: true,
		},
	],
	local: { available: false, address: null },
	previous: null,
	unconfirmedChains: [],
};

describe("platformApi sponsorship signer", () => {
	afterEach(() => vi.unstubAllGlobals());

	it("switches with the version in If-Match and the key in the body", async () => {
		const sent = answer(200, switched);
		const result = await platformApi("token").switchSponsorshipSigner(3, {
			kind: "hsm",
			keyRef: KEY_ARN,
		});

		expect(result).toEqual({ ok: true, value: switched });
		expect(sent).toHaveLength(1);
		expect(sent[0].method).toBe("PUT");
		expect(sent[0].url).toBe("/api/v1/platform/sponsorship-signer");
		expect(sent[0].headers.get("if-match")).toBe('"3"');
		expect(sent[0].headers.get("authorization")).toBe("Bearer token");
		expect(sent[0].body).toEqual({ kind: "hsm", keyRef: KEY_ARN });
	});

	it("sends If-Match 0 for the first switch, and only the kind for the local key", async () => {
		const sent = answer(200, switched);
		await platformApi("token").switchSponsorshipSigner(0, { kind: "local" });

		expect(sent[0].headers.get("if-match")).toBe('"0"');
		expect(sent[0].body).toEqual({ kind: "local" });
	});

	it("returns a 412 as a refusal with wallet-api's code, message and version", async () => {
		answer(412, {
			error: "version-mismatch",
			message:
				"the sponsorship signer is at version 4, not 3: someone else changed it. Reload and try again",
			version: 4,
		});
		const result = await platformApi("token").switchSponsorshipSigner(3, {
			kind: "hsm",
			keyRef: KEY_ARN,
		});

		expect(result).toEqual({
			ok: false,
			error: {
				status: 412,
				error: "version-mismatch",
				message:
					"the sponsorship signer is at version 4, not 3: someone else changed it. Reload and try again",
				version: 4,
			},
		});
	});

	it("returns a 422 as a refusal that names the chains the key is not a signer on", async () => {
		const refusal = {
			error: "not-a-signer",
			message: `the key's address ${NEW} is not a signer on chain 8453 (paymaster 0x00000000000000000000000000000000000000c3): add it in the Paymaster tab first`,
			address: NEW,
			chains: [
				{
					chainId: 8453,
					paymaster: "0x00000000000000000000000000000000000000c3",
				},
			],
		};
		answer(422, refusal);
		const result = await platformApi("token").switchSponsorshipSigner(3, {
			kind: "hsm",
			keyRef: KEY_ARN,
		});

		expect(result).toEqual({ ok: false, error: { status: 422, ...refusal } });
	});

	it("raises a 401 as the end of the session", async () => {
		answer(401, { error: "unauthorized", message: "session expired" });
		await expect(
			platformApi("token").switchSponsorshipSigner(3, { kind: "local" }),
		).rejects.toBeInstanceOf(PlatformUnauthorized);
	});

	it("pages every history with the cursor, never with before", async () => {
		const sent = answer(200, { entries: [], nextCursor: null });
		const api = platformApi("token");
		await api.history("acme");
		await api.history("acme", "c1");
		await api.platformAdminHistory();
		await api.platformAdminHistory("c2");
		await api.chainPolicyHistory(31337);
		await api.chainPolicyHistory(31337, "c 3");
		expect(sent.map(({ method, url }) => `${method} ${url}`)).toEqual([
			"GET /api/v1/platform/tenants/acme/history",
			"GET /api/v1/platform/tenants/acme/history?cursor=c1",
			"GET /api/v1/platform/admins/history",
			"GET /api/v1/platform/admins/history?cursor=c2",
			"GET /api/v1/platform/chain-policies/31337/history",
			"GET /api/v1/platform/chain-policies/31337/history?cursor=c%203",
		]);
		const page = await api.platformAdminHistory();
		expect(page).toEqual({
			ok: true,
			value: { entries: [], nextCursor: null },
		});
	});

	it("reads the view, checks a key and pages the history on their own paths", async () => {
		const sent = answer(200, {});
		const api = platformApi("token");
		await api.sponsorshipSigner();
		await api.checkSponsorshipSigner({ kind: "hsm", keyRef: KEY_ARN });
		await api.sponsorshipSignerHistory();
		await api.sponsorshipSignerHistory("0f0e0d0c-0b0a-4908-8706-050403020100");

		expect(sent.map(({ method, url }) => `${method} ${url}`)).toEqual([
			"GET /api/v1/platform/sponsorship-signer",
			"POST /api/v1/platform/sponsorship-signer/check",
			"GET /api/v1/platform/sponsorship-signer/history",
			"GET /api/v1/platform/sponsorship-signer/history?cursor=0f0e0d0c-0b0a-4908-8706-050403020100",
		]);
		expect(sent[1].body).toEqual({ kind: "hsm", keyRef: KEY_ARN });
		expect(sent[1].headers.get("if-match")).toBeNull();
	});
});
