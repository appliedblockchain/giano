import {
	ownerFingerprint,
	publicKeyOwnerBytes,
} from "@appliedblockchain/giano-wallet-core";
import type { Hex } from "viem";
import { describe, expect, it, vi } from "vitest";
import type { ManagementFlow } from "../../src/management/controller";
import {
	flowIs,
	type Harness,
	harness,
	settle,
	WALLET,
} from "../support/management-harness";

describe("enrollment registers the new passkey with no device hint (prefer-mobile-passkeys)", () => {
	/**
	 * A browser that answers registrations with a real P-256 key, recording what it was asked. The
	 * wallet runs with any preference: enrollment takes none, so the new passkey stays on this device.
	 */
	function enrollmentBrowser(h: Harness) {
		const keys: { x: Hex; y: Hex }[] = [];
		const create = vi.fn(async (_options: CredentialCreationOptions) => {
			const pair = await crypto.subtle.generateKey(
				{ name: "ECDSA", namedCurve: "P-256" },
				true,
				["sign", "verify"],
			);
			const raw = new Uint8Array(
				await crypto.subtle.exportKey("raw", pair.publicKey),
			);
			const hex = (bytes: Uint8Array) =>
				`0x${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}` as Hex;
			keys.push({ x: hex(raw.slice(1, 33)), y: hex(raw.slice(33)) });
			const spki = await crypto.subtle.exportKey("spki", pair.publicKey);
			return {
				id: "bmV3LXBhc3NrZXk",
				rawId: new Uint8Array([7, 7, 7]).buffer,
				type: "public-key",
				getClientExtensionResults: () => ({}),
				response: {
					clientDataJSON: new TextEncoder().encode("{}").buffer,
					attestationObject: new ArrayBuffer(0),
					getPublicKey: () => spki,
					getTransports: () => ["internal"],
				},
			};
		});
		const get = vi.fn();
		Object.defineProperty(globalThis.navigator, "credentials", {
			value: { create, get },
			configurable: true,
		});
		const challenge = new Uint8Array(32).fill(7);
		vi.mocked(h.api.claimPendingAddition).mockResolvedValue({
			rpId: "wallet.example",
			challenge: btoa(String.fromCharCode(...challenge))
				.replace(/\+/g, "-")
				.replace(/\//g, "_")
				.replace(/=+$/, ""),
			pendingAdditionId: "slot-1",
			walletAddress: WALLET,
		} as never);
		// wallet-api echoes the key the device created
		vi.mocked(h.api.fillPendingAddition).mockImplementation(
			async () => ({ ok: true, publicKey: keys[keys.length - 1] }) as never,
		);
		const expectUnhinted = () => {
			expect(create).toHaveBeenCalledOnce();
			const options = create.mock.calls[0][0].publicKey as unknown as Record<
				string,
				unknown
			>;
			expect(options).not.toHaveProperty("hints");
			expect(new Uint8Array(options.challenge as Uint8Array)).toEqual(
				challenge,
			);
			expect(options.authenticatorSelection).toMatchObject({
				userVerification: "required",
				residentKey: "required",
			});
			expect(options.authenticatorSelection).not.toHaveProperty(
				"authenticatorAttachment",
			);
			expect(get).not.toHaveBeenCalled();
		};
		const fingerprintOfCreated = () =>
			ownerFingerprint(publicKeyOwnerBytes(keys[0].x, keys[0].y));
		return { create, expectUnhinted, fingerprintOfCreated };
	}

	it("adding a passkey on this device: no hint, and the fingerprint consent still comes before any owner signature", async () => {
		const h = harness({ realDeposit: true });
		const browser = enrollmentBrowser(h);
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));

		browser.expectUnhinted();
		const confirm = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "add"; step: "confirm-fingerprint" }
		>;
		expect(confirm.fingerprint).toBe(browser.fingerprintOfCreated());
		// Nothing is signed or sent until the user confirms the fingerprint.
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);

		confirm.approve();
		await settle(() => h.events.some((event) => event.startsWith("send:")));
		// The authorising owner signature goes through the chain's provider, which applies the
		// wallet's preference; the enrollment ceremony is not repeated.
		expect(h.runtimeFor(31337).provider.request).toHaveBeenCalledWith(
			expect.objectContaining({ method: "eth_sendTransaction" }),
		);
		expect(browser.create).toHaveBeenCalledOnce();
	});

	it("claiming an addition on the new device: no hint, and the fingerprint to compare is the created key's", async () => {
		const h = harness({ session: null, realDeposit: true });
		const browser = enrollmentBrowser(h);
		h.controller.startClaimOnThisDevice("AB3D9KFM");
		const input = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "claim"; step: "input" }
		>;
		input.submit();
		await settle(flowIs(h, "claim", "deposited"));

		browser.expectUnhinted();
		expect(h.api.claimPendingAddition).toHaveBeenCalledWith({
			claimCode: "AB3D9KFM",
		});
		expect(
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ type: "claim"; step: "deposited" }
				>
			).fingerprint,
		).toBe(browser.fingerprintOfCreated());
	});
});
