import {
	gianoPaymasterAbi,
	gianoTimelockAbi,
	paymasterSelector,
} from "@appliedblockchain/giano-contracts";
import { type Address, decodeFunctionData, type Hex } from "viem";
import { describe, expect, it } from "vitest";
import {
	encodeTimelockCall,
	GianoTimelockClient,
	PAYMASTER_ROLES,
	type PaymasterPublicClient,
	TIMELOCK_ROLES,
	type TimelockCallSpec,
	timelockCalls,
	toTenantId,
} from "../src";

const PAYMASTER: Address = "0x00000000000000000000000000000000000000b2";
const TIMELOCK: Address = "0x00000000000000000000000000000000000000A1";
const ACCOUNT: Address = "0x00000000000000000000000000000000000000C3";
const TENANT = "11111111-2222-3333-4444-555555555555";
const TENANT_HEX = toTenantId(TENANT);
const SALT = `0x${"ab".repeat(32)}` as Hex;
const targets = { paymaster: PAYMASTER, timelock: TIMELOCK };

/** Every builder, with arguments that exercise it. The order is the catalogue's. */
const BUILT: Record<keyof typeof timelockCalls, TimelockCallSpec> = {
	setDefaultFee: timelockCalls.setDefaultFee(123456789n),
	setTenantFee: timelockCalls.setTenantFee(TENANT, true, 5n),
	setTenantWithdrawAddress: timelockCalls.setTenantWithdrawAddress(
		TENANT,
		ACCOUNT,
	),
	grantRole: timelockCalls.grantRole("PAUSER_ROLE", ACCOUNT),
	revokeRole: timelockCalls.revokeRole("FEE_ADMIN_ROLE", ACCOUNT),
	upgradeToAndCall: timelockCalls.upgradeToAndCall(ACCOUNT, "0x1234"),
	updateDelay: timelockCalls.updateDelay(7200n),
	setFunctionDelay: timelockCalls.setFunctionDelay(
		PAYMASTER,
		paymasterSelector("setDefaultFee"),
		86_400n,
	),
	grantTimelockRole: timelockCalls.grantTimelockRole("PROPOSER_ROLE", ACCOUNT),
	revokeTimelockRole: timelockCalls.revokeTimelockRole(
		"CANCELLER_ROLE",
		ACCOUNT,
	),
};

/** A timelock client over a chain that answers only what `propose` and `decodeCall` ask. */
const client = () =>
	new GianoTimelockClient({
		address: TIMELOCK,
		paymaster: PAYMASTER,
		publicClient: {
			getChainId: async () => 31337,
			readContract: async ({ functionName }: { functionName: string }) =>
				functionName === "getOperationState" ? 0 : 60n,
			getBlock: async () => ({ timestamp: 1n }),
		} as unknown as PaymasterPublicClient,
	});

describe("timelockCalls", () => {
	it("names the contract, the function and the arguments of each call", () => {
		expect(BUILT).toEqual({
			setDefaultFee: {
				contract: "paymaster",
				functionName: "setDefaultFee",
				args: [123456789n],
			},
			setTenantFee: {
				contract: "paymaster",
				functionName: "setTenantFee",
				args: [TENANT_HEX, true, 5n],
			},
			setTenantWithdrawAddress: {
				contract: "paymaster",
				functionName: "setTenantWithdrawAddress",
				args: [TENANT_HEX, ACCOUNT],
			},
			grantRole: {
				contract: "paymaster",
				functionName: "grantRole",
				args: [PAYMASTER_ROLES.PAUSER_ROLE, ACCOUNT],
			},
			revokeRole: {
				contract: "paymaster",
				functionName: "revokeRole",
				args: [PAYMASTER_ROLES.FEE_ADMIN_ROLE, ACCOUNT],
			},
			upgradeToAndCall: {
				contract: "paymaster",
				functionName: "upgradeToAndCall",
				args: [ACCOUNT, "0x1234"],
			},
			updateDelay: {
				contract: "timelock",
				functionName: "updateDelay",
				args: [7200n],
			},
			setFunctionDelay: {
				contract: "timelock",
				functionName: "setFunctionDelay",
				args: [PAYMASTER, paymasterSelector("setDefaultFee"), 86_400n],
			},
			grantTimelockRole: {
				contract: "timelock",
				functionName: "grantRole",
				args: [TIMELOCK_ROLES.PROPOSER_ROLE, ACCOUNT],
			},
			revokeTimelockRole: {
				contract: "timelock",
				functionName: "revokeRole",
				args: [TIMELOCK_ROLES.CANCELLER_ROLE, ACCOUNT],
			},
		});
	});

	it("encodes the fee as given when the override is cleared", () => {
		// The builder does not normalise: `proposeSetTenantFee` zeroes the fee itself (below), and a
		// caller that passes the fee through gets the calldata it asked for.
		expect(timelockCalls.setTenantFee(TENANT, false, 5n).args).toEqual([
			TENANT_HEX,
			false,
			5n,
		]);
	});

	it("pins the calldata of every call", () => {
		// Recorded from the encoders each `propose*` method had before the catalogue existed. A change
		// here changes the id of every operation proposed with the same salt.
		expect(
			Object.fromEntries(
				Object.entries(BUILT).map(([name, call]) => [
					name,
					encodeTimelockCall(call, targets),
				]),
			),
		).toMatchInlineSnapshot(`
			{
			  "grantRole": {
			    "data": "0x2f2ff15d65fb750f54de9b6ed469e7853ab195ae926c0f5883d4e00ef65f784819b2262800000000000000000000000000000000000000000000000000000000000000c3",
			    "target": "0x00000000000000000000000000000000000000b2",
			  },
			  "grantTimelockRole": {
			    "data": "0x2f2ff15db09aa5aeb3702cfd50b6b62bc4532604938f21248a27a1d5ca736082b6819cc100000000000000000000000000000000000000000000000000000000000000c3",
			    "target": "0x00000000000000000000000000000000000000A1",
			  },
			  "revokeRole": {
			    "data": "0xd547741fd18d30c14b25f23dcc0ad7828c9220c6427ed8c75793eba42aa886e0547e157500000000000000000000000000000000000000000000000000000000000000c3",
			    "target": "0x00000000000000000000000000000000000000b2",
			  },
			  "revokeTimelockRole": {
			    "data": "0xd547741ffd643c72710c63c0180259aba6b2d05451e3591a24e58b62239378085726f78300000000000000000000000000000000000000000000000000000000000000c3",
			    "target": "0x00000000000000000000000000000000000000A1",
			  },
			  "setDefaultFee": {
			    "data": "0xc48e35da00000000000000000000000000000000000000000000000000000000075bcd15",
			    "target": "0x00000000000000000000000000000000000000b2",
			  },
			  "setFunctionDelay": {
			    "data": "0xaa95143000000000000000000000000000000000000000000000000000000000000000b2c48e35da000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000015180",
			    "target": "0x00000000000000000000000000000000000000A1",
			  },
			  "setTenantFee": {
			    "data": "0x1c49786b111111112222333344445555555555550000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000005",
			    "target": "0x00000000000000000000000000000000000000b2",
			  },
			  "setTenantWithdrawAddress": {
			    "data": "0x62d87427111111112222333344445555555555550000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c3",
			    "target": "0x00000000000000000000000000000000000000b2",
			  },
			  "updateDelay": {
			    "data": "0x64d623530000000000000000000000000000000000000000000000000000000000001c20",
			    "target": "0x00000000000000000000000000000000000000A1",
			  },
			  "upgradeToAndCall": {
			    "data": "0x4f1ef28600000000000000000000000000000000000000000000000000000000000000c3000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000021234000000000000000000000000000000000000000000000000000000000000",
			    "target": "0x00000000000000000000000000000000000000b2",
			  },
			}
		`);
	});

	it("encodes each call so the contract's own ABI decodes it back", () => {
		for (const call of Object.values(BUILT)) {
			const { target, data } = encodeTimelockCall(call, targets);
			expect(target).toBe(call.contract === "paymaster" ? PAYMASTER : TIMELOCK);
			expect(
				decodeFunctionData({
					abi:
						call.contract === "paymaster"
							? gianoPaymasterAbi
							: gianoTimelockAbi,
					data,
				}),
			).toEqual({ functionName: call.functionName, args: call.args });
		}
	});
});

describe("GianoTimelockClient over the catalogue", () => {
	it("proposes the catalogue's call from each propose method, with the same id", async () => {
		const timelock = client();
		const options = { salt: SALT };
		const proposals = {
			setDefaultFee: await timelock.proposeSetDefaultFee(123456789n, options),
			setTenantFee: await timelock.proposeSetTenantFee(
				TENANT,
				true,
				5n,
				options,
			),
			setTenantWithdrawAddress: await timelock.proposeSetTenantWithdrawAddress(
				TENANT,
				ACCOUNT,
				options,
			),
			grantRole: await timelock.proposeGrantRole(
				"PAUSER_ROLE",
				ACCOUNT,
				options,
			),
			revokeRole: await timelock.proposeRevokeRole(
				"FEE_ADMIN_ROLE",
				ACCOUNT,
				options,
			),
			upgradeToAndCall: await timelock.proposeUpgrade(
				ACCOUNT,
				"0x1234",
				options,
			),
			updateDelay: await timelock.proposeUpdateDelay(7200n, options),
			setFunctionDelay: await timelock.proposeSetFunctionDelay(
				"setDefaultFee",
				86_400n,
				options,
			),
			grantTimelockRole: await timelock.proposeGrantTimelockRole(
				"PROPOSER_ROLE",
				ACCOUNT,
				options,
			),
			revokeTimelockRole: await timelock.proposeRevokeTimelockRole(
				"CANCELLER_ROLE",
				ACCOUNT,
				options,
			),
		} satisfies Record<keyof typeof timelockCalls, unknown>;

		for (const [name, proposal] of Object.entries(proposals)) {
			expect(
				proposal.calls.map(({ target, data }) => ({ target, data })),
				name,
			).toEqual([
				encodeTimelockCall(BUILT[name as keyof typeof BUILT], targets),
			]);
		}
		expect(
			Object.fromEntries(
				Object.entries(proposals).map(([name, proposal]) => [
					name,
					{ id: proposal.id, summary: proposal.summary },
				]),
			),
		).toMatchInlineSnapshot(`
			{
			  "grantRole": {
			    "id": "0xeb772bb37742d18295b6fe4bdf7425a4e3594ab69f7efbbb080650f17feee0ae",
			    "summary": "grant PAUSER_ROLE on the paymaster to 0x00000000000000000000000000000000000000C3",
			  },
			  "grantTimelockRole": {
			    "id": "0x3b088a6732d55d893a790b73233c11eeb2b815828feaf1e9daefae807d1d6f53",
			    "summary": "grant PROPOSER_ROLE on the timelock to 0x00000000000000000000000000000000000000C3",
			  },
			  "revokeRole": {
			    "id": "0x1eabce724c226f0ab9bdf2fb9568475292dab369ec1a95000a741b19555a28c5",
			    "summary": "revoke FEE_ADMIN_ROLE on the paymaster from 0x00000000000000000000000000000000000000C3",
			  },
			  "revokeTimelockRole": {
			    "id": "0x846a8415d62174806132b5fc7b7ad2851cd5ee3811b1a4d7875e40be8584a0ec",
			    "summary": "revoke CANCELLER_ROLE on the timelock from 0x00000000000000000000000000000000000000C3",
			  },
			  "setDefaultFee": {
			    "id": "0xec54eb6cea8767e8d73cd622fdc1b2e08149ff88b04b3cb3e79b0b5f86a86e40",
			    "summary": "set the default fee to 0.000000000123456789 ETH",
			  },
			  "setFunctionDelay": {
			    "id": "0xd008378c69e40dc891c743e4a6a1291183a3f9454af8d827bf6323423d5525d1",
			    "summary": "set the delay of setDefaultFee to 1d",
			  },
			  "setTenantFee": {
			    "id": "0xf3bcb002471213a69a15ceb5d992414f7aeaf88ca640c6962c5bd36ca0bce228",
			    "summary": "set tenant 11111111-2222-3333-4444-555555555555's fee to 0.000000000000000005 ETH",
			  },
			  "setTenantWithdrawAddress": {
			    "id": "0x66fd105549f61238f39e4de2d28a6cd71081109a76e67897ac47ada56648e267",
			    "summary": "point tenant 11111111-2222-3333-4444-555555555555's withdrawals at 0x00000000000000000000000000000000000000C3",
			  },
			  "updateDelay": {
			    "id": "0xd15b980dcf7e52439185059b76432cf603eedcecc6dcb4fdca5caca989f992de",
			    "summary": "set the timelock's minimum delay to 2h",
			  },
			  "upgradeToAndCall": {
			    "id": "0x059e87a978794a5c9b54bd6ce1984d2e3fdad8c41859b520331de4f9053b9750",
			    "summary": "upgrade the paymaster to 0x00000000000000000000000000000000000000C3 and call it",
			  },
			}
		`);
	});

	it("proposes a cleared fee override with a zero fee, whatever fee was passed", async () => {
		const proposal = await client().proposeSetTenantFee(TENANT, false, 5n);
		expect(proposal.decoded[0]?.args).toEqual([TENANT_HEX, false, 0n]);
		expect(proposal.summary).toBe(`clear tenant ${TENANT}'s fee override`);
	});

	it("describes a call with no builder, and falls back to the raw call for an unknown one", () => {
		const timelock = client();
		const renounce = timelock.paymasterCall("renounceRole", [
			PAYMASTER_ROLES.PAUSER_ROLE,
			ACCOUNT,
		]);
		expect(timelock.decodeCall(renounce.target, renounce.data)?.summary).toBe(
			`renounce PAUSER_ROLE on the paymaster (held by ${ACCOUNT})`,
		);
		const pause = timelock.paymasterCall("pause", []);
		expect(timelock.decodeCall(pause.target, pause.data)?.summary).toBe(
			"pause() on the paymaster",
		);
		const cancel = timelock.timelockCall("cancel", [SALT]);
		expect(timelock.decodeCall(cancel.target, cancel.data)?.summary).toBe(
			`cancel(${SALT}) on the timelock`,
		);
		// A delay for a selector that is not a timelocked paymaster function is named by its selector.
		const delay = timelock.timelockCall("setFunctionDelay", [
			ACCOUNT,
			"0x12345678",
			9n,
		]);
		expect(timelock.decodeCall(delay.target, delay.data)?.summary).toBe(
			`set the delay of 0x12345678 on ${ACCOUNT} to 9s`,
		);
	});
});
