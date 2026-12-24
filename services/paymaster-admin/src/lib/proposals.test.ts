import {
	GianoTimelockClient,
	PAYMASTER_ROLES,
	type PaymasterPublicClient,
} from "@appliedblockchain/giano-paymaster-sdk";
import { describe, expect, it } from "vitest";
import {
	buildProposal,
	type ProposalRequest,
	requestCalls,
	requestFunction,
} from "./proposals";

const FROM = "0x1111111111111111111111111111111111111111";
const TO = "0x2222222222222222222222222222222222222222";

describe("buildProposal for a rotation", () => {
	it("proposes one operation: the grant to the new holder, then the revoke from the old one", async () => {
		const proposed: unknown[] = [];
		const timelock = {
			paymasterCall: (functionName: string, args: readonly unknown[]) => ({
				functionName,
				args,
			}),
			propose: async (calls: unknown[], options?: unknown) => {
				proposed.push(calls);
				return { calls, options };
			},
		} as unknown as GianoTimelockClient;

		await buildProposal(timelock, [
			{ kind: "rotateRole", role: "PAUSER_ROLE", from: FROM, to: TO },
		]);

		expect(proposed).toEqual([
			[
				{ functionName: "grantRole", args: [PAYMASTER_ROLES.PAUSER_ROLE, TO] },
				{
					functionName: "revokeRole",
					args: [PAYMASTER_ROLES.PAUSER_ROLE, FROM],
				},
			],
		]);
	});

	it("waits the grant's delay, since the operation is gated as grantRole", () => {
		expect(
			requestFunction({
				kind: "rotateRole",
				role: "PAUSER_ROLE",
				from: FROM,
				to: TO,
			}),
		).toBe("grantRole");
	});
});

describe("requestCalls", () => {
	const ACCOUNT = "0x00000000000000000000000000000000000000C3";
	const TENANT = "0x11111111222233334444555555555555";
	const timelock = new GianoTimelockClient({
		address: "0x00000000000000000000000000000000000000A1",
		paymaster: "0x00000000000000000000000000000000000000b2",
		publicClient: {} as PaymasterPublicClient,
	});
	const calls = (request: ProposalRequest) => requestCalls(timelock, request);

	it("pins the calldata of every kind of request", () => {
		// Recorded before the console built its calls from the SDK's catalogue: the same bytes.
		const requests: ProposalRequest[] = [
			{ kind: "setDefaultFee", feeWei: 7n },
			{ kind: "setTenantFee", tenantId: TENANT, hasOverride: true, feeWei: 5n },
			{
				kind: "setTenantWithdrawAddress",
				tenantId: TENANT,
				withdrawAddress: ACCOUNT,
			},
			{ kind: "upgradeToAndCall", implementation: ACCOUNT, data: "0x1234" },
			{ kind: "grantRole", role: "PAUSER_ROLE", account: ACCOUNT },
			{ kind: "revokeRole", role: "UPGRADER_ROLE", account: ACCOUNT },
			{ kind: "rotateRole", role: "FEE_ADMIN_ROLE", from: FROM, to: TO },
			{ kind: "updateDelay", seconds: 99n },
			{
				kind: "setFunctionDelay",
				functionName: "setDefaultFee",
				selector: "0xc48e35da",
				seconds: 3n,
			},
			{ kind: "grantTimelockRole", role: "PROPOSER_ROLE", account: ACCOUNT },
			{ kind: "revokeTimelockRole", role: "EXECUTOR_ROLE", account: ACCOUNT },
		];
		expect(
			requests.map((request) => [request.kind, calls(request)]),
		).toMatchInlineSnapshot(`
			[
			  [
			    "setDefaultFee",
			    [
			      {
			        "data": "0xc48e35da0000000000000000000000000000000000000000000000000000000000000007",
			        "target": "0x00000000000000000000000000000000000000b2",
			      },
			    ],
			  ],
			  [
			    "setTenantFee",
			    [
			      {
			        "data": "0x1c49786b111111112222333344445555555555550000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000005",
			        "target": "0x00000000000000000000000000000000000000b2",
			      },
			    ],
			  ],
			  [
			    "setTenantWithdrawAddress",
			    [
			      {
			        "data": "0x62d87427111111112222333344445555555555550000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c3",
			        "target": "0x00000000000000000000000000000000000000b2",
			      },
			    ],
			  ],
			  [
			    "upgradeToAndCall",
			    [
			      {
			        "data": "0x4f1ef28600000000000000000000000000000000000000000000000000000000000000c3000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000021234000000000000000000000000000000000000000000000000000000000000",
			        "target": "0x00000000000000000000000000000000000000b2",
			      },
			    ],
			  ],
			  [
			    "grantRole",
			    [
			      {
			        "data": "0x2f2ff15d65fb750f54de9b6ed469e7853ab195ae926c0f5883d4e00ef65f784819b2262800000000000000000000000000000000000000000000000000000000000000c3",
			        "target": "0x00000000000000000000000000000000000000b2",
			      },
			    ],
			  ],
			  [
			    "revokeRole",
			    [
			      {
			        "data": "0xd547741fa02f3509eff99e9e133af5b41e7ef81eab8a3dc12bce1aaf2c72228e275b694e00000000000000000000000000000000000000000000000000000000000000c3",
			        "target": "0x00000000000000000000000000000000000000b2",
			      },
			    ],
			  ],
			  [
			    "rotateRole",
			    [
			      {
			        "data": "0x2f2ff15dd18d30c14b25f23dcc0ad7828c9220c6427ed8c75793eba42aa886e0547e15750000000000000000000000002222222222222222222222222222222222222222",
			        "target": "0x00000000000000000000000000000000000000b2",
			      },
			      {
			        "data": "0xd547741fd18d30c14b25f23dcc0ad7828c9220c6427ed8c75793eba42aa886e0547e15750000000000000000000000001111111111111111111111111111111111111111",
			        "target": "0x00000000000000000000000000000000000000b2",
			      },
			    ],
			  ],
			  [
			    "updateDelay",
			    [
			      {
			        "data": "0x64d623530000000000000000000000000000000000000000000000000000000000000063",
			        "target": "0x00000000000000000000000000000000000000A1",
			      },
			    ],
			  ],
			  [
			    "setFunctionDelay",
			    [
			      {
			        "data": "0xaa95143000000000000000000000000000000000000000000000000000000000000000b2c48e35da000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003",
			        "target": "0x00000000000000000000000000000000000000A1",
			      },
			    ],
			  ],
			  [
			    "grantTimelockRole",
			    [
			      {
			        "data": "0x2f2ff15db09aa5aeb3702cfd50b6b62bc4532604938f21248a27a1d5ca736082b6819cc100000000000000000000000000000000000000000000000000000000000000c3",
			        "target": "0x00000000000000000000000000000000000000A1",
			      },
			    ],
			  ],
			  [
			    "revokeTimelockRole",
			    [
			      {
			        "data": "0xd547741fd8aa0f3194971a2a116679f7c2090f6939c8d4e01a2a8d7e41d55e5351469e6300000000000000000000000000000000000000000000000000000000000000c3",
			        "target": "0x00000000000000000000000000000000000000A1",
			      },
			    ],
			  ],
			]
		`);
	});

	it("sends the fee as the form gave it when the override is cleared", () => {
		const cleared = (feeWei: bigint) =>
			calls({
				kind: "setTenantFee",
				tenantId: TENANT,
				hasOverride: false,
				feeWei,
			})[0].data;
		expect(cleared(5n).endsWith("5")).toBe(true);
		expect(cleared(5n)).not.toBe(cleared(0n));
	});

	it("uses the selector the request carries for a function's delay", () => {
		const [call] = calls({
			kind: "setFunctionDelay",
			functionName: "setDefaultFee",
			selector: "0xdeadbeef",
			seconds: 3n,
		});
		expect(call.target).toBe(timelock.address);
		expect(call.data).toContain("deadbeef");
	});
});
