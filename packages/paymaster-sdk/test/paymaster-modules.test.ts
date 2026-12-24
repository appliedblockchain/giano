import type { Address, Hex } from "viem";
import { describe, expect, it } from "vitest";
import { eventsAboutTenant } from "../src/paymaster/history";
import { requireImplementation } from "../src/paymaster/implementation";
import { slugsOf, toTenantView } from "../src/paymaster/tenants";
import { paymasterWrites } from "../src/paymaster/writes";
import { PAYMASTER_ROLES } from "../src/roles";
import { toTenantId } from "../src/tenant-id";
import type { Tenant } from "../src/types";

const ACCOUNT: Address = "0x00000000000000000000000000000000000000C3";
const TENANT = "11111111-2222-3333-4444-555555555555";
const OTHER = "99999999-2222-3333-4444-555555555555";
const ID = toTenantId(TENANT);

describe("paymasterWrites", () => {
	it("describes every write: function, arguments, operation and value", () => {
		// Recorded from what each client method sent before the list existed.
		expect({
			registerTenant: paymasterWrites.registerTenant(TENANT, ACCOUNT, "acme"),
			setTenantWithdrawAddress: paymasterWrites.setTenantWithdrawAddress(
				TENANT,
				ACCOUNT,
			),
			enable: paymasterWrites.setTenantEnabled(TENANT, true),
			disable: paymasterWrites.setTenantEnabled(TENANT, false),
			depositFor: paymasterWrites.depositFor(TENANT, 5n),
			withdrawTenant: paymasterWrites.withdrawTenant(TENANT, 5n, ACCOUNT),
			withdrawFees: paymasterWrites.withdrawFees(ACCOUNT, 9n),
			addSigner: paymasterWrites.addSigner(ACCOUNT),
			removeSigner: paymasterWrites.removeSigner(ACCOUNT),
			setDefaultFee: paymasterWrites.setDefaultFee(7n),
			setTenantFee: paymasterWrites.setTenantFee(TENANT, true, 5n),
			setPostOpGasAllowance: paymasterWrites.setPostOpGasAllowance(1000),
			setPenaltyBps: paymasterWrites.setPenaltyBps(100),
			pause: paymasterWrites.pause(),
			unpause: paymasterWrites.unpause(),
			addStake: paymasterWrites.addStake(5n, 60),
			unlockStake: paymasterWrites.unlockStake(),
			withdrawStake: paymasterWrites.withdrawStake(ACCOUNT),
			upgradeToAndCall: paymasterWrites.upgradeToAndCall(ACCOUNT, "0x12"),
			grantRole: paymasterWrites.grantRole("PAUSER_ROLE", ACCOUNT),
			revokeRole: paymasterWrites.revokeRole("PAUSER_ROLE", ACCOUNT),
			renounceRole: paymasterWrites.renounceRole("FEE_ADMIN_ROLE", ACCOUNT),
		}).toMatchInlineSnapshot(`
			{
			  "addSigner": {
			    "args": [
			      "0x00000000000000000000000000000000000000C3",
			    ],
			    "functionName": "addSigner",
			    "operation": "authorise sponsorship signer 0x00000000000000000000000000000000000000C3",
			    "value": undefined,
			  },
			  "addStake": {
			    "args": [
			      60,
			    ],
			    "functionName": "addStake",
			    "operation": "add stake",
			    "value": 5n,
			  },
			  "depositFor": {
			    "args": [
			      "0x11111111222233334444555555555555",
			    ],
			    "functionName": "depositFor",
			    "operation": "fund tenant 0x11111111222233334444555555555555",
			    "value": 5n,
			  },
			  "disable": {
			    "args": [
			      "0x11111111222233334444555555555555",
			      false,
			    ],
			    "functionName": "setTenantEnabled",
			    "operation": "disable tenant 0x11111111222233334444555555555555",
			    "value": undefined,
			  },
			  "enable": {
			    "args": [
			      "0x11111111222233334444555555555555",
			      true,
			    ],
			    "functionName": "setTenantEnabled",
			    "operation": "enable tenant 0x11111111222233334444555555555555",
			    "value": undefined,
			  },
			  "grantRole": {
			    "args": [
			      "0x65fb750f54de9b6ed469e7853ab195ae926c0f5883d4e00ef65f784819b22628",
			      "0x00000000000000000000000000000000000000C3",
			    ],
			    "functionName": "grantRole",
			    "operation": "grant PAUSER_ROLE to 0x00000000000000000000000000000000000000C3",
			    "value": undefined,
			  },
			  "pause": {
			    "args": [],
			    "functionName": "pause",
			    "operation": "pause the paymaster",
			    "value": undefined,
			  },
			  "registerTenant": {
			    "args": [
			      "0x11111111222233334444555555555555",
			      "0x00000000000000000000000000000000000000C3",
			      "acme",
			    ],
			    "functionName": "registerTenant",
			    "operation": "register tenant 0x11111111222233334444555555555555",
			    "value": undefined,
			  },
			  "removeSigner": {
			    "args": [
			      "0x00000000000000000000000000000000000000C3",
			    ],
			    "functionName": "removeSigner",
			    "operation": "revoke sponsorship signer 0x00000000000000000000000000000000000000C3",
			    "value": undefined,
			  },
			  "renounceRole": {
			    "args": [
			      "0xd18d30c14b25f23dcc0ad7828c9220c6427ed8c75793eba42aa886e0547e1575",
			      "0x00000000000000000000000000000000000000C3",
			    ],
			    "functionName": "renounceRole",
			    "operation": "renounce FEE_ADMIN_ROLE",
			    "value": undefined,
			  },
			  "revokeRole": {
			    "args": [
			      "0x65fb750f54de9b6ed469e7853ab195ae926c0f5883d4e00ef65f784819b22628",
			      "0x00000000000000000000000000000000000000C3",
			    ],
			    "functionName": "revokeRole",
			    "operation": "revoke PAUSER_ROLE from 0x00000000000000000000000000000000000000C3",
			    "value": undefined,
			  },
			  "setDefaultFee": {
			    "args": [
			      7n,
			    ],
			    "functionName": "setDefaultFee",
			    "operation": "set the default platform fee",
			    "value": undefined,
			  },
			  "setPenaltyBps": {
			    "args": [
			      100,
			    ],
			    "functionName": "setPenaltyBps",
			    "operation": "set the penalty basis points",
			    "value": undefined,
			  },
			  "setPostOpGasAllowance": {
			    "args": [
			      1000,
			    ],
			    "functionName": "setPostOpGasAllowance",
			    "operation": "set the post-op gas allowance",
			    "value": undefined,
			  },
			  "setTenantFee": {
			    "args": [
			      "0x11111111222233334444555555555555",
			      true,
			      5n,
			    ],
			    "functionName": "setTenantFee",
			    "operation": "set the fee override for tenant 0x11111111222233334444555555555555",
			    "value": undefined,
			  },
			  "setTenantWithdrawAddress": {
			    "args": [
			      "0x11111111222233334444555555555555",
			      "0x00000000000000000000000000000000000000C3",
			    ],
			    "functionName": "setTenantWithdrawAddress",
			    "operation": "set the withdrawal address for tenant 0x11111111222233334444555555555555",
			    "value": undefined,
			  },
			  "unlockStake": {
			    "args": [],
			    "functionName": "unlockStake",
			    "operation": "unlock the stake",
			    "value": undefined,
			  },
			  "unpause": {
			    "args": [],
			    "functionName": "unpause",
			    "operation": "unpause the paymaster",
			    "value": undefined,
			  },
			  "upgradeToAndCall": {
			    "args": [
			      "0x00000000000000000000000000000000000000C3",
			      "0x12",
			    ],
			    "functionName": "upgradeToAndCall",
			    "operation": "upgrade the paymaster",
			    "value": undefined,
			  },
			  "withdrawFees": {
			    "args": [
			      "0x00000000000000000000000000000000000000C3",
			      9n,
			    ],
			    "functionName": "withdrawFees",
			    "operation": "withdraw treasury fees",
			    "value": undefined,
			  },
			  "withdrawStake": {
			    "args": [
			      "0x00000000000000000000000000000000000000C3",
			    ],
			    "functionName": "withdrawStake",
			    "operation": "withdraw the stake",
			    "value": undefined,
			  },
			  "withdrawTenant": {
			    "args": [
			      "0x11111111222233334444555555555555",
			      5n,
			      "0x00000000000000000000000000000000000000C3",
			    ],
			    "functionName": "withdrawTenant",
			    "operation": "withdraw from tenant 0x11111111222233334444555555555555",
			    "value": undefined,
			  },
			}
		`);
	});

	it("sends a cleared fee override with a zero fee", () => {
		expect(paymasterWrites.setTenantFee(TENANT, false, 5n).args).toEqual([
			ID,
			false,
			0n,
		]);
	});

	it("carries value only on the two payable calls, also when it is zero", () => {
		expect(paymasterWrites.depositFor(TENANT, 0n).value).toBe(0n);
		expect(paymasterWrites.addStake(3n, 60).value).toBe(3n);
		expect(paymasterWrites.pause().value).toBeUndefined();
	});

	it("revokes and renounces DEFAULT_ADMIN_ROLE as the zero hash", () => {
		const zero = `0x${"00".repeat(32)}`;
		expect(
			paymasterWrites.revokeRole("DEFAULT_ADMIN_ROLE", ACCOUNT).args,
		).toEqual([zero, ACCOUNT]);
		expect(
			paymasterWrites.renounceRole("DEFAULT_ADMIN_ROLE", ACCOUNT).args,
		).toEqual([zero, ACCOUNT]);
		expect(paymasterWrites.grantRole("PAUSER_ROLE", ACCOUNT).args).toEqual([
			PAYMASTER_ROLES.PAUSER_ROLE,
			ACCOUNT,
		]);
	});

	it("refuses a tenant id that is not one before anything is sent", () => {
		expect(() => paymasterWrites.depositFor("not-a-tenant", 1n)).toThrow();
	});
});

describe("eventsAboutTenant", () => {
	type Event = Parameters<typeof eventsAboutTenant>[0][number] & {
		name: string;
	};
	const call = (args: readonly unknown[]) =>
		({ decoded: { args } }) as unknown as Event["call"];
	const event = (
		name: string,
		fields: Partial<Omit<Event, "name">> & { id?: string },
	): Event =>
		({
			name,
			kind: fields.kind ?? "TenantFeeSet",
			args: { id: fields.id, ...fields.args },
			tenant: fields.tenant,
			call: fields.call,
		}) as Event;
	const tenant = (id: Hex) => ({ id }) as Event["tenant"];
	const events: Event[] = [
		event("own", {
			tenant: tenant(ID.toUpperCase().replace("0X", "0x") as Hex),
		}),
		event("other", { tenant: tenant(toTenantId(OTHER)) }),
		event("scheduled for it", {
			kind: "CallScheduled",
			id: "op-1",
			call: call([ID, true, 5n]),
		}),
		event("scheduled for another", {
			kind: "CallScheduled",
			id: "op-2",
			call: call([toTenantId(OTHER), true, 5n]),
		}),
		event("cancel of its operation", { kind: "Cancelled", id: "op-1" }),
		event("cancel of another", { kind: "Cancelled", id: "op-2" }),
		event("cancel of one not read", { kind: "Cancelled", id: "op-3" }),
	];
	const names = (kept: readonly Event[]) => kept.map((each) => each.name);

	it("keeps the tenant's events, the calls that change it and their cancellations", () => {
		expect(names(eventsAboutTenant(events, TENANT))).toEqual([
			"own",
			"scheduled for it",
			"cancel of its operation",
		]);
	});

	it("keeps every cancellation when asked to", () => {
		expect(names(eventsAboutTenant(events, TENANT, true))).toEqual([
			"own",
			"scheduled for it",
			"cancel of its operation",
			"cancel of another",
			"cancel of one not read",
		]);
	});
});

describe("tenant views", () => {
	const record: Tenant = {
		registered: true,
		enabled: true,
		hasFeeOverride: false,
		withdrawAddress: ACCOUNT,
		balance: 1n,
		deficit: 0n,
		feeWeiOverride: 0n,
	};

	it("derives the status: deficit first, then disabled, then unfunded", () => {
		const status = (changes: Partial<Tenant>) =>
			toTenantView(ID, { ...record, ...changes }, 7n).status;
		expect(status({})).toBe("active");
		expect(status({ balance: 0n })).toBe("unfunded");
		expect(status({ enabled: false, balance: 0n })).toBe("disabled");
		expect(status({ enabled: false, deficit: 1n })).toBe("in-deficit");
		expect(toTenantView(ID, record, 7n)).toMatchObject({
			id: ID,
			uuid: TENANT,
			effectiveFeeWei: 7n,
		});
	});

	it("reads slugs from registration logs, skipping a log without one", () => {
		expect([
			...slugsOf([
				{ args: { tenantId: ID, slug: "first" } },
				{ args: { tenantId: toTenantId(OTHER) } },
				{ args: { slug: "no id" } },
				{ args: { tenantId: ID, slug: "" } },
			]),
		]).toEqual([[ID, ""]]);
	});
});

describe("requireImplementation", () => {
	it("returns the implementation, and refuses an empty slot", () => {
		expect(requireImplementation(ACCOUNT, ACCOUNT)).toBe(ACCOUNT);
		expect(() =>
			requireImplementation(
				ACCOUNT,
				"0x0000000000000000000000000000000000000000",
			),
		).toThrow(`${ACCOUNT} has no ERC-1967 implementation`);
	});
});
