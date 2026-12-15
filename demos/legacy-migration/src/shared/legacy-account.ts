import {
	type Address,
	type Chain,
	type Client,
	encodeFunctionData,
	type Hex,
	type Transport,
} from "viem";
import {
	entryPoint07Abi,
	entryPoint07Address,
	getUserOperationHash,
	type SmartAccount,
	toSmartAccount,
} from "viem/account-abstraction";
import { readContract } from "viem/actions";
import { factoryAbi, walletAbi } from "./abis";
import {
	encodeWebAuthnAuth,
	ownerBytesOf,
	type PasskeyOwner,
	type PasskeySign,
	STUB_ASSERTION,
	wrapSignature,
} from "./webauthn";

/**
 * The embedded first-generation wallet, as a viem smart account: a Giano account on EntryPoint v0.7,
 * owned by one passkey, deployed by the first-generation factory on its first operation. This is the
 * client's own wallet code, not Giano's SDK: Next Gen Giano is reached only through the connector.
 */
export async function toLegacyGianoAccount(parameters: {
	client: Client<Transport, Chain, undefined>;
	factory: Address;
	owner: PasskeyOwner;
	sign: PasskeySign;
	/** Called with each signature's user-verification flag, for the activity log. */
	onSigned?: (assertion: Awaited<ReturnType<PasskeySign>>) => void;
}): Promise<SmartAccount> {
	const { client, factory, owner, sign } = parameters;
	const ownerBytes = ownerBytesOf(owner);
	let address: Address | undefined;
	const entryPoint = {
		abi: entryPoint07Abi,
		address: entryPoint07Address,
		version: "0.7",
	} as const;

	return toSmartAccount({
		client,
		entryPoint,
		async getAddress() {
			address ??= await readContract(client, {
				address: factory,
				abi: factoryAbi,
				functionName: "getAddress",
				args: [[ownerBytes], 0n],
			});
			return address;
		},
		async getFactoryArgs() {
			return {
				factory,
				factoryData: encodeFunctionData({
					abi: factoryAbi,
					functionName: "createAccount",
					args: [[ownerBytes], 0n],
				}),
			};
		},
		async encodeCalls(calls) {
			const [first] = calls;
			if (calls.length === 1 && first)
				return encodeFunctionData({
					abi: walletAbi,
					functionName: "execute",
					args: [first.to, first.value ?? 0n, first.data ?? "0x"],
				});
			return encodeFunctionData({
				abi: walletAbi,
				functionName: "executeBatch",
				args: [
					calls.map((call) => ({
						target: call.to,
						value: call.value ?? 0n,
						data: call.data ?? "0x",
					})),
				],
			});
		},
		async getStubSignature() {
			return wrapSignature(ownerBytes, encodeWebAuthnAuth(STUB_ASSERTION));
		},
		async signUserOperation(userOperation) {
			const hash = getUserOperationHash({
				chainId: client.chain.id,
				entryPointAddress: entryPoint.address,
				entryPointVersion: entryPoint.version,
				userOperation: {
					...userOperation,
					sender: userOperation.sender ?? (await this.getAddress()),
				},
			});
			const assertion = await sign(hash);
			parameters.onSigned?.(assertion);
			return wrapSignature(ownerBytes, encodeWebAuthnAuth(assertion));
		},
		async signMessage() {
			throw new Error("the example signs user operations only");
		},
		async signTypedData() {
			throw new Error("the example signs user operations only");
		},
	});
}

/** The migration batch: add the Giano passkey as an owner, then switch to the Next Gen implementation. */
export function migrationCalls(params: {
	account: Address;
	newOwner: PasskeyOwner;
	nextGenImplementation: Address;
}): { to: Address; data: Hex }[] {
	return [
		{
			to: params.account,
			data: encodeFunctionData({
				abi: walletAbi,
				functionName: "addOwnerPublicKey",
				args: [params.newOwner.x, params.newOwner.y],
			}),
		},
		{
			to: params.account,
			data: encodeFunctionData({
				abi: walletAbi,
				functionName: "upgradeToAndCall",
				args: [params.nextGenImplementation, "0x"],
			}),
		},
	];
}
