import { BaseError, type Hex, http } from "viem";
import {
	createBundlerClient,
	entryPoint07Address,
} from "viem/account-abstraction";
import { toLegacyGianoAccount } from "../shared/legacy-account";
import type { AppConfig, User } from "../shared/types";
import { authenticatorFlags, type PasskeyAssertion } from "../shared/webauthn";
import { publicClientOf } from "./chain";
import { browserSigner } from "./passkey";

export type FirstGenResult =
	| { ok: true; userOpHash: Hex; transactionHash: Hex; userVerified: boolean }
	| { ok: false; error: string; userVerified: boolean | null };

/**
 * Sends calls from the user's embedded first-generation wallet: a v0.7 user operation signed by the
 * user's passkey on this origin and sent to the v0.7 bundler through the app's backend. The account
 * pays its own gas, so the gas limits are fixed rather than estimated.
 */
export async function sendFirstGen(params: {
	config: AppConfig;
	user: User;
	calls: { to: Hex; data: Hex; value?: bigint }[];
	userVerification: UserVerificationRequirement;
}): Promise<FirstGenResult> {
	const { config, user } = params;
	const client = publicClientOf(config);
	let userVerified: boolean | null = null;
	const account = await toLegacyGianoAccount({
		client,
		factory: config.firstGeneration.factory,
		owner: { x: user.x, y: user.y },
		sign: browserSigner({
			credentialId: user.credentialId,
			userVerification: params.userVerification,
		}),
		onSigned: (assertion: PasskeyAssertion) => {
			userVerified = authenticatorFlags(
				assertion.authenticatorData,
			).userVerified;
		},
	});
	const bundler = createBundlerClient({
		account,
		client,
		transport: http(`${location.origin}/api/bundler`),
	});
	try {
		const fees = await client.estimateFeesPerGas();
		const userOpHash = await bundler.sendUserOperation({
			calls: params.calls,
			callGasLimit: 1_000_000n,
			verificationGasLimit: 2_000_000n,
			preVerificationGas: 200_000n,
			maxFeePerGas: fees.maxFeePerGas * 2n,
			maxPriorityFeePerGas: fees.maxPriorityFeePerGas * 2n,
		});
		const receipt = await bundler.waitForUserOperationReceipt({
			hash: userOpHash,
			timeout: 60_000,
		});
		if (!receipt.success)
			return {
				ok: false,
				error: `reverted: ${receipt.reason ?? "the call failed"}`,
				userVerified,
			};
		return {
			ok: true,
			userOpHash,
			transactionHash: receipt.receipt.transactionHash,
			userVerified: userVerified ?? false,
		};
	} catch (error) {
		const message =
			error instanceof BaseError
				? (error.details ?? error.shortMessage)
				: (error as Error).message;
		return { ok: false, error: message, userVerified };
	}
}

export const FIRST_GEN_ENTRY_POINT = entryPoint07Address;
