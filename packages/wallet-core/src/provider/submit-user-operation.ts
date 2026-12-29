import type { TransactionRequest } from "viem";
import type {
	SendUserOperationParameters,
	SmartAccount,
	UserOperation,
} from "viem/account-abstraction";
import type { GianoSmartAccountImplementation } from "../account";
import {
	GianoEntryPointAddress,
	type GianoEntryPointVersion,
} from "../giano-entry-point";
import type { GianoProviderInjection } from "../provider-injection";
import type { FeesFor } from "./fees";
import type { ChainAccessors } from "./state";

/** A user operation to send for an account the provider holds. */
export type SubmitUserOperationRequest = SendUserOperationParameters<
	SmartAccount<GianoSmartAccountImplementation>,
	undefined,
	TransactionRequest[]
> & {
	account: SmartAccount<GianoSmartAccountImplementation>;
};

/**
 * Builds the function that sends a user operation: through the bundler when the injection has no
 * `submitUserOperation` hook, and otherwise prepared once, signed and handed to the hook.
 */
export function createSubmitUserOperation({
	injection,
	feesFor,
	requireBundler,
	requireChain,
}: {
	injection: GianoProviderInjection;
	feesFor: FeesFor;
} & Pick<ChainAccessors, "requireBundler" | "requireChain">) {
	const submitUserOperation = async (
		userOpRequest: SubmitUserOperationRequest,
	) => {
		if (injection.submitUserOperation === undefined) {
			return await requireBundler().sendUserOperation(userOpRequest);
		}
		// Hook provided: prepare complete user operation, sign it, and use backend validation and submission

		/*
		 * Fees are resolved BEFORE estimating and preparing, not after.
		 *
		 * A validating paymaster signs the operation's gas fees, and viem runs the paymaster hooks
		 * inside `prepareUserOperation`. Resolving fees afterwards would issue an authorisation over
		 * one set of fees and submit the operation with another — which the paymaster rejects on chain
		 * as `AA34`, long after anything could explain why. It also let the paymaster be asked to
		 * authorise an operation whose cost was not yet known, which is not a question it can answer.
		 *
		 * Doing it first is also simply more correct for the unsponsored path: the gas estimate is
		 * computed against the fees the operation will actually carry.
		 */
		const fees = await feesFor(userOpRequest);
		const requestWithFees = { ...userOpRequest, ...fees };

		/*
		 * One `prepareUserOperation`, not an `estimateUserOperationGas` followed by a prepare.
		 *
		 * `prepareUserOperation` estimates gas itself, so the separate estimate was always redundant —
		 * but with a paymaster attached it is actively harmful: each call runs the paymaster hooks, and
		 * viem picks a fresh random nonce key each time. Against a validating paymaster that means two
		 * *signed* authorisations and two balance reservations per transaction, only one of which is
		 * ever submitted. The unused one holds the tenant's funds until its TTL expires, so a tenant's
		 * effective available balance is silently halved.
		 */
		const prepared =
			await requireBundler().prepareUserOperation(requestWithFees);
		if (!prepared) {
			throw new Error("Could not prepare user operation");
		}

		const preparedWithGas: UserOperation<GianoEntryPointVersion> = {
			...prepared,
			// Still applied over `prepared`, because `prepareUserOperation` may echo its own fee values
			// and the authorisation was issued against these.
			...fees,
		};

		// Sign the user operation
		const signature =
			await userOpRequest.account.signUserOperation(preparedWithGas);

		// Create the complete signed user operation
		const signedUserOp = {
			...preparedWithGas,
			sender: await userOpRequest.account.getAddress(),
			signature,
			account: {
				entryPoint: {
					address: GianoEntryPointAddress,
				},
			},
		};

		// The chain the operation was hashed and signed for travels with the submission: the
		// injection is chain-agnostic, and the backend refuses to guess (MC-53).
		return await injection.submitUserOperation(signedUserOp, requireChain().id);
	};

	return submitUserOperation;
}
