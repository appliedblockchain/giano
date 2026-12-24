import type { TransactionRequest } from "viem";
import type {
	SendUserOperationParameters,
	SmartAccount,
} from "viem/account-abstraction";
import type { GianoSmartAccountImplementation } from "../account";
import { bundlerEstimatesFees } from "./chains";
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
 * Builds the function that sends a user operation. There is one door: the current chain's bundler
 * client, which prepares the operation once, has it signed and sends it.
 *
 * Fees are resolved BEFORE the operation is estimated and prepared, never after. A validating
 * paymaster signs the operation's gas fees, and viem runs the paymaster hooks inside
 * `prepareUserOperation`: fees filled in afterwards would be other fees than the ones the
 * authorisation was issued for, which the paymaster rejects on chain as `AA34` (WK-04). A bundler
 * client with its own `userOperation.estimateFeesPerGas` does this itself, before it asks the
 * paymaster for anything. For one without, the provider resolves the fees first and sends them
 * with the request; `createGianoProvider` refuses a configuration that has neither.
 *
 * One `sendUserOperation`, which prepares once: each prepare runs the paymaster hooks, and against
 * a validating paymaster a second prepare is a second signed authorisation and a second balance
 * reservation, only one of which is ever used.
 */
export function createSubmitUserOperation({
	feesFor,
	requireBundler,
}: {
	feesFor: FeesFor;
} & Pick<ChainAccessors, "requireBundler">) {
	const submitUserOperation = async (
		userOpRequest: SubmitUserOperationRequest,
	) => {
		const bundler = requireBundler();
		if (bundlerEstimatesFees(bundler)) {
			return await bundler.sendUserOperation(userOpRequest);
		}
		const fees = await feesFor(userOpRequest);
		return await bundler.sendUserOperation({ ...userOpRequest, ...fees });
	};

	return submitUserOperation;
}
