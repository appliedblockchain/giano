import type { EIP1193EventMap, EIP1193Parameters } from "viem";
import {
	type Address,
	type Call,
	createPublicClient,
	type Hash,
	type PublicClient,
} from "viem";
import type { UserOperation } from "viem/account-abstraction";
import { sendUserOperation } from "viem/account-abstraction";
import { toHexChainId } from "../encoding";
import {
	GianoEntryPointAddress,
	type GianoEntryPointVersion,
} from "../giano-entry-point";
import { GianoError } from "../giano-error";
import { defaultGianoLogger } from "../logger";
import {
	passkeyCredentialGet,
	resolvePasskeyDevicePreference,
} from "../passkey-device-preference";
import { withValidation } from "../provider-injection/_with-validation";
import { checkSendCallsRequest } from "../send-calls";
import { createConnectMethods } from "./connect";
import {
	assertConnected,
	assertOwnAddress,
	GianoChainMismatchError,
	GianoUnsupportedMethodError,
	requireAccount,
} from "./errors";
import { createFeesFor } from "./fees";
import {
	canonicalProviderMethod,
	PROVIDER_CHAIN_READ_METHODS,
} from "./methods";
import { toPersonalMessageBytes } from "./personal-message";
import { createChainAccessors, createProviderState } from "./state";
import { createStaticCallReader } from "./static-call-reader";
import { createSubmitUserOperation } from "./submit-user-operation";
import type {
	CreateGianoProviderParams,
	Emit,
	EventHandler,
	EventListeners,
	GianoProvider,
	GianoProviderMethodsMap,
	SignUserOperationRequest,
} from "./types";

export { ChainType, isChainType } from "./chain-type";
export {
	GianoAddressMismatchError,
	GianoChainMismatchError,
	GianoNotConnectedError,
	GianoUnsupportedMethodError,
} from "./errors";
export { type FeeValues, resolveUserOpFees } from "./fees";
export {
	canonicalProviderMethod,
	PROVIDER_CHAIN_READ_METHODS,
	PROVIDER_METHOD_ALIASES,
} from "./methods";
export { toPersonalMessageBytes } from "./personal-message";
export type {
	CreateGianoProviderParams,
	GianoConnectOptions,
	GianoProvider,
	ProviderRequestMethod,
} from "./types";

export const createGianoProvider = (
	options: CreateGianoProviderParams,
): {
	readonly gianoClient: PublicClient;
	readonly gianoProvider: GianoProvider;
} => {
	const preference = resolvePasskeyDevicePreference(
		options.passkeyDevicePreference,
	);
	const getFn = passkeyCredentialGet(preference);
	const injection = withValidation(options.injection);
	const { transports, chains, initialChainId, bundlers, factoryAddresses } =
		options;
	const logger = options.logger ?? defaultGianoLogger;

	const state = createProviderState();
	const { requireChain, requireClient, requireBundler, requireFactoryAddress } =
		createChainAccessors(state);
	const feesFor = createFeesFor(options, { requireChain, requireClient });
	// Authenticated-read signatures (giano_signedCall): the reader owns their cache.
	const staticCalls = createStaticCallReader({ state, requireClient, logger });
	const clearStaticSignatures = staticCalls.clear;
	const eventListeners: Partial<EventListeners> = {};

	const submitUserOperation = createSubmitUserOperation({
		injection,
		feesFor,
		requireBundler,
		requireChain,
	});

	const emit: Emit = (event, payload) => {
		eventListeners[event]?.forEach((listener) => {
			listener(payload);
		});
	};

	// Synchronous, so the constructor can select the initial chain directly: a misconfigured
	// initial chain then throws its real error (unknown chain, no bundler, …) from
	// createGianoProvider, instead of an unhandled rejection followed by "no chain client".
	const selectChain = (chainId: number): void => {
		if (chainId === state.chain?.id) {
			return;
		}
		const newChain = chains.find((chain) => chain.id === chainId);
		if (!newChain) {
			throw new Error(`Unknown chain: ${chainId}`);
		}
		const newTransport = transports?.[newChain.id];
		if (!newTransport) {
			throw new Error("No transport for chain");
		}
		// Throwing rather than falling back is deliberate: a chain configured for reads but
		// not for submission is a misconfiguration, and silently keeping the previous chain's
		// bundler is exactly the defect this closes (MC-113) — a "switched" provider would
		// keep submitting user operations to the OLD chain's bundler and deriving addresses
		// from the OLD chain's factory.
		const newBundler = bundlers[newChain.id];
		if (!newBundler) {
			throw new Error(`No bundler for chain ${chainId}`);
		}
		const newFactory = factoryAddresses[newChain.id];
		if (!newFactory) {
			throw new Error(`No factory address for chain ${chainId}`);
		}
		state.smartAccount = null;
		// The cached authenticated-read signature was produced against a specific account on a
		// specific chain, with a lifetime read from that account. Carrying it across a chain
		// change would present a signature from one chain to a contract on another.
		clearStaticSignatures();
		staticCalls.resetLifetime();
		state.chain = newChain;
		state.transport = newTransport;
		state.client = createPublicClient({
			transport: newTransport,
			chain: newChain,
		});
		state.bundler = newBundler;
		state.factoryAddress = newFactory;

		emit("chainChanged", toHexChainId(chainId));
	};

	const sendTransaction: NonNullable<
		GianoProviderMethodsMap["eth_sendTransaction"]
	> = async ([transaction]) => {
		assertConnected(state.smartAccount);

		if (!transaction.to) {
			throw new GianoError("eth_sendTransaction: `to` field is required");
		}

		const calls: Call[] = [
			{
				to: transaction.to,
				value: transaction.value === undefined ? 0n : BigInt(transaction.value),
				data: transaction.data ?? "0x",
			},
		];

		return await submitUserOperation({ calls, account: state.smartAccount });
	};

	const connect = createConnectMethods({
		state,
		injection,
		preference,
		getFn,
		logger,
		emit,
		clearStaticSignatures,
		sendTransaction,
		requireChain,
		requireClient,
		requireFactoryAddress,
	});

	const methods = {
		eth_accounts: async () => {
			return state.smartAccount ? [await state.smartAccount.getAddress()] : [];
		},
		giano_clearAccount: async () => {
			state.smartAccount = null;
			// The cached authenticated-read signature belongs to the dropped account.
			clearStaticSignatures();
			return null;
		},
		giano_restoreAccount: connect.restoreAccount,
		eth_chainId: async () => {
			return toHexChainId(requireChain().id);
		},
		eth_call: async (params) => {
			logger.debug("eth_call", params);

			return requireClient().request({ method: "eth_call", params });
		},
		giano_signedCall: staticCalls.signedEthCall,
		wallet_addEthereumChain: async () => {
			// MC-14: an explicit, typed refusal — never a silent no-op that appears to succeed.
			// A chain is a member of the deployment's closed configured list (D8), never a value
			// a caller adds at runtime.
			throw new GianoError(
				"wallet_addEthereumChain is not supported: Giano serves a closed, configured list of chains",
			);
		},
		wallet_revokePermissions: async () => {
			// ignoring permissions, revoking all
			// we only support one connected account per provider instance
			state.smartAccount = null;
			clearStaticSignatures();
			emit("accountsChanged", []);
			emit("disconnect", {
				code: 4900,
				name: "Disconnected",
				message: "User disconnected",
				details: "User disconnected",
			});

			return null;
		},
		wallet_switchEthereumChain: async ([{ chainId: chainIdHex }]) => {
			selectChain(parseInt(chainIdHex, 16));
			return null;
		},
		eth_requestAccounts: connect.requestAccounts,
		eth_sendTransaction: sendTransaction,
		/**
		 * EIP-5792: every call of the request as ONE user operation (`executeBatch`), so one
		 * signature and one passkey prompt, executed all or nothing. The id is the user
		 * operation's hash: the status is then read from the operation's own receipt.
		 */
		wallet_sendCalls: async (params) => {
			// Check and submit with one account instance: a restore or login can replace
			// `smartAccount` while the operation is being prepared.
			const account = requireAccount(state.smartAccount);
			// Checked here too, not only on the wallet origin's host: a wallet origin of its own
			// design can call the provider directly.
			const checked = checkSendCallsRequest(params, {
				chainId: requireChain().id,
				account: account.address,
			});
			const calls: Call[] = checked.map((call) => ({
				to: call.to,
				value: BigInt(call.value),
				data: call.data,
			}));
			// The same path as eth_sendTransaction: fees, the single prepare, the paymaster hooks
			// and the one signature are unchanged. Two or more calls encode as executeBatch.
			const id = await submitUserOperation({ calls, account });
			return { id };
		},
		giano_waitForUserOperationReceipt: async ([hash]: [Hash]) => {
			return requireBundler().waitForUserOperationReceipt({ hash });
		},
		personal_sign: async ([message, address]: [string, Address]) => {
			assertConnected(state.smartAccount);
			const accountAddress = await state.smartAccount.getAddress();
			assertOwnAddress(address, accountAddress);

			return state.smartAccount.signMessage({
				message: { raw: toPersonalMessageBytes(message) },
			});
		},
		eth_sign: async ([address, message]: [Address, string]) => {
			assertConnected(state.smartAccount);
			const accountAddress = await state.smartAccount.getAddress();
			assertOwnAddress(address, accountAddress);

			return state.smartAccount.signMessage({
				message: { raw: toPersonalMessageBytes(message) },
			});
		},
		eth_signTypedData_v4: async ([address, typedData]: [Address, string]) => {
			logger.debug("eth_signTypedData_v4", { address, typedData });
			assertConnected(state.smartAccount);
			const accountAddress = await state.smartAccount.getAddress();
			assertOwnAddress(address, accountAddress);

			// Parse the JSON string if it's a string
			const parsedTypedData =
				typeof typedData === "string" ? JSON.parse(typedData) : typedData;
			return state.smartAccount.signTypedData(parsedTypedData);
		},
		giano_signUserOperation: async ([userOp]: [SignUserOperationRequest]) => {
			logger.debug("giano_signUserOperation", { userOp });
			// Check and sign with one account instance. A restore or login can replace
			// `smartAccount` during the await below, and the new account would sign as itself.
			const account = requireAccount(state.smartAccount);

			// The signature is only valid on the chain whose id is in the hash. Sign for the
			// connected chain only: a dApp-supplied chainId would produce a signature for a chain
			// the user never chose.
			const { chainId, ...operation } = userOp;
			if (chainId !== undefined && Number(chainId) !== state.chain?.id) {
				throw new GianoChainMismatchError();
			}
			const sender = await account.getAddress();
			if (operation.sender !== undefined) {
				assertOwnAddress(String(operation.sender), sender);
			}

			return account.signUserOperation(operation);
		},
		giano_sendSignedUserOperation: async ([signedUserOp]: [
			UserOperation<GianoEntryPointVersion>,
		]) => {
			logger.debug("giano_sendSignedUserOperation", { signedUserOp });
			assertConnected(state.smartAccount);

			// Submit the exact operation the caller already signed. Preparing or signing it
			// again changes its paymaster authorisation and breaks the raw three-step flow.
			const sender = await state.smartAccount.getAddress();
			assertOwnAddress(signedUserOp.sender, sender);
			if (injection.submitUserOperation) {
				return injection.submitUserOperation(
					{
						...signedUserOp,
						account: { entryPoint: { address: GianoEntryPointAddress } },
					} as Parameters<NonNullable<typeof injection.submitUserOperation>>[0],
					requireChain().id,
				);
			}
			// viem prepares again when either the request or client supplies an account.
			return sendUserOperation(
				{ ...requireBundler(), account: undefined },
				{
					...signedUserOp,
					account: undefined,
					entryPointAddress: GianoEntryPointAddress,
				},
			);
		},
		giano_prepareUserOperation: async ([calls, options = {}]) => {
			logger.debug("giano_prepareUserOperation", { calls, options });
			assertConnected(state.smartAccount);

			const op = {
				calls,
				...options,
			};

			const fees = await feesFor(options);
			const prepared = await requireBundler().prepareUserOperation({
				account: state.smartAccount,
				...op,
				...fees,
			});

			// viem echoes its account object, including signing functions. Only the
			// operation can cross the popup's postMessage boundary.
			const { account: _account, ...operation } = prepared;
			return {
				...operation,
				preVerificationGas: prepared.preVerificationGas,
				...fees,
			};
		},
	} satisfies GianoProviderMethodsMap;

	selectChain(initialChainId);

	const provider: GianoProvider = {
		getSmartAccount: () => state.smartAccount,
		request: (async (args: EIP1193Parameters, options?: unknown) => {
			const { params } = args;
			// A former name is the method it stands for, before anything else looks at it (B7).
			const method = canonicalProviderMethod(args.method);

			if (!Object.hasOwn(methods, method)) {
				// Only the listed reads go to the chain's node. Any other name is refused here: a
				// method the provider does not know must never reach the node unchecked.
				if (!PROVIDER_CHAIN_READ_METHODS.has(method)) {
					throw new GianoUnsupportedMethodError(method);
				}
				return requireClient().request({ method, params } as Parameters<
					PublicClient["request"]
				>[0]);
			}
			try {
				const handler = (
					methods as Record<
						string,
						(params: unknown, options?: unknown) => Promise<unknown>
					>
				)[method];
				const response = await (method === "eth_requestAccounts"
					? handler(params, options)
					: handler(params));
				return response;
			} catch (e) {
				logger.error("provider request failed", e);
				throw e;
			}
		}) as GianoProvider["request"],
		on: <E extends keyof EIP1193EventMap>(
			event: E,
			listener: EventHandler<E>,
		) => {
			let listeners = eventListeners[event];
			if (!listeners) {
				listeners = new Set();
				eventListeners[event] = listeners;
			}
			listeners.add(listener);
			return provider;
		},
		removeListener: <E extends keyof EIP1193EventMap>(
			event: E,
			listener: EventHandler<E>,
		) => {
			eventListeners[event]?.delete(listener);
			return provider;
		},
	};

	return <const>{
		gianoClient: requireClient(),
		gianoProvider: provider,
	};
};
