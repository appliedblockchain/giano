export { TransportClient, type TransportClientOptions } from "./client";
export {
	type ConnectPrompt,
	connectPromptOf,
	loginHintOf,
} from "./connect-hints";
export { displayNameOf } from "./display-name";
export {
	HandshakeRefusedError,
	isNotConnectedError,
	TransportError,
	type TransportErrorCode,
	TransportRpcError,
	UnsupportedChainError,
} from "./errors";
export {
	type RequestContext,
	type RequestHandler,
	TransportHost,
	type TransportHostOptions,
} from "./host";
export {
	canonicalWalletMethod,
	isWalletMethod,
	WALLET_ACCOUNT_METHODS,
	WALLET_CHAIN_READ_METHODS,
	WALLET_CONSENT_METHODS,
	WALLET_INTERNAL_METHODS,
	WALLET_METHOD_ALIASES,
	WALLET_METHOD_TABLE,
	WALLET_OPERATION_METHODS,
	WALLET_POPUP_METHODS,
	WALLET_TRANSACTION_METHODS,
	type WalletMethodName,
	type WalletMethodTraits,
	walletMethodsWhere,
} from "./methods";
export { PopupManager, type PopupManagerOptions } from "./popup-manager";
export {
	type HandshakeNackMessage,
	type HandshakeNackReason,
	NOT_AN_OWNER_REASON,
	NOT_CONNECTED_REASON,
	PENDING_ERROR_EVENT,
	PROTOCOL_VERSION,
	parseTransportMessage,
	RPC_ERRORS,
	type RpcError,
	type TransportMessage,
	transportMessageSchema,
} from "./protocol";
export { invalidParamsReason } from "./validate-params";
