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
