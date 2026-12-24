// Thin Giano SDK: connect a dApp to a deployed Giano wallet origin. No WebAuthn,
// credential storage or bundler code is reachable from this entry point — all wallet
// trust lives in the wallet origin (popup) and the wallet-api it fronts.

export {
	type ConnectPrompt,
	HandshakeRefusedError,
	RPC_ERRORS,
	TransportError,
	TransportRpcError,
	UnsupportedChainError,
} from "@appliedblockchain/giano-wallet-transport";
export {
	type CreateGianoConnectorParams,
	createGianoConnector,
	type GianoProviderLike,
	type SendTransactionFnParams,
	UnsupportedChainSwitchError,
} from "./connector";
export { giano } from "./gianoWallet";
export {
	type CreateGianoWalletProviderParams,
	createGianoWalletProvider,
	GIANO_CAPABILITIES,
	type GianoCallsReceipt,
	type GianoCallsStatus,
	type GianoWalletProvider,
} from "./thin/create-giano-wallet-provider";
