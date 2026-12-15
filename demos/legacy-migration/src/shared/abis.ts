import { parseAbi } from "viem";

/** The wallet functions the example calls. Both wallet generations share them. */
export const walletAbi = parseAbi([
	"function execute(address target, uint256 value, bytes data) payable",
	"function executeBatch((address target, uint256 value, bytes data)[] calls) payable",
	"function addOwnerPublicKey(bytes32 x, bytes32 y)",
	"function upgradeToAndCall(address newImplementation, bytes data) payable",
	"function entryPoint() view returns (address)",
	"function isOwnerPublicKey(bytes32 x, bytes32 y) view returns (bool)",
	"function ownerAtIndex(uint256 index) view returns (bytes)",
	"function nextOwnerIndex() view returns (uint256)",
	"function replaySafeHash(bytes32 hash) view returns (bytes32)",
	"function isValidSignature(bytes32 hash, bytes signature) view returns (bytes4)",
]);

export const factoryAbi = parseAbi([
	"function createAccount(bytes[] owners, uint256 nonce) payable returns (address)",
	"function getAddress(bytes[] owners, uint256 nonce) view returns (address)",
]);

export const escrowAbi = parseAbi([
	"function fund()",
	"function release()",
	"function payer() view returns (address)",
	"function receiver() view returns (address)",
	"function amount() view returns (uint256)",
	"function state() view returns (uint8)",
]);

export const escrowFactoryAbi = parseAbi([
	"function createEscrow(address payer, address receiver, address token, uint256 amount) returns (address)",
	"event EscrowCreated(address indexed escrow, address indexed payer, address indexed receiver, uint256 amount)",
]);

export const dollarAbi = parseAbi([
	"function mint(address to, uint256 amount)",
	"function transfer(address to, uint256 amount) returns (bool)",
	"function approve(address spender, uint256 amount) returns (bool)",
	"function balanceOf(address owner) view returns (uint256)",
	"function allowance(address owner, address spender) view returns (uint256)",
]);

export const ESCROW_STATES = [
	"None",
	"Open",
	"Funded",
	"Released",
	"Refunded",
] as const;

export const ERC1967_IMPLEMENTATION_SLOT =
	"0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

/** ERC-1271's success value. */
export const ERC1271_MAGIC_VALUE = "0x1626ba7e";
