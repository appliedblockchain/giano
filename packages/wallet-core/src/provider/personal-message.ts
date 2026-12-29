import { hexToBytes, isHex, stringToBytes } from "viem";

/**
 * The exact bytes that personal_sign and eth_sign sign (EIP-191), and that the consent screen
 * shows. A 0x-prefixed hex message with whole bytes is its raw bytes; any other message, including
 * odd-length hex, is its UTF-8 text. Passing a hex string to signMessage as a plain string would
 * make viem hash the hex characters themselves, so the signature would cover a different payload
 * from the one the dApp sent and the consent screen showed.
 */
export function toPersonalMessageBytes(message: string): Uint8Array {
	if (typeof message !== "string") {
		throw new Error("The message to sign must be a string");
	}
	return isHex(message) && message.length % 2 === 0
		? hexToBytes(message)
		: stringToBytes(message);
}
