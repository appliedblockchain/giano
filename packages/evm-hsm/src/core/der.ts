/**
 * A single ASN.1 DER tag-length-value triplet.
 */
export interface Tlv {
	/** The tag byte (e.g. 0x30 for SEQUENCE, 0x03 for BIT STRING). */
	tag: number;
	/** Offset of the first content byte. */
	valueStart: number;
	/** Offset one past the last content byte (i.e. start of the next TLV). */
	end: number;
}

/**
 * Reads one DER TLV starting at `offset`, supporting short- and long-form
 * length encoding. Intentionally minimal — just enough to walk the fixed
 * structures cloud HSMs return (SPKI public keys and ECDSA signatures).
 */
export function readTlv(buffer: Uint8Array, offset: number): Tlv {
	const tag = buffer[offset];
	const lengthByte = buffer[offset + 1];
	let cursor = offset + 2;

	let length: number;
	if (lengthByte & 0x80) {
		const byteCount = lengthByte & 0x7f;
		length = 0;
		for (let i = 0; i < byteCount; i += 1) {
			length = (length << 8) | buffer[cursor];
			cursor += 1;
		}
	} else {
		length = lengthByte;
	}

	return { tag, valueStart: cursor, end: cursor + length };
}
