import { HIDDEN_CHARACTER } from "./personal-message";

/** One way in which a sign-in message does not match the request that asks to sign it. */
export type SignInMessageDifference = {
	field: "domain" | "address" | "chain";
	/** The value the message names. */
	message: string;
	/** The value of the request: the application's origin, the connected account or the session's chain id. */
	request: string;
};

/** How a consent screen shows a message that may be a Sign-In with Ethereum (EIP-4361) message. */
export type SignInMessageDisplay =
	/** Not an eligible sign-in message: show it in full, as any other message. */
	| { kind: "other" }
	/** Matches the request: show `mainText`, and the full message on demand. */
	| { kind: "match"; mainText: string }
	/** Names another domain, address or chain: warn about each one, and show the full message. */
	| { kind: "mismatch"; differences: SignInMessageDifference[] };

export type SignInMessageRequest = {
	/** The message as text: the `body` of `describePersonalMessage`, not the hex an application sends. */
	message: string;
	/** The origin of the application that asks to sign. */
	origin: string;
	/** The connected account, when known. */
	address: string | undefined;
	/** The chain of the session. */
	chainId: number;
};

type SignInMessage = {
	scheme: string | undefined;
	domain: string;
	address: string;
	statement: string | undefined;
	uri: string;
	chainId: string;
};

const HEADER_END = " wants you to sign in with your Ethereum account:";

// RFC 3986: the characters of a registered name, of user information and of a path segment (`pchar`).
const NAME_CHAR = "(?:[A-Za-z0-9\\-._~!$&'()*+,;=]|%[0-9A-Fa-f]{2})";
const USER_CHAR = `(?:${NAME_CHAR}|:)`;
const PCHAR = `(?:${NAME_CHAR}|[:@])`;
const PCHARS = new RegExp(`^${PCHAR}*$`);
// The host may be an IPv6 address (second group, checked by `isUri`), an address of a later version or a name.
const HOST = `(?:\\[(?:([0-9A-Fa-f:.]{2,45})|[vV][0-9A-Fa-f]+\\.(?:[A-Za-z0-9\\-._~!$&'()*+,;=:])+)\\]|${NAME_CHAR}*)`;
// An RFC 3986 URI. Its first group is the host and port. Each part has one way to match, so a long
// malformed URI is refused in linear time: only a URI with an authority may have `//` after the scheme.
const URI = new RegExp(
	`^[A-Za-z][A-Za-z0-9+.\\-]*:(?://(?:${USER_CHAR}*@)?(${HOST}(?::[0-9]*)?)(?![^/?#])|(?!//))(?:${PCHAR}|/)*(?:\\?(?:${PCHAR}|[/?])*)?(?:#(?:${PCHAR}|[/?])*)?$`,
);
const DATE_TIME =
	/^(\d{4})-(\d{2})-(\d{2})T([01]\d|2[0-3]):[0-5]\d:([0-5]\d|60)(\.\d+)?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$/i;

/**
 * Characters that show as nothing, other than the ASCII space: every other Unicode space or line
 * break, and the symbols whose glyph is empty (Braille, musical and Egyptian blanks).
 */
const BLANK = /[^\S ]|[\u{2800}\u{1D159}\u{13441}\u{13442}]/u;

function isDateTime(value: string): boolean {
	const match = DATE_TIME.exec(value);
	if (!match) return false;
	const [year, month, day] = match.slice(1, 4).map(Number) as [
		number,
		number,
		number,
	];
	// Date rolls an impossible day (30 February) into the next month.
	const date = new Date(0);
	date.setUTCFullYear(year, month - 1, day);
	return date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

/**
 * Reads the whole message in the order EIP-4361 gives, and returns null when anything is missing,
 * malformed or left over. One extension: the statement may hold any visible character.
 */
function parseSignInMessage(message: string): SignInMessage | null {
	if (HIDDEN_CHARACTER.test(message)) return null;
	const lines = message.split("\n");
	let next = 0;
	const field = (
		name: string,
		valid: (value: string) => boolean,
	): string | undefined => {
		const line = lines[next];
		if (!line?.startsWith(`${name}: `)) return undefined;
		const value = line.slice(name.length + 2);
		if (!valid(value)) return undefined;
		next += 1;
		return value;
	};

	const header = lines[next++] ?? "";
	if (!header.endsWith(HEADER_END)) return null;
	const [, scheme, domain] =
		/^(?:([A-Za-z][A-Za-z0-9+.-]*):\/\/)?([^\s/\\?#@]+)$/.exec(
			header.slice(0, -HEADER_END.length),
		) ?? [];
	if (!domain) return null;

	const address = lines[next++] ?? "";
	if (!/^0x[0-9a-fA-F]{40}$/.test(address)) return null;

	if (lines[next++] !== "") return null;
	let statement: string | undefined;
	if (lines[next] !== "") {
		statement = lines[next++] ?? "";
		if (BLANK.test(statement) || !/\S/.test(statement)) return null;
	}
	if (lines[next++] !== "") return null;

	const uri = field("URI", isUri);
	if (uri === undefined) return null;
	if (!field("Version", (value) => value === "1")) return null;
	const chainId = field("Chain ID", (value) => /^[0-9]+$/.test(value));
	if (chainId === undefined) return null;
	if (!field("Nonce", (value) => /^[A-Za-z0-9]{8,}$/.test(value))) return null;
	if (!field("Issued At", isDateTime)) return null;
	// Optional. A malformed one is not consumed, so it is left over and refused below.
	field("Expiration Time", isDateTime);
	field("Not Before", isDateTime);
	field("Request ID", (value) => PCHARS.test(value));
	if (lines[next] === "Resources:") {
		next += 1;
		for (; next < lines.length; next += 1) {
			const line = lines[next] ?? "";
			if (!line.startsWith("- ") || !isUri(line.slice(2))) return null;
			// EIP-5573: the message grants capabilities, which must never be collapsed.
			if (/^- urn:recap:/i.test(line)) return null;
		}
	}
	if (next !== lines.length) return null;
	return { scheme, domain, address, statement, uri, chainId };
}

/** Reads a URL, or returns null. `URL.canParse` is missing from browsers that the wallet supports. */
function readUrl(value: string): URL | null {
	try {
		return new URL(value);
	} catch {
		return null;
	}
}

function isUri(value: string): boolean {
	const match = URI.exec(value);
	if (!match) return false;
	const ipv6 = match[2];
	return ipv6 === undefined || readUrl(`http://[${ipv6}]`) !== null;
}

/** Reads a host and optional port with the URL parser, which normalises case, default port and international names. */
function readHost(protocol: string, authority: string): URL | null {
	const url = readUrl(`${protocol}//${authority}`);
	return url?.host ? url : null;
}

/** The normalised host name of a URI, or undefined when it has none. */
function uriHostname(protocol: string, uri: string): string | undefined {
	const host = URI.exec(uri)?.[1];
	return host ? readHost(protocol, host)?.hostname : undefined;
}

/**
 * Decides how to show a message to sign that may be a Sign-In with Ethereum (EIP-4361) message:
 * compares its domain, address and chain with the request. A display decision only: the nonce, the
 * times and the signature stay the job of the application's server.
 */
export function describeSignInMessage({
	message,
	origin,
	address,
	chainId,
}: SignInMessageRequest): SignInMessageDisplay {
	const parsed = address ? parseSignInMessage(message) : null;
	const app = readUrl(origin);
	if (!parsed || !address || !app) return { kind: "other" };
	const domain = readHost(app.protocol, parsed.domain);
	if (!domain) return { kind: "other" };

	const differences: SignInMessageDifference[] = [];
	const scheme = parsed.scheme?.toLowerCase();
	if (
		domain.host !== app.host ||
		(scheme !== undefined && `${scheme}:` !== app.protocol)
	) {
		// `domain` was read with the application's scheme, which drops that scheme's default port. A
		// message with its own scheme may mean another port, so its port is shown as written.
		const port = /:[0-9]+$/.exec(parsed.domain)?.[0] ?? "";
		differences.push({
			field: "domain",
			message: scheme ? `${scheme}://${domain.hostname}${port}` : domain.host,
			request: origin,
		});
	}
	if (parsed.address.toLowerCase() !== address.toLowerCase())
		differences.push({
			field: "address",
			message: parsed.address,
			request: address,
		});
	// Compared as text: BigInt throws on a very long number in some browsers.
	if (parsed.chainId.replace(/^0+(?=[0-9])/, "") !== String(chainId))
		differences.push({
			field: "chain",
			message: parsed.chainId,
			request: String(chainId),
		});
	if (differences.length > 0) return { kind: "mismatch", differences };

	// EIP-4361 allows a URI on another host, so this is no warning, but the message is shown in full.
	if (uriHostname(app.protocol, parsed.uri) !== app.hostname)
		return { kind: "other" };
	return {
		kind: "match",
		mainText: parsed.statement ?? `Sign in to ${app.host}`,
	};
}
