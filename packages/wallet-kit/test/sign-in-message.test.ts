import { createSiweMessage, type SiweMessage } from "viem/siwe";
import { afterEach, describe, expect, it, vi } from "vitest";
import guide from "../../../specs/DEVELOPER-GUIDE.md?raw";
import { describePersonalMessage } from "../src/personal-message";
import {
	describeSignInMessage,
	type SignInMessageRequest,
} from "../src/sign-in-message";

const ADDRESS = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";
const OTHER_ADDRESS = "0xA0Cf798816D4b9b9866b5330EEa46a18382f251e";
const STATEMENT = "Sign in to Example to continue";

const BASE = [
	"app.example.com wants you to sign in with your Ethereum account:",
	ADDRESS,
	"",
	STATEMENT,
	"",
	"URI: https://app.example.com/register",
	"Version: 1",
	"Chain ID: 84532",
	"Nonce: 32891756abcdef",
	"Issued At: 2026-12-01T10:00:00.000Z",
];

/** The base message with some lines replaced (by index) and others added at the end. */
const build = (lines: Record<number, string> = {}, ...more: string[]) =>
	[...BASE.map((line, index) => lines[index] ?? line), ...more].join("\n");

const show = (message: string, request: Partial<SignInMessageRequest> = {}) =>
	describeSignInMessage({
		message,
		origin: "https://app.example.com",
		address: ADDRESS,
		chainId: 84532,
		...request,
	});

const OTHER = { kind: "other" };
const matches = (mainText = STATEMENT) => ({ kind: "match", mainText });
const header = (domain: string) =>
	`${domain} wants you to sign in with your Ethereum account:`;

describe("describeSignInMessage: the format", () => {
	it("shows the statement of a valid message", () => {
		expect(show(build())).toEqual(matches());
	});

	it("shows a default text when there is no statement", () => {
		const lines = [...BASE.slice(0, 3), ...BASE.slice(4)];
		expect(show(lines.join("\n"))).toEqual(
			matches("Sign in to app.example.com"),
		);
	});

	it("accepts every optional field", () => {
		expect(
			show(
				build(
					{},
					"Expiration Time: 2026-12-01T11:00:00+01:00",
					"Not Before: 2026-12-01T09:00:00Z",
					"Request ID: abc-123",
					"Resources:",
					"- ipfs://bafybeiemxf5abjwjbikoz4mc3a3dla6ual3jsgpdr4cjr3oz3evfyavhwq/",
					"- https://example.com/claim.json?a=1#b",
				),
			),
		).toEqual(matches());
	});

	it("accepts a long hexadecimal nonce with an expiration time and a request id", () => {
		expect(
			show(
				build(
					{ 8: `Nonce: ${"0123456789abcdef".repeat(4)}` },
					"Expiration Time: 2026-12-01T10:05:00.000Z",
					"Request ID: 7c1f0a52-3b7e-4f0e-9a51-0d6f7b1c2e34",
				),
			),
		).toEqual(matches());
	});

	it("accepts what viem's createSiweMessage writes, with and without a statement", () => {
		const fields: SiweMessage = {
			address: ADDRESS,
			chainId: 84532,
			domain: "app.example.com",
			nonce: "foobarbaz1",
			uri: "https://app.example.com/path",
			version: "1",
			issuedAt: new Date("2026-12-01T10:00:00Z"),
			resources: ["https://example.com/a"],
		};
		expect(show(createSiweMessage({ ...fields, statement: "Hi" }))).toEqual(
			matches("Hi"),
		);
		expect(show(createSiweMessage(fields))).toEqual(
			matches("Sign in to app.example.com"),
		);
	});

	it("accepts a statement with accents, in a message that matches and in one for another domain", () => {
		const message = build({ 3: "Accedi per vedere la tua identità" });
		expect(show(message)).toEqual(matches("Accedi per vedere la tua identità"));
		expect(show(message, { origin: "https://evil.example" })).toMatchObject({
			kind: "mismatch",
			differences: [{ field: "domain" }],
		});
	});

	it.each<[string, string]>([
		["a plain message", "hello"],
		["an empty message", ""],
		["text before", `Hello\n${build()}`],
		["text after", build({}, "I also agree to something else")],
		["a line break after", `${build()}\n`],
		["text after the resources", build({}, "Resources:", "- https://a.b", "x")],
		["a missing field", [...BASE.slice(0, 8), BASE[9]].join("\n")],
		["a repeated field", build({}, BASE[9] as string)],
		["a repeated optional field", build({}, "Request ID: a", "Request ID: b")],
		["reordered fields", build({ 6: "Chain ID: 84532", 7: "Version: 1" })],
		[
			"reordered optional fields",
			build({}, "Request ID: a", "Expiration Time: 2026-12-01T11:00:00Z"),
		],
		["another letter case in a field name", build({ 6: "version: 1" })],
		["a wrong version", build({ 6: "Version: 2" })],
		["a short address", build({ 1: ADDRESS.slice(0, -1) })],
		["an address that is not hexadecimal", build({ 1: `0x${"g".repeat(40)}` })],
		["a chain id that is not a number", build({ 7: "Chain ID: 0x14a34" })],
		["a short nonce", build({ 8: "Nonce: abc1234" })],
		["a nonce with a symbol", build({ 8: "Nonce: 32891756-abc" })],
		["a malformed time", build({ 9: "Issued At: yesterday" })],
		["a time with no zone", build({ 9: "Issued At: 2026-12-01T10:00:00" })],
		["an impossible date", build({ 9: "Issued At: 2026-02-30T10:00:00Z" })],
		["a malformed expiration time", build({}, "Expiration Time: soon")],
		["a malformed URI", build({ 5: "URI: app.example.com" })],
		["a URI with a space", build({ 5: "URI: https://app.example.com/ a" })],
		["a request id with a space", build({}, "Request ID: a b")],
		["a malformed resource", build({}, "Resources:", "- a resource")],
		["CRLF line endings", BASE.join("\r\n")],
		["a CR at the end", `${build()}\r`],
		["two statement lines", build({ 3: "one\ntwo" })],
		["a hidden character", build({ 3: "Sign\u200b in" })],
		[
			"user information in the domain",
			build({ 0: header("a@app.example.com") }),
		],
		["a path in the domain", build({ 0: header("app.example.com/a") })],
		["a query in the domain", build({ 0: header("app.example.com?a") })],
		["a fragment in the domain", build({ 0: header("app.example.com#a") })],
		["a backslash in the domain", build({ 0: header("app.example.com\\a") })],
		["a space in the domain", build({ 0: header("Hi app.example.com") })],
		["no domain", build({ 0: header("") })],
		["a port that is not a number", build({ 0: header("app.example.com:a") })],
	])("refuses %s", (_, message) => {
		expect(show(message)).toEqual(OTHER);
	});

	it.each(["urn:recap:eyJhdHQiOnt9fQ", "URN:RECAP:eyJhdHQiOnt9fQ"])(
		"refuses a message that grants capabilities (%s)",
		(resource) => {
			expect(
				show(build({}, "Resources:", "- https://a.b", `- ${resource}`)),
			).toEqual(OTHER);
		},
	);

	it.each<[string, string]>([
		["only spaces", "   "],
		["only U+2800", "\u2800\u2800"],
		["a tab", "Sign\tin"],
		["U+2028", "Sign\u2028in"],
		["U+2029", "Sign\u2029in"],
		["U+00A0", "Sign\u00a0in"],
		["U+3000", "Sign\u3000in"],
		["U+2800 next to text", "Sign\u2800in"],
	])("refuses a statement with %s", (_, statement) => {
		expect(show(build({ 3: statement }))).toEqual(OTHER);
	});

	it.each([
		"https://bad@@app.example.com/login",
		"https://app.example.com:not-a-port/path",
		"https://app.example.com:443:443/",
		"https://[::1/",
		"https://::1]/",
		"https://[]/",
		"https://[1.2.3.4]/",
		"https://[1::2::3]/",
		"https://[::1]a/",
		"https://[v1]/",
		"https://app.example.com%2/",
	])(
		"refuses a malformed authority in the URI and in a resource (%s)",
		(uri) => {
			// Another domain, so that only a refused format gives the full view with no warning.
			const request = { origin: "https://evil.example" };
			expect(show(build({ 5: `URI: ${uri}` }), request)).toEqual(OTHER);
			expect(show(build({}, "Resources:", `- ${uri}`))).toEqual(OTHER);
		},
	);

	it.each([
		"https://user:secret@example.com:8443/a",
		"https://example.com:/",
		"http://[::1]:3000/",
		"http://[2001:db8::7]",
		"http://[::ffff:192.0.2.1]/",
		"http://[v1.fe80::a+en1]/",
		"file:///etc/hosts",
		"mailto:user@example.com",
		"urn:example:a:b",
		"myapp:/a//b",
	])("accepts the resource %s", (uri) => {
		expect(show(build({}, "Resources:", `- ${uri}`))).toEqual(matches());
	});

	// A pattern that backtracks takes many seconds here, so the test would time out.
	it.each<[string, (uri: string) => string]>([
		["URI", (uri) => build({ 5: `URI: ${uri}` })],
		["resource", (uri) => build({}, "Resources:", `- ${uri}`)],
	])("refuses a very long malformed %s without delay", (_, message) => {
		expect(show(message(`https://${"a".repeat(200_000)} `))).toEqual(OTHER);
	});

	it("refuses the hex shown for a message with hidden characters", () => {
		const { body, rawHex } = describePersonalMessage(
			build({ 3: "Sign\u202e in" }),
		);
		expect(rawHex).toBe(true);
		expect(show(body)).toEqual(OTHER);
	});
});

describe("describeSignInMessage: the comparison", () => {
	const withDomain = (domain: string, uri = BASE[5] as string) =>
		build({ 0: header(domain), 5: uri });

	it.each<[string, string, string]>([
		["letter case", "https://app.example.com", "App.Example.COM"],
		["the default port", "https://app.example.com", "App.Example.com:443"],
		["the same scheme", "https://app.example.com", "HTTPS://app.example.com"],
	])("matches a domain with %s", (_, origin, domain) => {
		expect(show(withDomain(domain), { origin })).toEqual(matches());
	});

	it("matches an international name in either form", () => {
		const origin = "https://xn--bcher-kva.example";
		const uri = `URI: ${origin}`;
		for (const domain of ["bücher.example", "xn--bcher-kva.example"])
			expect(show(withDomain(domain, uri), { origin })).toEqual(matches());
	});

	it("names the port in the default text", () => {
		const lines = [
			header("localhost:3000"),
			...BASE.slice(1, 3),
			"",
			"URI: http://localhost:3000",
			...BASE.slice(6),
		];
		expect(show(lines.join("\n"), { origin: "http://localhost:3000" })).toEqual(
			matches("Sign in to localhost:3000"),
		);
	});

	it.each<[string, string, string]>([
		["a parent domain", "https://app.example.com", "example.com"],
		["a subdomain", "https://example.com", "app.example.com"],
		["another port", "http://localhost:3000", "localhost:4000"],
		[
			"the default port of another scheme",
			"https://app.example.com",
			"app.example.com:80",
		],
		["another scheme", "http://app.example.com", "https://app.example.com"],
		["another site", "https://evil.example", "app.example.com"],
	])("reports %s", (_, origin, domain) => {
		expect(show(withDomain(domain), { origin })).toEqual({
			kind: "mismatch",
			differences: [{ field: "domain", message: domain, request: origin }],
		});
	});

	it.each<[string, string, string, string]>([
		[
			"the default port of the application's scheme",
			"https://app.example.com",
			"http://app.example.com:443",
			"http://app.example.com:443",
		],
		[
			"an IPv6 address and port",
			"https://app.example.com",
			"http://[::1]:443",
			"http://[::1]:443",
		],
		[
			"an international name in its ASCII form",
			"https://app.example.com",
			"http://b\u00fccher.example:443",
			"http://xn--bcher-kva.example:443",
		],
	])(
		"names %s when the message has another scheme",
		(_, origin, domain, message) => {
			expect(show(withDomain(domain), { origin })).toEqual({
				kind: "mismatch",
				differences: [{ field: "domain", message, request: origin }],
			});
		},
	);

	it("ignores the letter case of the address", () => {
		expect(show(build(), { address: ADDRESS.toLowerCase() })).toEqual(
			matches(),
		);
	});

	it("reports another address", () => {
		expect(show(build(), { address: OTHER_ADDRESS })).toEqual({
			kind: "mismatch",
			differences: [
				{ field: "address", message: ADDRESS, request: OTHER_ADDRESS },
			],
		});
	});

	it("reports another chain", () => {
		expect(show(build(), { chainId: 1 })).toEqual({
			kind: "mismatch",
			differences: [{ field: "chain", message: "84532", request: "1" }],
		});
	});

	it("ignores leading zeros in the chain id", () => {
		expect(show(build({ 7: "Chain ID: 0084532" }))).toEqual(matches());
	});

	it("reports every difference", () => {
		const result = show(build(), {
			origin: "https://evil.example",
			address: OTHER_ADDRESS,
			chainId: 1,
		});
		expect(
			result.kind === "mismatch" && result.differences.map((d) => d.field),
		).toEqual(["domain", "address", "chain"]);
	});

	it("uses the full view when the account is not known", () => {
		expect(show(build(), { address: undefined })).toEqual(OTHER);
	});

	it("does not report an expired message", () => {
		expect(
			show(
				build(
					{ 9: "Issued At: 2020-01-01T00:00:00Z" },
					"Expiration Time: 2020-01-01T00:05:00Z",
				),
			),
		).toEqual(matches());
	});

	it.each([
		"https://app.example.com/login?a=1",
		"https://app.example.com:8443",
		"https://APP.Example.com/",
		"http://app.example.com",
		"myapp://App.Example.com/login",
		"https://user@app.example.com/",
	])("matches a URI on the application's host (%s)", (uri) => {
		expect(show(build({ 5: `URI: ${uri}` }))).toEqual(matches());
	});

	it.each([
		"https://other.example/login",
		"https://example.com",
		"https://app.example.com@other.example/",
		"https://other.example/app.example.com",
		"did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp",
		"https:app.example.com",
		"https:///app.example.com",
	])("uses the full view for a URI elsewhere (%s)", (uri) => {
		expect(show(build({ 5: `URI: ${uri}` }))).toEqual(OTHER);
	});

	it("still reports the domain when the URI is on another host too", () => {
		expect(show(build(), { origin: "https://evil.example" })).toMatchObject({
			kind: "mismatch",
			differences: [{ field: "domain" }],
		});
	});
});

describe("describeSignInMessage: browser limits", () => {
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it("reads the origin in a browser without URL.canParse", () => {
		vi.stubGlobal(
			"URL",
			class extends URL {
				static override canParse = undefined as never;
			},
		);
		expect(show(build())).toEqual(matches());
	});

	it("uses the full view when the origin is not a URL", () => {
		expect(show(build(), { origin: "null" })).toEqual(OTHER);
	});

	it("reports a chain id that is too long for BigInt", () => {
		// Safari throws this for about 320,000 digits. Node.js accepts far more.
		vi.stubGlobal("BigInt", () => {
			throw new RangeError("Out of memory: BigInt is too big");
		});
		const long = "9".repeat(320_000);
		expect(show(build({ 7: `Chain ID: ${long}` }))).toEqual({
			kind: "mismatch",
			differences: [{ field: "chain", message: long, request: "84532" }],
		});
	});
});

describe("the example in the developer guide", () => {
	it("is a message that matches its application", () => {
		const example =
			/<!-- sign-in-message-example -->\s*```text\n([\s\S]*?)\n```/.exec(
				guide,
			)?.[1];
		expect(show(example ?? "")).toEqual(
			matches("Sign in to Example to continue"),
		);
	});
});
