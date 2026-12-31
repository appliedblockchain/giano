// The SPA start-up scripts, run in the hardened layout (sh + envsubst + jq only, UID 65532), must
// render what the pre-ABIP-2 scripts rendered for every fixture (openspec: spa-container-runtime,
// "Parity with the previous entrypoint"). Goldens: capture-golden.mjs. Needs Docker; skips without.
//
//   node --test scripts/spa-parity/parity.test.mjs

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { IMAGES } from "./collect-envs.mjs";
import { dockerAvailable, namedVariables, render } from "./render.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const skip = dockerAvailable() ? false : "docker is not available";

// Malformed JSON must stop the container with a message naming the variable (spa-container-runtime,
// "Malformed JSON input"). The previous scripts either left that to a bare jq parse error
// (paymaster-admin) or let bracketed non-JSON through to a config.js that does not parse
// (custom-example), so these cases are held to the spec rather than to their golden.
const MUST_NAME = {
	"paymaster-admin/err-malformed-json": ["GIANO_DEPLOYMENTS"],
	"custom-example/err-not-array": ["GIANO_CHAINS"],
	"custom-example/err-malformed-json": ["GIANO_CHAINS"],
};

for (const image of Object.keys(IMAGES)) {
	describe(`${image} start-up parity`, { skip }, () => {
		const base = join(HERE, "fixtures", image);
		for (const name of readdirSync(base).sort()) {
			it(name, () => {
				const env = JSON.parse(
					readFileSync(join(base, name, "env.json"), "utf8"),
				);
				const expected = JSON.parse(
					readFileSync(join(base, name, "expected.json"), "utf8"),
				);
				const actual = render({ layout: "hardened", image, env });

				if (expected.exit !== 0 || MUST_NAME[`${image}/${name}`]) {
					assert.notEqual(
						actual.exit,
						0,
						`expected a refusal, got exit 0\n${actual.stderr}`,
					);
					// shells word their errors differently; what must survive is WHICH variable is named
					for (const v of [
						...namedVariables(expected.stderr),
						...(MUST_NAME[`${image}/${name}`] ?? []),
					]) {
						assert.ok(
							actual.stderr.includes(v),
							`stderr should name ${v}:\n${actual.stderr}`,
						);
					}
					return;
				}
				assert.equal(actual.exit, 0, `start-up failed:\n${actual.stderr}`);
				assert.deepEqual(
					actual.config,
					expected.config,
					"rendered browser configuration",
				);
				assert.equal(actual.conf, expected.conf, "rendered nginx server block");
			});
		}
	});
}

// demo-deployment "Keyed RPC via proxy" / spa-container-runtime "Keyed RPC stays server-side": the
// keyed upstream is in the proxy block and nowhere the browser can read it.
describe("keyed upstreams stay server-side", { skip }, () => {
	const cases = [
		["custom-example", "quoting-and-upstreams", "SECRET"],
		["paymaster-admin", "single-keyed-rpc", "SECRETKEY"],
	];
	for (const [image, name, key] of cases) {
		it(`${image}/${name}`, () => {
			const env = JSON.parse(
				readFileSync(join(HERE, "fixtures", image, name, "env.json"), "utf8"),
			);
			const r = render({ layout: "hardened", image, env });
			assert.equal(r.exit, 0, r.stderr);
			assert.ok(
				!JSON.stringify(r.config).includes(key),
				"key leaked into the browser configuration",
			);
			const headers = r.conf
				.split("\n")
				.filter((l) => l.startsWith("add_header"));
			assert.ok(
				headers.length > 0 && headers.every((l) => !l.includes(key)),
				"key leaked into a response header",
			);
			assert.ok(
				r.conf
					.split("\n")
					.some((l) => l.startsWith("proxy_pass") && l.includes(key)),
				"key missing from the proxy",
			);
		});
	}
});

// A public page must not hand out the provider's quota: every generated /rpc/<chainId> proxy is
// POST-only, size-capped and rate-limited from one shared zone, and adds no header of its own
// (an add_header there would drop the server-level CSP from the proxied response).
describe("custom-example RPC proxies are restricted", { skip }, () => {
	const proxyBlocks = (conf) =>
		[...conf.matchAll(/location = \/rpc\/\d+ \{\n([\s\S]*?)\n\}/g)].map((m) =>
			m[1].split("\n"),
		);
	const cases = [
		// [fixture, rate, burst, proxy count]
		["quoting-and-upstreams", "20r/s", 40, 1],
		["infrastructure.aws--custom-example", "20r/s", 40, 2],
		["rpc-proxy-rate-override", "50r/s", 100, 1],
		["rpc-proxy-rate-per-minute-bare-host", "600r/m", 30, 1],
	];
	for (const [name, rate, burst, count] of cases) {
		it(name, () => {
			const env = JSON.parse(
				readFileSync(
					join(HERE, "fixtures", "custom-example", name, "env.json"),
					"utf8",
				),
			);
			const r = render({ layout: "hardened", image: "custom-example", env });
			assert.equal(r.exit, 0, r.stderr);
			const lines = r.conf.split("\n");
			assert.ok(
				lines.indexOf(
					`limit_req_zone $giano_rpc_limit_key zone=giano_rpc:1m rate=${rate};`,
				) < lines.indexOf("server {"),
				"the zone is declared once, above the server block",
			);
			const blocks = proxyBlocks(r.conf);
			assert.equal(blocks.length, count, "one block per keyed upstream");
			for (const block of blocks) {
				for (const directive of [
					"limit_except POST { deny all; }",
					"client_max_body_size 16k;",
					`limit_req zone=giano_rpc burst=${burst} nodelay;`,
					"limit_req_status 429;",
				]) {
					assert.ok(block.includes(directive), `missing: ${directive}`);
				}
				assert.ok(
					block.some((l) => /^proxy_pass https?:\/\/[^/]+\/.*;$/.test(l)),
					"proxy_pass carries a URI, so the upstream is not asked for /rpc/<chainId>",
				);
				assert.ok(
					!block.some((l) => l.startsWith("add_header")),
					"an add_header here would replace the server-level security headers",
				);
			}
		});
	}

	it("no upstream, no zone", () => {
		const env = JSON.parse(
			readFileSync(
				join(HERE, "fixtures", "custom-example", "csp-override", "env.json"),
				"utf8",
			),
		);
		const r = render({ layout: "hardened", image: "custom-example", env });
		assert.equal(r.exit, 0, r.stderr);
		assert.ok(!r.conf.includes("limit_req"), r.conf);
	});
});
