#!/usr/bin/env node
// Collect every environment the repository starts the three SPA images with, as parity fixtures:
//   fixtures/<image>/<case>/env.json
//
// Sources: each deploy/docker-compose.*.yml (resolved by `docker compose config`, with a
// placeholder for any variable the file insists on), the Helm chart's defaults (hand-written —
// there is no helm in CI — and kept next to the template they mirror), and the error cases each
// entrypoint promises to refuse. Re-run after changing a compose file; commit the result.

import { execFileSync } from "node:child_process";
import { mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../..");
const FIXTURES = join(HERE, "fixtures");

export const IMAGES = {
	"wallet-web": "services/wallet-web",
	"paymaster-admin": "services/paymaster-admin",
	"custom-example": "services/custom-example",
};

// The name each image is published under (ghcr.io/appliedblockchain/giano-<name>).
const PUBLISHED = {
	"wallet-web": "wallet-web",
	"paymaster-admin": "paymaster-admin",
	"custom-example": "example",
};

// A value of the right shape for a variable a compose file requires, so the fixture renders like a
// real deployment would rather than tripping over a non-numeric chain id.
function placeholder(name) {
	// the backend chain document, which the AWS reference also hands to the console
	if (name === "GIANO_CHAINS")
		return `[{"chainId":84532,"name":"Base Sepolia","rpcUrl":"https://rpc-url.example/key","sponsorshipPaymaster":"0x${"ab".repeat(20)}","paymasterAdmin":{"refreshSeconds":15}}]`;
	if (/(^|_)ID$/.test(name)) return "84532";
	if (/ADDRESS$/.test(name)) return `0x${"ab".repeat(20)}`;
	if (/URL$/.test(name))
		return `https://${name.toLowerCase().replace(/_/g, "-")}.example`;
	if (/HOST$/.test(name))
		return `${name.toLowerCase().replace(/_/g, "-")}.example`;
	return `placeholder-${name.toLowerCase()}`;
}

function composeServices(file) {
	const env = { ...process.env };
	for (let attempt = 0; attempt < 40; attempt++) {
		try {
			const out = execFileSync(
				"docker",
				["compose", "-f", file, "config", "--format", "json"],
				{
					cwd: ROOT,
					env,
					stdio: ["ignore", "pipe", "pipe"],
				},
			);
			return JSON.parse(out.toString()).services;
		} catch (err) {
			const m = String(err.stderr).match(/required variable (\w+) is missing/);
			if (!m) throw err;
			env[m[1]] = placeholder(m[1]);
		}
	}
	throw new Error(`${file}: too many required variables`);
}

// Overrides that only make sense on top of another file (`-f base -f override`); alone they are
// not a compose project and `docker compose config` refuses them. They start no SPA of their own.
const OVERRIDES = new Set([
	"docker-compose.e2e.ci.yml",
	"docker-compose.rehearsal.yml",
]);

function fromCompose() {
	const cases = [];
	const files = readdirSync(join(ROOT, "deploy")).filter(
		(f) => /^docker-compose\..*\.yml$/.test(f) && !OVERRIDES.has(f),
	);
	for (const file of files) {
		const services = composeServices(join("deploy", file));
		for (const [svc, def] of Object.entries(services)) {
			// built from source (the local stacks) or pulled by name (the reference deployment)
			const df = def.build?.dockerfile ?? "";
			const pulled = (def.image ?? "").match(/\/giano-([a-z-]+):/)?.[1];
			const image = Object.keys(IMAGES).find(
				(k) => df.startsWith(IMAGES[k]) || PUBLISHED[k] === pulled,
			);
			if (!image) continue;
			const env = Object.fromEntries(
				Object.entries(def.environment ?? {}).filter(([, v]) => v !== null),
			);
			cases.push({
				image,
				name: `${file.replace(/^docker-compose\.|\.yml$/g, "")}--${svc}`,
				env,
			});
		}
	}
	return cases;
}

// deploy/helm/giano/templates/wallet-web.yaml for a values file with one config.chains entry
// ({ chainId: 8453, name: Base, rpcUrl }) and no walletWeb.chains: the wallet's list is derived.
const helm = [
	{
		image: "wallet-web",
		name: "helm-one-chain",
		env: {
			GIANO_CHAINS: '[{"chainId":8453,"name":"Base"}]',
			GIANO_WALLET_API_UPSTREAM: "http://giano-wallet-api:8080",
		},
	},
];

const CHAINS_A =
	'[{"chainId":31337,"name":"Devnet A","rpcUrl":"http://rpc.example"}]';

const WALLET_CHAINS = '[{"chainId":8453,"name":"Base"}]';
const KEYED_DEPLOYMENT =
	'[{"name":"chain 8453","chainId":8453,"rpcUrl":"https://base.example/v2/SECRETKEY",' +
	'"sponsorshipPaymaster":"0x00000000000000000000000000000000000000bb"}]';

// What each entrypoint must refuse, plus inputs that exercise quoting and optional branches.
// The err-removed-* cases hold the refusal of the single-chain variables removed in 10.0.0
// (openspec spa-container-runtime, demo-deployment): each must stop start-up and be named.
const edge = [
	{
		image: "wallet-web",
		name: "err-no-upstream",
		env: { GIANO_CHAINS: WALLET_CHAINS },
	},
	{
		image: "wallet-web",
		name: "err-no-chain",
		env: { GIANO_WALLET_API_UPSTREAM: "http://api:8080" },
	},
	{
		image: "wallet-web",
		name: "err-chains-and-chain-id",
		env: {
			GIANO_WALLET_API_UPSTREAM: "http://api:8080",
			GIANO_CHAINS: "[]",
			GIANO_CHAIN_ID: "1",
		},
	},
	{
		// what the Helm chart rendered before config.chains was required
		image: "wallet-web",
		name: "err-removed-chain-id-alone",
		env: {
			GIANO_CHAIN_ID: "8453",
			GIANO_WALLET_API_UPSTREAM: "http://giano-wallet-api:8080",
		},
	},
	{
		// what Terraform set beside GIANO_CHAINS until this release
		image: "wallet-web",
		name: "err-removed-sponsorship-mode",
		env: {
			GIANO_WALLET_API_UPSTREAM: "http://api:8080",
			GIANO_CHAINS: WALLET_CHAINS,
			GIANO_SPONSORSHIP_MODE: "service",
		},
	},
	{
		image: "wallet-web",
		name: "err-removed-scalars",
		env: {
			GIANO_WALLET_API_UPSTREAM: "http://api:8080",
			GIANO_CHAINS: WALLET_CHAINS,
			GIANO_CHAIN_ID: "84532",
			GIANO_RPC_URL: "https://rpc.example/key",
			GIANO_BUNDLER_URL: "https://bundler.example",
			GIANO_FACTORY_ADDRESS: "0x00000000000000000000000000000000000000ff",
			GIANO_PAYMASTER_ADDRESS: "0x00000000000000000000000000000000000000aa",
			GIANO_SPONSORSHIP_MODE: "test-paymaster",
			GIANO_PAYMASTER_SERVICE_URL: "/api/v1/paymaster",
			GIANO_NATIVE_CURRENCY_SYMBOL: "SDR",
			GIANO_NATIVE_CURRENCY_DECIMALS: "18",
		},
	},
	{
		// one chain, with every field the removed scalars used to set
		image: "wallet-web",
		name: "one-chain-test-paymaster",
		env: {
			GIANO_WALLET_API_UPSTREAM: "http://api:8080",
			GIANO_CHAINS:
				'[{"chainId":84532,"rpcUrl":"https://rpc.example/key","bundlerUrl":"https://bundler.example",' +
				'"sponsorship":"test-paymaster","testPaymasterAddress":"0x00000000000000000000000000000000000000aa",' +
				'"nativeCurrency":{"symbol":"SDR","decimals":18}}]',
			GIANO_CSP_CONNECT_SRC: "https://rpc.example https://bundler.example",
		},
	},
	{
		image: "wallet-web",
		name: "prefer-mobile",
		env: {
			GIANO_WALLET_API_UPSTREAM: "http://api:8080",
			GIANO_CHAINS: WALLET_CHAINS,
			GIANO_PASSKEY_DEVICE_PREFERENCE: "prefer-mobile",
		},
	},
	{ image: "paymaster-admin", name: "err-nothing", env: {} },
	{
		image: "paymaster-admin",
		name: "err-removed-chain-id-alone",
		env: { GIANO_CHAIN_ID: "1" },
	},
	{
		image: "paymaster-admin",
		name: "err-removed-scalars",
		env: {
			GIANO_DEPLOYMENTS: KEYED_DEPLOYMENT,
			GIANO_CHAIN_ID: "8453",
			GIANO_RPC_URL: "https://base.example/v2/SECRETKEY",
			GIANO_PAYMASTER_ADDRESS: "0x00000000000000000000000000000000000000bb",
			GIANO_ENVIRONMENT_LABEL: "dev (Base)",
			GIANO_WALLET_RPC_URL: "https://mainnet.base.org",
			GIANO_TIMELOCK_ADDRESS: "0x00000000000000000000000000000000000000a1",
			GIANO_TIMELOCK_DELAYS: '{"minDelay":300}',
			GIANO_EXPLORER_URL: "https://basescan.org",
			GIANO_WRITE_GAS_LIMIT: "1000000",
			GIANO_REFRESH_SECONDS: "15",
		},
	},
	{
		image: "paymaster-admin",
		name: "err-malformed-json",
		env: { GIANO_DEPLOYMENTS: '[{"name":' },
	},
	{
		image: "paymaster-admin",
		name: "single-keyed-rpc",
		env: { GIANO_DEPLOYMENTS: KEYED_DEPLOYMENT },
	},
	// a per-minute proxy rate gets a two-second burst; a low one keeps a burst of at least one
	{
		image: "paymaster-admin",
		name: "single-keyed-rpc-per-minute",
		env: {
			GIANO_DEPLOYMENTS: KEYED_DEPLOYMENT,
			GIANO_RPC_PROXY_RATE: "600r/m",
		},
	},
	{
		image: "paymaster-admin",
		name: "single-keyed-rpc-low-per-minute",
		env: {
			GIANO_DEPLOYMENTS: KEYED_DEPLOYMENT,
			GIANO_RPC_PROXY_RATE: "60r/m",
		},
	},
	{
		image: "paymaster-admin",
		name: "multi-proxy-off",
		env: {
			GIANO_RPC_PROXY: "false",
			GIANO_DEPLOYMENTS:
				'[{"name":"A","chainId":1,"rpcUrl":"https://a.example/rpc","bundlerUrl":"https://hidden","refreshSeconds":30},' +
				'{"name":"B","chainId":2,"rpcUrl":"/rpc/2","walletRpcUrl":"https://public.example"}]',
		},
	},
	{
		// The backend chain document wallet-api and the bundler read, passed straight through: the
		// console's settings come from its own section, and the other sections never reach the browser.
		image: "paymaster-admin",
		name: "shared-chain-document",
		env: {
			GIANO_DEPLOYMENTS:
				'[{"chainId":84532,"name":"Base Sepolia","rpcUrl":"https://base.example/v2/SECRETKEY",' +
				'"entryPoint":"0x433709009B8330FDa32311DF1C2AFA402eD8D009","sponsorshipPaymaster":"0x00000000000000000000000000000000000000bb",' +
				'"walletApi":{"policy":{"allowedPaymasters":["0x00000000000000000000000000000000000000bb"]}},"bundler":{"chainType":"op-stack"},' +
				'"paymasterAdmin":{"walletRpcUrl":"https://sepolia.base.org","refreshSeconds":20}}]',
		},
	},
	{
		image: "paymaster-admin",
		name: "multi-proxy-bare-host",
		env: {
			GIANO_DEPLOYMENTS:
				'[{"name":"A","chainId":1,"rpcUrl":"http://anvil:8545"}]',
		},
	},
	{
		image: "custom-example",
		name: "err-no-wallet",
		env: { GIANO_CHAINS: CHAINS_A },
	},
	{
		image: "custom-example",
		name: "err-no-chains",
		env: { GIANO_WALLET_URL: "https://w.example" },
	},
	{
		image: "custom-example",
		name: "err-chains-and-chain-id",
		env: {
			GIANO_WALLET_URL: "https://w.example",
			GIANO_CHAINS: CHAINS_A,
			GIANO_CHAIN_ID: "1",
		},
	},
	{
		image: "custom-example",
		name: "err-not-array",
		env: { GIANO_WALLET_URL: "https://w.example", GIANO_CHAINS: "{}" },
	},
	// bracketed but not JSON: the previous script let this through to a config.js that does not parse
	{
		image: "custom-example",
		name: "err-malformed-json",
		env: {
			GIANO_WALLET_URL: "https://w.example",
			GIANO_CHAINS: "[ not json ]",
		},
	},
	{
		// the removed scalar pair alone: two chains, a token and the single proxy upstream
		image: "custom-example",
		name: "err-removed-scalars-two-chains",
		env: {
			GIANO_WALLET_URL: "https://w.example",
			GIANO_CHAIN_ID: "31337",
			GIANO_CHAIN_NAME: "Devnet A",
			GIANO_RPC_URL: "http://rpc-a.example",
			GIANO_CHAIN_B_ID: "31338",
			GIANO_CHAIN_B_NAME: 'Devnet "B"',
			GIANO_RPC_B_URL: "http://rpc-b.example",
			GIANO_TEST_ERC20: "0x00000000000000000000000000000000000000cc",
			GIANO_RPC_UPSTREAM: "https://keyed.example/abc",
		},
	},
	{
		image: "custom-example",
		name: "err-removed-b-without-rpc",
		env: {
			GIANO_WALLET_URL: "https://w.example",
			GIANO_CHAIN_ID: "31337",
			GIANO_RPC_URL: "http://rpc-a.example",
			GIANO_CHAIN_B_ID: "31338",
		},
	},
	{
		// what the removed pair used to convert to: two chains, a token, and a proxied keyed RPC
		image: "custom-example",
		name: "two-chains-token-and-upstream",
		env: {
			GIANO_WALLET_URL: "https://w.example",
			GIANO_CHAINS:
				'[{"chainId":31337,"name":"chain 31337","rpcUrl":"http://rpc-a.example","defaultToken":"0x00000000000000000000000000000000000000cc"},' +
				'{"chainId":31338,"name":"Devnet \\"B\\"","rpcUrl":"http://rpc-b.example","defaultToken":"0x00000000000000000000000000000000000000cc"}]',
			GIANO_RPC_UPSTREAM_31337: "https://keyed.example/abc",
		},
	},
	{
		image: "custom-example",
		name: "quoting-and-upstreams",
		env: {
			GIANO_WALLET_URL: "https://w.example/it's",
			GIANO_OTHER_WALLET_URL: "https://other.example",
			GIANO_APP_LABEL: "O'Brien's $HOME \\ \"demo\"",
			GIANO_CHAINS:
				'[\n  { "chainId": 1, "name": "One", "rpcUrl": "/rpc/1" },\n  { "chainId": 2, "name": "Two", "rpcUrl": "https://two.example/path?key=1" }\n]',
			GIANO_RPC_UPSTREAM_1: "https://keyed.example/v2/SECRET",
		},
	},
	{
		image: "custom-example",
		name: "csp-override",
		env: {
			GIANO_WALLET_URL: "https://w.example",
			GIANO_CHAINS: CHAINS_A,
			GIANO_CSP_CONNECT_SRC: "https://x.example",
		},
	},
];

function main() {
	const cases = [...fromCompose(), ...helm, ...edge];
	for (const image of Object.keys(IMAGES)) {
		rmSync(join(FIXTURES, image), { recursive: true, force: true });
	}
	for (const c of cases) {
		const dir = join(FIXTURES, c.image, c.name);
		mkdirSync(dir, { recursive: true });
		writeFileSync(join(dir, "env.json"), `${JSON.stringify(c.env, null, 2)}\n`);
	}
	console.log(`wrote ${cases.length} fixtures`);
}

if (
	process.argv[1] &&
	resolve(process.argv[1]) === fileURLToPath(import.meta.url)
)
	main();
