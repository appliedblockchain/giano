/**
 * Every environment wallet-api runs in, keyed by GIANO_ENVIRONMENT — the one piece of deployment
 * identity the image cannot know by itself. What an environment IS lives here, in code, so changing
 * it is a reviewed release rather than an edited variable (specs/PLATFORM-ADMIN-SPECS.md §4.1).
 *
 * - `siweDomain` / `siweUri`: what every platform admin sign-in message carries — paymaster-admin's
 *   host, which DNS and Terraform decide. `null` means the environment runs no console, and no
 *   platform admin route is registered. Never stored in the database: a wrong value would sign every
 *   platform admin out, including whoever set it.
 * - `bootstrapAdmins`: written by the init step (src/init.ts) ONLY into an platform admins table that
 *   is empty. After that the table belongs to the platform admins, who manage it in the console; a later
 *   release changing this list changes nothing in a database that has a platform admin. Addresses are
 *   public, so committing them is safe — what matters is who holds the keys.
 * - `localStack`: a compose stack on a developer machine or in CI. Only these may load tenant
 *   fixtures, so no live configuration can create a tenant.
 * - `environmentChoosesSigner`: the environment runs no admin app (paymaster-admin), so no one could
 *   switch the sponsorship signer stored in the database. Each replica signs with the signer from its
 *   own environment (`SPONSORSHIP_SIGNER_KIND`, `SPONSORSHIP_SIGNER_KEY_REF`), and the stored signer
 *   only records it (openspec hsm-signing-keys, design D3). Set on `reference`, `local-dev` and
 *   `local-sepolia` only. Everywhere else the stored signer decides, and a platform admin switches it.
 *
 * `reference` is the one exception to "in code". A self-hosted install is not Giano's, so Giano
 * cannot commit its console host or its admins. `reference` reads them from two variables instead
 * (see `ReferenceConsole`). Without them it runs no console, as before. The operator decides how
 * those variables are reviewed: in a TEE, they sit in the measured configuration.
 */

export type PlatformAdminSeed = { id: string; address: `0x${string}` };

export type Environment = {
	siweDomain: string | null;
	/** Defaults to https://<siweDomain>. */
	siweUri?: string;
	bootstrapAdmins: readonly PlatformAdminSeed[];
	localStack: boolean;
	environmentChoosesSigner?: true;
};

const GIOVANNI: PlatformAdminSeed = {
	id: "giovanni",
	address: "0xFebBB1e5b6D66E6281d0d4d4816f76B69365a09d",
};
/** anvil's account 0: holds every devnet paymaster role, and is the console's injected e2e wallet. */
const ANVIL_0: PlatformAdminSeed = {
	id: "admin-console",
	address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
};
/** anvil's account 3: holds no paymaster role; signs in from e2e/tests/platform-admin.spec.ts. */
const ANVIL_3: PlatformAdminSeed = {
	id: "admin-e2e",
	address: "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
};

export const ENVIRONMENTS = {
	// ── Live (infra/iac workspaces) ─────────────────────────────────────────────────────────────
	// The hosts are infra/iac's `paymaster.<dns_prefix>.<dns_zone>`; prd's zone is expected to change.
	dev: {
		siweDomain: "paymaster.dev.giano.appliedblockchain.dev",
		bootstrapAdmins: [GIOVANNI],
		localStack: false,
	},
	stg: {
		siweDomain: "paymaster.stg.giano.appliedblockchain.dev",
		bootstrapAdmins: [GIOVANNI],
		localStack: false,
	},
	prd: {
		siweDomain: "paymaster.giano.appliedblockchain.dev",
		bootstrapAdmins: [GIOVANNI],
		localStack: false,
	},
	// A client-run deployment from deploy/docker-compose.reference.yml. No console unless the
	// operator sets GIANO_CONSOLE_DOMAIN (see ReferenceConsole below).
	reference: {
		siweDomain: null,
		bootstrapAdmins: [],
		localStack: false,
		environmentChoosesSigner: true,
	},

	// ── Local stacks (deploy/docker-compose.*.yml) ───────────────────────────────────────────────
	e2e: {
		siweDomain: "paymaster.localhost",
		siweUri: "http://paymaster.localhost",
		bootstrapAdmins: [ANVIL_3, ANVIL_0, GIOVANNI],
		localStack: true,
	},
	"local-infra": {
		siweDomain: "paymaster.giano.localhost",
		siweUri: "http://paymaster.giano.localhost",
		bootstrapAdmins: [ANVIL_0, GIOVANNI],
		localStack: true,
	},
	// docker-compose.dev.yml and docker-compose.chain.yml run no console
	"local-dev": {
		siweDomain: null,
		bootstrapAdmins: [GIOVANNI],
		localStack: true,
		environmentChoosesSigner: true,
	},
	"local-sepolia": {
		siweDomain: null,
		bootstrapAdmins: [GIOVANNI],
		localStack: true,
		environmentChoosesSigner: true,
	},
	// the wallet-api test suite; its platform admins are written by the suite itself
	test: {
		siweDomain: "paymaster.localhost",
		siweUri: "http://paymaster.localhost",
		bootstrapAdmins: [],
		localStack: true,
	},
} as const satisfies Record<string, Environment>;

export type EnvironmentName = keyof typeof ENVIRONMENTS;
export const ENVIRONMENT_NAMES = Object.keys(ENVIRONMENTS) as [
	EnvironmentName,
	...EnvironmentName[],
];

/** Whether the named environment chooses the sponsorship signer (see `environmentChoosesSigner` above). */
export function environmentChoosesSigner(name: string | undefined): boolean {
	return Boolean(
		name &&
			name in ENVIRONMENTS &&
			(ENVIRONMENTS[name as EnvironmentName] as Environment)
				.environmentChoosesSigner,
	);
}

export type ResolvedEnvironment = Omit<Environment, "siweUri"> & {
	name: EnvironmentName;
	siweUri: string | null;
};

/**
 * A self-hosted install's console, from `GIANO_CONSOLE_DOMAIN` and `GIANO_BOOTSTRAP_ADMINS`. Only
 * `reference` reads them. An empty value counts as unset.
 *
 * - `consoleDomain`: the console's hostname, e.g. `console.example.com`. It becomes `siweDomain`,
 *   and `siweUri` is `https://<consoleDomain>`.
 * - `bootstrapAdmins`: a comma-separated list of addresses. The init step writes them only into an
 *   empty platform admins table, as for every other environment. Each gets the id
 *   `admin-<address without 0x, lowercase>`.
 */
export type ReferenceConsole = {
	consoleDomain?: string;
	bootstrapAdmins?: string;
};

/** A hostname: lowercase labels of letters, digits and inner hyphens, at least two labels. No scheme, port or path. */
const HOSTNAME =
	/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;

function parseBootstrapAdmins(raw: string): PlatformAdminSeed[] {
	const entries = raw.split(",").map((entry) => entry.trim());
	const seen = new Set<string>();
	return entries.map((entry) => {
		if (!ADDRESS.test(entry)) {
			throw new Error(
				`GIANO_BOOTSTRAP_ADMINS must be a comma-separated list of 0x addresses (got "${entry}")`,
			);
		}
		const address = entry.toLowerCase();
		if (seen.has(address)) {
			throw new Error(`GIANO_BOOTSTRAP_ADMINS lists ${entry} twice`);
		}
		seen.add(address);
		return {
			id: `admin-${address.slice(2)}`,
			address: entry as `0x${string}`,
		};
	});
}

/**
 * The environment named by GIANO_ENVIRONMENT, with its sign-in URI resolved. Throws on an unknown
 * name, and on a `reference` console that is not valid. `reference` is optional: without it every
 * environment resolves as before.
 */
export function resolveEnvironment(
	name: string | undefined,
	reference: ReferenceConsole = {},
): ResolvedEnvironment {
	if (!name || !(name in ENVIRONMENTS)) {
		throw new Error(
			`GIANO_ENVIRONMENT must be one of ${ENVIRONMENT_NAMES.join(", ")} (got ${name ? `"${name}"` : "nothing"})`,
		);
	}
	const consoleDomain = reference.consoleDomain || undefined;
	const rawAdmins = reference.bootstrapAdmins || undefined;
	if (name !== "reference" && (consoleDomain || rawAdmins)) {
		throw new Error(
			`GIANO_CONSOLE_DOMAIN and GIANO_BOOTSTRAP_ADMINS apply only to GIANO_ENVIRONMENT=reference; "${name}" takes its console from src/environments.ts`,
		);
	}
	if (rawAdmins && !consoleDomain) {
		throw new Error(
			"GIANO_BOOTSTRAP_ADMINS is set without GIANO_CONSOLE_DOMAIN: with no console, those admins could never sign in",
		);
	}
	if (consoleDomain && !HOSTNAME.test(consoleDomain)) {
		throw new Error(
			`GIANO_CONSOLE_DOMAIN must be a lowercase hostname, without scheme, port or path (got "${consoleDomain}")`,
		);
	}

	const environment: Environment = consoleDomain
		? {
				...ENVIRONMENTS.reference,
				siweDomain: consoleDomain,
				bootstrapAdmins: rawAdmins ? parseBootstrapAdmins(rawAdmins) : [],
			}
		: ENVIRONMENTS[name as EnvironmentName];
	const siweUri = environment.siweDomain
		? (environment.siweUri ?? `https://${environment.siweDomain}`)
		: null;
	return { ...environment, name: name as EnvironmentName, siweUri };
}
