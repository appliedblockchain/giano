/**
 * What the guided wizard (deploy/guided.ts) and the operator launcher (deploy/operations.ts) both do
 * before anything else: pick the chain profile, load the operator's dotenv file, refuse an
 * environment that names another chain, find the RPC, and ask for typed confirmations. Each tool
 * passes its own wording, so its messages stay its own.
 */
import { resolve } from "node:path";
import { activateRehearsal } from "./config";
import { formerKeyNameProblem } from "./keys";
import {
	type ChainProfile,
	formerProfileSelectionProblem,
	listProfiles,
	loadProfile,
	type ProfileFile,
	REPO_ROOT,
} from "./profiles";

/**
 * An error whose message is meant for the operator. Both tools print it as it is, and replace any
 * other error by a fixed sentence, so that a provider URL or key in a library's error never reaches
 * the terminal.
 */
export class OperatorError extends Error {}

/**
 * Stops the wizard or the launcher when the former key name is set, in the shell or in the operator
 * file: both tools read the canonical deployer's key and the role admin's under their own names.
 */
export function refuseFormerKeyNameForOperator(tool: string): void {
	const problem = formerKeyNameProblem(tool, [
		"canonicalDeployer",
		"roleAdmin",
	]);
	if (problem) throw new OperatorError(problem);
}

/** The question asked when neither --chain nor --chain-config names a profile. */
export function chainProfilePrompt(): string {
	return `Chain profile (${listProfiles().join(", ")})`;
}

/**
 * The profile --chain or --chain-config names, else the one `askChain` answers with. The former
 * --config and --profile, and GIANO_PROFILE, are refused by name first.
 */
export async function selectProfile(
	values: {
		chain?: string;
		"chain-config"?: string;
		config?: string;
		profile?: string;
	},
	askChain: () => Promise<string | undefined>,
): Promise<ProfileFile> {
	const former = formerProfileSelectionProblem(values);
	if (former) throw new OperatorError(former);
	return loadProfile(
		values.chain || values["chain-config"]
			? { chain: values.chain, chainConfig: values["chain-config"] }
			: { chain: await askChain() },
	);
}

/**
 * Loads the operator's dotenv file (--env-file, relative to the repository root) into the
 * environment, then refuses an environment that still sets the former key name (deploy/keys.ts),
 * which an operator file written before each key had its own name does, and one whose CHAIN_ID or
 * DEPLOY_CHAIN_ID names another chain than the profile's. `tool` is the command, for the refusal.
 */
export function loadOperatorEnv(
	profile: ChainProfile,
	envFile: string | undefined,
	messages: {
		tool: string;
		unreadable: string;
		mismatch: (field: string) => string;
	},
): void {
	if (envFile) {
		try {
			process.loadEnvFile(resolve(REPO_ROOT, envFile));
		} catch {
			throw new OperatorError(messages.unreadable);
		}
	}
	refuseFormerKeyNameForOperator(messages.tool);
	for (const field of ["CHAIN_ID", "DEPLOY_CHAIN_ID"]) {
		if (process.env[field] && Number(process.env[field]) !== profile.chainId)
			throw new OperatorError(messages.mismatch(field));
	}
}

/**
 * The RPC URL: `flag`, else the profile's own environment variable, else DEPLOY_RPC_URL, else
 * `fallback` (the profile's public URL, or a prompt that offers it).
 */
export async function resolveRpc(
	profile: ChainProfile,
	options: { flag?: string; fallback: () => string | Promise<string> },
): Promise<string> {
	return (
		options.flag ??
		process.env[profile.rpcUrlEnv] ??
		process.env.DEPLOY_RPC_URL ??
		(await options.fallback())
	);
}

/**
 * Turns a rehearsal on when its variable is set (config.ts activateRehearsal), with a refusal the
 * operator can read.
 */
export async function activateOperatorRehearsal(
	client: Parameters<typeof activateRehearsal>[0],
): Promise<Awaited<ReturnType<typeof activateRehearsal>>> {
	try {
		return await activateRehearsal(client);
	} catch (error) {
		throw new OperatorError(
			error instanceof Error ? error.message : String(error),
		);
	}
}

/**
 * A typed confirmation: `ask` puts `label` to the operator, and the answer must be `phrase`. A
 * verified rehearsal answers by itself, and prints what it answered.
 */
export function makeConfirm(options: {
	rehearsal: unknown;
	ask: (label: string) => Promise<string>;
}): (label: string, phrase: string) => Promise<boolean> {
	return async (label, phrase) => {
		if (options.rehearsal) {
			console.log(`${label}: ${phrase} (rehearsal)`);
			return true;
		}
		return (await options.ask(label)) === phrase;
	};
}
