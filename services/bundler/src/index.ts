import { pino } from "pino";
import { privateKeyToAccount } from "viem/accounts";
import { type BundlerConfig, ConfigError, loadConfig } from "./config.js";
import { logSerializers } from "./log-serializers.js";
import { createMetrics } from "./metrics.js";
import { createChainRegistry } from "./registry.js";
import { createRpcServer } from "./rpc.js";

let config: BundlerConfig;
try {
	config = loadConfig();
} catch (error) {
	if (!(error instanceof ConfigError)) throw error;
	console.error(error.message);
	process.exit(1);
}

if (config.executorKind === "hsm") {
	// The KMS lanes come with the next change of this stack (OpenSpec hsm-signing-keys, task 3.3).
	console.error("FATAL: BUNDLER_EXECUTOR_KIND=hsm is not supported yet");
	process.exit(1);
}
const executors = config.executors.flatMap((executor) =>
	executor.kind === "local" ? [privateKeyToAccount(executor.privateKey)] : [],
);

const log = pino({
	level: config.logLevel,
	base: { service: "giano-bundler" },
	// viem's errors carry calldata and the node's URL: log only their short message.
	serializers: logSerializers,
});
for (const warning of config.warnings) log.warn(warning);

const metrics = createMetrics();
const registry = createChainRegistry({
	chains: config.chains,
	executors,
	resubmitTimeoutMs: config.resubmitTimeoutMs,
	maxReplacements: config.maxReplacements,
	pollIntervalMs: config.pollIntervalMs,
	log,
	metrics,
});
registry.start();

const server = createRpcServer({ registry, metrics, log });
server.listen(config.port, config.host, () => {
	log.info(
		{
			port: config.port,
			chains: config.chains.map((chain) => chain.chainId),
			executors: executors.length,
		},
		"giano-bundler listening",
	);
});

// The image's runtime has no init process: Node runs as PID 1, which has no default action for
// SIGTERM, so without this handler ECS waits out the stop timeout and sends SIGKILL. In-flight
// transactions are not lost by exiting — they are on the chain's mempool, and receipts are found
// from the chain's logs after a restart.
for (const signal of ["SIGTERM", "SIGINT"] as const) {
	process.once(signal, () => {
		log.info({ signal }, "shutting down");
		registry.stop();
		server.close();
		setTimeout(() => process.exit(0), 500).unref();
	});
}
