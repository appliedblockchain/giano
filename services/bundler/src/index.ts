import { pino } from "pino";
import { type BundlerConfig, ConfigError, loadConfig } from "./config.js";
import { awsKmsKeyProvider } from "./kms.js";
import { type LaneSet, resolveLanes } from "./lanes.js";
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

const log = pino({
	level: config.logLevel,
	base: { service: "giano-bundler" },
	// viem's errors carry calldata and the node's URL: log only their short message.
	serializers: logSerializers,
});
for (const warning of config.warnings) log.warn(warning);

// The executor lanes (design D5). A KMS key that does not answer at boot becomes a pending lane and
// the bundler starts anyway; two keys with one address refuse start-up.
let lanes: LaneSet;
try {
	lanes = await resolveLanes(config.executors, {
		providerFor: (keyRef) => awsKmsKeyProvider(keyRef),
		log,
	});
} catch (error) {
	if (!(error instanceof ConfigError)) throw error;
	log.fatal(error.message);
	process.exit(1);
}
lanes.start();

const metrics = createMetrics();
const registry = createChainRegistry({
	chains: config.chains,
	lanes,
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
			executorKind: config.executorKind,
			executors: lanes.list().length,
			pendingLanes: lanes.pending().length,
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
		lanes.stop();
		registry.stop();
		server.close();
		setTimeout(() => process.exit(0), 500).unref();
	});
}
