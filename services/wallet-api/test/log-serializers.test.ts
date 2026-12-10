import { Writable } from "node:stream";
import { pino, symbols } from "pino";
import {
	CallExecutionError,
	encodeFunctionData,
	HttpRequestError,
	parseAbi,
	RpcRequestError,
} from "viem";
import { describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import { createDb } from "../src/db/index.js";
import { logSerializers, serializeError } from "../src/log-serializers.js";

/** A logger with the service's serializers, and the lines it wrote. */
function capture() {
	const lines: string[] = [];
	const stream = new Writable({
		write(chunk, _encoding, done) {
			lines.push(chunk.toString());
			done();
		},
	});
	const log = pino({ serializers: logSerializers }, stream);
	return { log, lines };
}

const url = "http://node.internal/v2/sk-provider-key";
const calldata = encodeFunctionData({
	abi: parseAbi(["function transfer(address to, uint256 amount)"]),
	functionName: "transfer",
	args: ["0x000000000000000000000000000000000000dead", 123456789n],
});
const body = {
	jsonrpc: "2.0",
	id: 1,
	method: "eth_call",
	params: [{ data: calldata }],
};

describe("log serializers", () => {
	it("logs a viem error with its short message and its stack's frames only", () => {
		const { log, lines } = capture();
		log.error(
			{ err: new HttpRequestError({ url, body, status: 502 }) },
			"failed",
		);
		const { stack, ...err } = JSON.parse(lines[0]).err;
		expect(err).toEqual({
			type: "HttpRequestError",
			message: "HTTP request failed.",
			status: 502,
		});
		// The stack keeps its frames, under the short message.
		const [first, ...frames] = stack.split("\n");
		expect(first).toBe("HttpRequestError: HTTP request failed.");
		expect(frames.length).toBeGreaterThan(0);
		for (const frame of frames) expect(frame).toMatch(/^\s+at /);
		expect(lines[0]).not.toContain(calldata.slice(2));
		expect(lines[0]).not.toContain("sk-provider-key");
	});

	it("keeps an RPC error's code", () => {
		const { log, lines } = capture();
		const error = new RpcRequestError({
			body,
			url,
			error: { code: -32000, message: "execution reverted" },
		});
		log.warn({ error }, "failed");
		expect(JSON.parse(lines[0]).error).toMatchObject({
			type: "RpcRequestError",
			message: "RPC Request failed.",
			code: -32000,
		});
	});

	it("logs a viem error that a viem error wraps, or any error wraps, by its short message", () => {
		const { log, lines } = capture();
		const viem = new CallExecutionError(new HttpRequestError({ url, body }), {
			data: calldata,
			to: "0x000000000000000000000000000000000000dead",
		});
		log.error({ err: viem }, "viem wraps viem");
		log.error(
			{ err: new Error(`relay failed: ${viem.message}`, { cause: viem }) },
			"another error wraps viem",
		);
		expect(JSON.parse(lines[0]).err).toMatchObject({
			type: "CallExecutionError",
			message: "HTTP request failed.",
		});
		expect(JSON.parse(lines[1]).err).toMatchObject({
			type: "Error",
			message: "HTTP request failed.",
			causeType: "CallExecutionError",
		});
		for (const line of lines) {
			expect(line).not.toContain(calldata.slice(2));
			expect(line).not.toContain("sk-provider-key");
		}
	});

	it("logs any other error as pino does, with its message and stack", () => {
		const { log, lines } = capture();
		log.error({ err: new TypeError("not a viem error") }, "failed");
		log.error(new Error("passed as the first argument"));
		log.warn({ error: "a plain string" }, "failed");
		const [first, second, third] = lines.map((line) => JSON.parse(line));
		expect(first.err).toMatchObject({
			type: "TypeError",
			message: "not a viem error",
		});
		expect(first.err.stack).toContain("TypeError: not a viem error");
		expect(second.err.message).toBe("passed as the first argument");
		expect(third.error).toBe("a plain string");
	});
});

describe("wallet-api's logger", () => {
	it("uses the serializers, in the app and in its child loggers", async () => {
		const config = loadConfig({
			NODE_ENV: "test",
			GIANO_DEPLOYMENT_CLASS: "development",
			GIANO_ENVIRONMENT: "test",
			DATABASE_URL: "postgres://u:p@localhost:5432/db",
			CHAIN_ID: "31337",
			RPC_URL: "http://localhost:8545",
			BUNDLER_URL: "http://localhost:4337",
			ENTRYPOINT_ADDRESS: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
			FACTORY_ADDRESS: "0x2222222222222222222222222222222222222222",
		} as NodeJS.ProcessEnv);
		// buildApp never connects: the pool opens a connection only for a query, and the chain
		// policy seed, the one query it runs at start, is off.
		const { db, pool } = createDb(config.DATABASE_URL);
		const app = await buildApp({ config, db, seedChainPolicies: false });
		try {
			for (const logger of [app.log, app.log.child({ chainId: 31337 })]) {
				const serializers = (
					logger as unknown as Record<symbol, Record<string, unknown>>
				)[symbols.serializersSym];
				expect(serializers.err).toBe(serializeError);
				expect(serializers.error).toBe(serializeError);
			}
		} finally {
			await app.close();
			await pool.end();
		}
	});
});
