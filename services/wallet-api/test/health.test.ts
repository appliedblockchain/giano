import Fastify from "fastify";
import {
	serializerCompiler,
	validatorCompiler,
} from "fastify-type-provider-zod";
import { afterEach, describe, expect, it } from "vitest";
import type { Db } from "../src/db/index.js";
import healthRoutes from "../src/routes/health.js";
import type { ChainRegistry } from "../src/services/chains.js";

/**
 * `/readyz` and its `signer=skip` variant, with a fake database, chain registry and signer
 * (OpenSpec hsm-signing-keys, design D3, "Readiness on Helm"). The Helm readinessProbe uses
 * `signer=skip`: it checks the database and the chains, but not the shared sponsorship signer.
 */

type Fakes = {
	dbUp?: boolean;
	chainReady?: boolean;
	signer?: "ok" | "unavailable";
};

let app: ReturnType<typeof Fastify> | undefined;

async function start({ dbUp = true, chainReady = true, signer }: Fakes) {
	app = Fastify({ logger: false });
	app.setValidatorCompiler(validatorCompiler);
	app.setSerializerCompiler(serializerCompiler);
	const db = {
		execute: async () => {
			if (!dbUp) throw new Error("connection refused");
		},
	} as unknown as Db;
	const chain = {
		chainId: 31337,
		descriptor: { name: "local" },
		status: chainReady ? "ready" : "unavailable",
	};
	const registry = {
		all: [chain],
		size: 1,
		sole: chain,
	} as unknown as ChainRegistry;
	await app.register(healthRoutes, {
		db,
		version: "test",
		registry,
		sponsorshipHealth: signer ? async () => signer : undefined,
	});
	return app;
}

afterEach(async () => {
	await app?.close();
	app = undefined;
});

describe("/readyz?signer=skip", () => {
	it("is ready while the sponsorship signer is unavailable", async () => {
		const server = await start({ signer: "unavailable" });
		const res = await server.inject({
			method: "GET",
			url: "/readyz?signer=skip",
		});
		expect(res.statusCode).toBe(200);
		expect(res.json()).toEqual({ status: "ready" });
	});

	it("answers 503 when the database fails", async () => {
		const server = await start({ dbUp: false, signer: "ok" });
		const res = await server.inject({
			method: "GET",
			url: "/readyz?signer=skip",
		});
		expect(res.statusCode).toBe(503);
		expect(res.json()).toEqual({
			status: "unavailable",
			message: "database unavailable",
		});
	});

	it("answers 503 when no chain is ready", async () => {
		const server = await start({ chainReady: false, signer: "ok" });
		const res = await server.inject({
			method: "GET",
			url: "/readyz?signer=skip",
		});
		expect(res.statusCode).toBe(503);
		expect(res.json()).toEqual({
			status: "unavailable",
			message: "no configured chain is currently available",
		});
	});

	it("rejects any other value of signer", async () => {
		const server = await start({ signer: "ok" });
		const res = await server.inject({
			method: "GET",
			url: "/readyz?signer=check",
		});
		expect(res.statusCode).toBe(400);
	});
});

describe("/readyz without signer=skip", () => {
	it("answers 503 while the sponsorship signer is unavailable", async () => {
		const server = await start({ signer: "unavailable" });
		const res = await server.inject({ method: "GET", url: "/readyz" });
		expect(res.statusCode).toBe(503);
		expect(res.json()).toEqual({
			status: "unavailable",
			message: "the sponsorship signer is unavailable",
		});
	});

	it("reports sponsorship ok when the signer is available", async () => {
		const server = await start({ signer: "ok" });
		const res = await server.inject({ method: "GET", url: "/readyz" });
		expect(res.statusCode).toBe(200);
		expect(res.json()).toEqual({ status: "ready", sponsorship: "ok" });
	});
});
