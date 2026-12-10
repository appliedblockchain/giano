import Fastify from "fastify";
import { afterEach, describe, expect, it, vi } from "vitest";
import metricsPlugin from "../src/plugins/metrics.js";

async function metricsApp() {
	const app = Fastify();
	await app.register(metricsPlugin, {});
	await app.ready();
	const lagSeconds = async () => {
		const { body } = await app.inject({ method: "GET", url: "/metrics" });
		return [
			...body.matchAll(
				/^giano_paymaster_watcher_lag_seconds\{chain="(\d+)"\} (\S+)$/gm,
			),
		].map(([, chain, value]) => [chain, Number(value)]);
	};
	return { app, lagSeconds };
}

describe("giano_paymaster_watcher_lag_seconds", () => {
	afterEach(() => {
		vi.useRealTimers();
	});

	it("grows from the last completed pass while no pass completes", async () => {
		vi.useFakeTimers({ toFake: ["Date"] });
		vi.setSystemTime(new Date("2026-12-04T10:00:00Z"));
		const { app, lagSeconds } = await metricsApp();

		app.metrics.watcherPassed("19872");
		vi.setSystemTime(new Date("2026-12-04T10:00:05Z"));
		expect(await lagSeconds()).toEqual([["19872", 5]]);
		vi.setSystemTime(new Date("2026-12-04T10:10:05Z"));
		expect(await lagSeconds()).toEqual([["19872", 605]]);

		app.metrics.watcherPassed("19872");
		vi.setSystemTime(new Date("2026-12-04T10:10:07Z"));
		expect(await lagSeconds()).toEqual([["19872", 2]]);
		await app.close();
	});

	it("is absent before the watcher takes the lock and after it stops", async () => {
		const { app, lagSeconds } = await metricsApp();

		expect(await lagSeconds()).toEqual([]);
		app.metrics.watcherPassed("19872");
		app.metrics.watcherPassed("11155111");
		expect((await lagSeconds()).map(([chain]) => chain).sort()).toEqual([
			"11155111",
			"19872",
		]);
		app.metrics.watcherStopped("19872");
		expect((await lagSeconds()).map(([chain]) => chain)).toEqual(["11155111"]);
		await app.close();
	});
});
