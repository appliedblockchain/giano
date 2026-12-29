import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { prChecksArgs, readPrChecks } from "./exec.mjs";
import { ROOT } from "./repo.mjs";

describe("ROOT", () => {
	it("is the repository root", () => {
		assert.ok(existsSync(join(ROOT, "pnpm-workspace.yaml")));
		assert.ok(existsSync(join(ROOT, "scripts", "lib", "repo.mjs")));
	});
});

describe("prChecksArgs", () => {
	it("asks for the fields ciState reads", () => {
		assert.deepEqual(prChecksArgs(12), [
			"pr",
			"checks",
			"12",
			"--json",
			"name,bucket,link,workflow",
		]);
	});
});

describe("readPrChecks", () => {
	const failure = (fields) => Object.assign(new Error("gh failed"), fields);

	it("returns what the read returns", () => {
		const checks = [{ name: "lint", bucket: "pass" }];
		assert.equal(
			readPrChecks(() => checks),
			checks,
		);
		assert.equal(
			readPrChecks(() => null),
			null,
		);
	});

	it("reads the checks from stdout when gh exits non-zero for failing or pending checks", () => {
		assert.deepEqual(
			readPrChecks(() => {
				throw failure({ stdout: '[{"name":"lint","bucket":"fail"}]\n' });
			}),
			[{ name: "lint", bucket: "fail" }],
		);
	});

	it("gives no checks when GitHub reports none", () => {
		assert.deepEqual(
			readPrChecks(() => {
				throw failure({
					stdout: "",
					stderr: "no checks reported on the 'x' branch",
				});
			}),
			[],
		);
	});

	it("throws any other failure", () => {
		assert.throws(
			() =>
				readPrChecks(() => {
					throw failure({ stdout: "", stderr: "HTTP 502" });
				}),
			/gh failed/,
		);
		assert.throws(
			() =>
				readPrChecks(() => {
					throw new SyntaxError("Unexpected end of JSON input");
				}),
			SyntaxError,
		);
	});
});
