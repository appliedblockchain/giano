import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { prChecks, prChecksArgs, readPrChecks } from "./exec.mjs";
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

describe("prChecks", () => {
	const failure = (fields) => Object.assign(new Error("gh failed"), fields);
	/** A stand-in for execFileSync that records its call and answers with `answer`. */
	const fake = (answer) => {
		const calls = [];
		const exec = (cmd, args, options) => {
			calls.push({ cmd, args, options });
			if (answer instanceof Error) throw answer;
			return answer;
		};
		return { calls, exec };
	};

	it("runs gh pr checks with the shared arguments", () => {
		const { calls, exec } = fake('[{"name":"lint","bucket":"pass"}]\n');
		assert.deepEqual(prChecks(12, { exec }), [
			{ name: "lint", bucket: "pass" },
		]);
		assert.equal(calls.length, 1);
		assert.equal(calls[0].cmd, "gh");
		assert.deepEqual(calls[0].args, prChecksArgs(12));
	});

	it("as the ledger calls it: no directory, no timeout, null for an empty answer", () => {
		const { calls, exec } = fake("\n");
		assert.equal(prChecks(12, { exec }), null);
		assert.equal(calls[0].options.cwd, undefined);
		assert.equal(calls[0].options.timeout, undefined);
	});

	it("as the hooks call it: a directory, a timeout, and an empty answer throws", () => {
		const options = { cwd: "/repo", timeout: 120_000, emptyAnswer: "throw" };
		const empty = fake("");
		assert.throws(
			() => prChecks(12, { ...options, exec: empty.exec }),
			SyntaxError,
		);
		assert.equal(empty.calls[0].options.cwd, "/repo");
		assert.equal(empty.calls[0].options.timeout, 120_000);

		const some = fake('[{"name":"lint","bucket":"pass"}]');
		assert.deepEqual(prChecks(12, { ...options, exec: some.exec }), [
			{ name: "lint", bucket: "pass" },
		]);
	});

	it("reads a failed gh the same way for both callers", () => {
		for (const emptyAnswer of ["null", "throw"]) {
			const pending = fake(
				failure({ stdout: '[{"name":"lint","bucket":"pending"}]' }),
			);
			assert.deepEqual(prChecks(12, { emptyAnswer, exec: pending.exec }), [
				{ name: "lint", bucket: "pending" },
			]);
			const none = fake(
				failure({ stdout: "", stderr: "no checks reported on the 'x' branch" }),
			);
			assert.deepEqual(prChecks(12, { emptyAnswer, exec: none.exec }), []);
			const broken = fake(failure({ stdout: "", stderr: "HTTP 502" }));
			assert.throws(
				() => prChecks(12, { emptyAnswer, exec: broken.exec }),
				/gh failed/,
			);
		}
	});
});
