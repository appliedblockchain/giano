// Keeps USER-STORIES.md in step with the Playwright suite: every test protects a story, every story
// still has the tests it names, and no test is switched off. Playwright only lists the tests here, so
// this needs no browser, no stack and no build.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));

/** Every test of the suite and of the demo suite, as `file › describe › title`. */
function suiteTests() {
	const cli = createRequire(import.meta.url).resolve("@playwright/test/cli");
	const report = JSON.parse(
		execFileSync(process.execPath, [cli, "test", "--list", "--reporter=json"], {
			cwd: here("."),
			encoding: "utf8",
			env: { ...process.env, DEMO: "1" },
			maxBuffer: 64 * 1024 * 1024,
		}),
	);
	const found = [];
	const walk = (suite, titles) => {
		for (const spec of suite.specs ?? [])
			found.push([spec.file, ...titles, spec.title].join(" › "));
		for (const child of suite.suites ?? [])
			walk(child, [...titles, child.title]);
	};
	for (const file of report.suites) walk(file, []);
	return found;
}

/** The tests USER-STORIES.md names, in the same form. */
function listedTests() {
	return readFileSync(here("USER-STORIES.md"), "utf8")
		.split("\n")
		.map((line) => /^- `([^`]+\.spec\.ts)` › (.+)$/.exec(line))
		.filter((match) => match !== null)
		.map(([, file, title]) => `${file} › ${title}`);
}

test("USER-STORIES.md names every end-to-end test once, and none that is gone", () => {
	const suite = suiteTests();
	const listed = listedTests();
	assert.ok(suite.length > 0, "Playwright listed no tests");
	assert.deepEqual(
		{
			"tests with no story (add each under the story it protects)":
				suite.filter((name) => !listed.includes(name)),
			"tests a story names that no longer exist (was coverage removed?)":
				listed.filter((name) => !suite.includes(name)),
			"tests listed twice": listed.filter(
				(name, index) => listed.indexOf(name) !== index,
			),
		},
		{
			"tests with no story (add each under the story it protects)": [],
			"tests a story names that no longer exist (was coverage removed?)": [],
			"tests listed twice": [],
		},
	);
});

test("no end-to-end test is skipped, expected to fail, or run alone", () => {
	const off = readdirSync(here("tests"), { recursive: true })
		.filter((file) => file.endsWith(".ts"))
		.flatMap((file) =>
			readFileSync(here(`tests/${file}`), "utf8")
				.split("\n")
				.flatMap((line, index) =>
					/\b(test|describe)\.(skip|fixme|fail|only)\b/.test(line)
						? [`${file}:${index + 1} ${line.trim()}`]
						: [],
				),
		);
	assert.deepEqual(off, []);
});
