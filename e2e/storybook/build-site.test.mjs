// Run in ci.yml with the other script tests: node --test e2e/storybook/build-site.test.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { after, describe, it } from "node:test";
import { buildSite, renderPage, toCapture, validate } from "./build-site.mjs";
import { crosses, layoutLane, pathOf } from "./layout.mjs";

const screen = (more = {}) => ({
	title: "A title",
	description: "What the user sees.",
	...more,
});

/** @returns {import("./layout.mjs").Lane} */
const lane = (more = {}) => ({
	id: "demo",
	title: "Demo",
	summary: "A story.",
	screens: {
		app: screen({ app: true, title: "App" }),
		choose: screen({ title: "Choose" }),
		other: screen({ title: "Other" }),
		prompt: screen({ title: "Prompt" }),
		wrong: screen({ title: "Wrong", simulated: "The server fails." }),
		blocked: screen({ title: "Blocked", unreachable: "Refused earlier." }),
		done: screen({ app: true, title: "Done" }),
	},
	arrows: [
		["app", "choose", "first"],
		["app", "other", "second"],
		["choose", "prompt", "go"],
		["other", "prompt", "go"],
		["prompt", "wrong", "fails"],
		["prompt", "blocked", "refused"],
		["prompt", "done", "works"],
		["wrong", "prompt", "Try again"],
		["wrong", "done", "Continue"],
		["blocked", "done", "Close"],
	],
	...more,
});

const build = {
	commit: "0123456789abcdef",
	date: "2026-12-31T10:00:00Z",
	captured: () => true,
};

describe("validate", () => {
	it("accepts a sound lane", () => assert.deepEqual(validate([lane()]), []));

	it("refuses an arrow to a screen that does not exist", () => {
		const arrows = [...lane().arrows, ["done", "nowhere", "x"]];
		assert.match(validate([lane({ arrows })]).join(), /"nowhere"/);
	});

	it("refuses a repeated arrow, a screen no arrow reaches, a bad id and a repeated lane", () => {
		const arrows = [...lane().arrows, ["app", "choose", "again"]];
		assert.match(validate([lane({ arrows })]).join(), /two arrows/);
		const screens = { ...lane().screens, alone: screen(), "Bad Id": screen() };
		const errors = validate([lane({ screens })]).join();
		assert.match(errors, /alone: no arrow/);
		assert.match(errors, /kebab-case/);
		assert.match(validate([lane(), lane()]).join(), /two lanes/);
	});
});

describe("layoutLane", () => {
	const { boxes, routes, crossings } = layoutLane(lane());
	const at = (id) => boxes.find((box) => box.id === id);

	it("puts a screen after everything that leads to it, and ignores the way back", () => {
		assert.deepEqual(
			["app", "choose", "other", "prompt", "wrong", "blocked", "done"].map(
				(id) => at(id).column,
			),
			[1, 2, 2, 3, 4, 4, 5],
		);
	});

	it("gives no two screens the same place", () => {
		const places = boxes.map((box) => `${box.column}/${box.row}`);
		assert.equal(new Set(places).size, boxes.length);
	});

	it("takes a screen's own column and row, and moves the others out of its way", () => {
		const screens = {
			...lane().screens,
			other: screen({ row: 1 }),
			done: screen({ app: true, column: 6 }),
		};
		const moved = layoutLane(lane({ screens })).boxes;
		const find = (id) => moved.find((box) => box.id === id);
		assert.equal(find("other").row, 1);
		assert.notEqual(find("choose").row, 1);
		assert.equal(find("done").column, 6);
	});

	it("starts and ends every arrow on its screens, and crosses none on the way", () => {
		assert.deepEqual(crossings, []);
		for (const { from, to, points } of routes) {
			const onEdge = ([x, y], box) =>
				x >= box.x && x <= box.x + box.w && y >= box.y && y <= box.y + box.h;
			assert.ok(onEdge(points[0], at(from)), `${from} -> ${to} start`);
			assert.ok(onEdge(points.at(-1), at(to)), `${from} -> ${to} end`);
			for (let i = 1; i < points.length; i++) {
				for (const box of boxes) {
					if (box.id === from || box.id === to) continue;
					assert.ok(!crosses(points[i - 1], points[i], box));
				}
			}
		}
	});

	it("keeps labels apart", () => {
		const places = routes.map(({ label }) => {
			const width = label.text.length * 7;
			const left = label.align === "left" ? label.x : label.x - width;
			return { ...label, left, right: left + width };
		});
		for (const [i, a] of places.entries()) {
			for (const b of places.slice(i + 1)) {
				assert.ok(
					a.right < b.left || b.right < a.left || Math.abs(a.y - b.y) >= 14,
					`"${a.text}" and "${b.text}" overlap`,
				);
			}
		}
	});

	it("draws a path from the first point to the last", () => {
		assert.match(
			pathOf([
				[0, 0],
				[50, 0],
				[50, 50],
			]),
			/^M0,0L40,0Q50,0 50,10L50,50$/,
		);
	});
});

describe("renderPage", () => {
	it("shows a screenshot per theme, and marks a simulated one", () => {
		const html = renderPage([lane()], build);
		assert.match(html, /img\/demo--choose--light\.png/);
		assert.match(html, /img\/demo--choose--dark\.png/);
		assert.match(html, /data-simulated="The server fails\."/);
		assert.equal(html.match(/Simulated condition/g).length, 1);
		assert.match(
			html,
			/4 of 4 screens, from commit .*01234567<\/a> on 31 December 2026/,
		);
		assert.doesNotMatch(html, /Not captured/);
	});

	it("shows a screen that was not captured as missing, and lists it at the top", () => {
		const html = renderPage([lane()], {
			...build,
			captured: (_lane, id) => id !== "choose",
		});
		assert.match(html, /3 of 4 screens/);
		assert.match(html, /<i>Not captured in this build<\/i>/);
		assert.match(html, /<a href="#demo-choose">Choose<\/a>/);
		assert.doesNotMatch(html, /demo--choose--/);
	});

	it("shows an unreachable screen with its reason, and does not count it", () => {
		assert.ok(toCapture([lane()]).every(({ id }) => id !== "blocked"));
		const html = renderPage([lane()], build);
		assert.match(html, /<i>Refused earlier\.<\/i>/);
		assert.doesNotMatch(html, /demo--blocked--/);
	});

	it("draws an arrow between two devices differently, and says so in words", () => {
		const plain = renderPage([lane()], build);
		assert.doesNotMatch(plain, /class="across"|another device/);
		const arrows = lane().arrows.map((arrow) =>
			arrow[0] === "app" && arrow[1] === "choose"
				? [...arrow, "other-device"]
				: arrow,
		);
		const html = renderPage([lane({ arrows })], build);
		assert.equal(html.match(/<path class="across"/g).length, 1);
		assert.match(html, /App: first\. Then, through another device: Choose/);
		assert.match(html, /A dashed arrow goes through another device/);
	});

	it("escapes what the scripts declare, and loads nothing from another host", () => {
		const html = renderPage([lane({ title: `<b onclick="x">'&` })], build);
		assert.doesNotMatch(html, /<b onclick/);
		assert.doesNotMatch(html, /(?:src|<link[^>]*href)="(?:https?:)?\/\//);
		assert.match(html, /default-src 'none'/);
	});
});

describe("a build after a capture", () => {
	const folder = mkdtempSync(join(tmpdir(), "giano-storybook-"));
	after(() => rmSync(folder, { recursive: true, force: true }));
	// These builds are not the published one: keep them out of the job's summary and warnings.
	delete process.env.GITHUB_ACTIONS;
	delete process.env.GITHUB_STEP_SUMMARY;

	it("names the commit and date of the capture, not of the build", () => {
		const captureDir = `${folder}/built/capture/`;
		const siteDir = `${folder}/built/site/`;
		mkdirSync(captureDir, { recursive: true });
		const { commit, date } = build;
		writeFileSync(
			`${captureDir}manifest.json`,
			JSON.stringify({ commit, date, lanes: [lane()] }),
		);
		for (const theme of ["light", "dark"])
			writeFileSync(`${captureDir}demo--choose--${theme}.png`, theme);

		assert.equal(buildSite({ captureDir, siteDir }), 0);
		assert.match(
			readFileSync(`${siteDir}index.html`, "utf8"),
			/1 of 4 screens, from commit .*01234567<\/a> on 31 December 2026/,
		);
	});

	it("finds nothing of an earlier capture when the new one fails before it starts", () => {
		const cwd = join(folder, "failed");
		const captureDir = `${cwd}/storybook/.out/capture/`;
		const bin = join(cwd, "bin");
		mkdirSync(captureDir, { recursive: true });
		mkdirSync(bin);
		writeFileSync(`${captureDir}manifest.json`, "{}");
		writeFileSync(join(bin, "playwright"), "#!/bin/sh\nexit 7\n", {
			mode: 0o755,
		});
		const { scripts } = JSON.parse(
			readFileSync(new URL("../package.json", import.meta.url), "utf8"),
		);

		const { status } = spawnSync("sh", ["-c", scripts["storybook:capture"]], {
			cwd,
			env: { ...process.env, PATH: `${bin}${delimiter}${process.env.PATH}` },
		});
		assert.equal(status, 7);
		assert.equal(existsSync(captureDir), false);
		assert.equal(buildSite({ captureDir, siteDir: `${cwd}/site/` }), 1);
	});
});
