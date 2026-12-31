#!/usr/bin/env node
// Builds the wallet storybook's site (openspec wallet-storybook) from what the capture left in .out:
//
//   node storybook/build-site.mjs   .out/capture (manifest.json and screenshots) -> .out/site
//
// A screen whose screenshots are missing is shown as "Not captured in this build", never as an older
// one, and the site is still built. Fails when no screen at all was captured, so that a run whose
// stack did not work never replaces a good site.

import {
	appendFileSync,
	copyFileSync,
	existsSync,
	mkdirSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { layoutLane, pathOf, SIZE, validateLane } from "./layout.mjs";
import { CAPTURE_DIR, imageName, SITE_DIR, THEMES } from "./paths.mjs";

/** @typedef {import("./layout.mjs").Lane} Lane */
/** @typedef {import("./layout.mjs").Screen} Screen */

const REPOSITORY = "https://github.com/appliedblockchain/giano";
const ENTITIES = {
	"&": "&amp;",
	"<": "&lt;",
	">": "&gt;",
	'"': "&quot;",
	"'": "&#39;",
};

/** @param {string} text */
const escapeHtml = (text) =>
	text.replace(
		/[&<>"']/g,
		(char) => ENTITIES[/** @type {keyof typeof ENTITIES} */ (char)],
	);

/** Errors in what the flow scripts declare. @param {Lane[]} lanes */
export function validate(lanes) {
	const errors = lanes.flatMap(validateLane);
	const ids = lanes.map((lane) => lane.id);
	for (const id of new Set(ids)) {
		if (ids.filter((other) => other === id).length > 1)
			errors.push(`two lanes have the id "${id}"`);
	}
	return errors;
}

/** The screens that should have a screenshot. @param {Lane[]} lanes */
export const toCapture = (lanes) =>
	lanes.flatMap((lane) =>
		Object.entries(lane.screens)
			.filter(([, screen]) => !screen.app && !screen.unreachable)
			.map(([id, screen]) => ({ lane, id, screen })),
	);

/**
 * @param {Lane} lane
 * @param {(lane: string, screen: string) => boolean} captured
 */
function renderLane(lane, captured) {
	const { boxes, routes, width, height } = layoutLane(lane);
	const px = (/** @type {Record<string, number>} */ style) =>
		Object.entries(style)
			.map(([name, value]) => `${name}:${value}px`)
			.join(";");

	const nodes = boxes.map(({ id, screen, x, y, w, h }) => {
		const style = px({ left: x, top: y, width: w, height: h });
		const title = `<b>${escapeHtml(screen.title)}</b>`;
		if (screen.app)
			return `<div class="box app" style="${style}" title="${escapeHtml(screen.description)}">${title}</div>`;
		const missing = screen.unreachable
			? `<i>${escapeHtml(screen.unreachable)}</i>`
			: captured(lane.id, id)
				? null
				: "<i>Not captured in this build</i>";
		if (missing)
			return `<div class="box missing" id="${lane.id}-${id}" style="${px({ left: x, top: y, width: w, height: SIZE.image })}">${title}<p>${escapeHtml(screen.description)}</p>${missing}</div>`;
		const images = THEMES.map(
			(theme) =>
				`<img class="${theme}" src="img/${imageName(lane.id, id, theme)}" alt="" loading="lazy" width="${SIZE.width}" height="${SIZE.image}">`,
		).join("");
		return `<button type="button" class="box shot" id="${lane.id}-${id}" style="${style}" data-title="${escapeHtml(screen.title)}" data-lane="${escapeHtml(lane.title)}" data-description="${escapeHtml(screen.description)}"${screen.simulated ? ` data-simulated="${escapeHtml(screen.simulated)}"` : ""}>${images}${title}${screen.simulated ? '<span class="tag">Simulated condition</span>' : ""}</button>`;
	});
	const paths = routes.map(
		({ points, across }) =>
			`<path${across ? ' class="across"' : ""} d="${pathOf(points)}" marker-end="url(#arrow)"/>`,
	);
	const labels = routes.map(
		({ label }) =>
			`<span class="label ${label.align}" style="${px({ top: label.y, ...(label.align === "left" ? { left: label.x } : { right: width - label.x }) })}">${escapeHtml(label.text)}</span>`,
	);
	// The arrows as text, for anyone who cannot see the drawing.
	const steps = lane.arrows.map(
		([from, to, label, across]) =>
			`<li>${escapeHtml(lane.screens[from].title)}: ${escapeHtml(label)}. Then${across ? ", through another device" : ""}: ${escapeHtml(lane.screens[to].title)}.</li>`,
	);
	return `<section class="lane" id="${lane.id}">
<h2>${escapeHtml(lane.title)}</h2>
<p class="summary">${escapeHtml(lane.summary)}${lane.arrows.some(([, , , across]) => across) ? " A dashed arrow goes through another device." : ""}</p>
<div class="stage" tabindex="0" role="group" aria-label="${escapeHtml(lane.title)}: screens and arrows"><div class="sizer" data-width="${width}" data-height="${height}"><div class="world" style="${px({ width, height })}">
<svg width="${width}" height="${height}" aria-hidden="true">${paths.join("")}</svg>
${nodes.join("\n")}
${labels.join("")}
</div></div></div>
<ul class="visually-hidden">${steps.join("")}</ul>
</section>`;
}

/**
 * @param {Lane[]} lanes
 * @param {{ commit: string, date: string, captured: (lane: string, screen: string) => boolean }} build
 */
export function renderPage(lanes, { commit, date, captured }) {
	const wanted = toCapture(lanes);
	const missing = wanted.filter(({ lane, id }) => !captured(lane.id, id));
	const day = new Date(date).toLocaleDateString("en-GB", {
		day: "numeric",
		month: "long",
		year: "numeric",
		timeZone: "UTC",
	});
	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'">
<title>Giano wallet storybook</title>
<meta name="description" content="Every screen of the Giano wallet popup, and the steps that lead to it.">
<link rel="icon" href="data:,">
<link rel="stylesheet" href="style.css">
<script src="app.js" defer></script>
</head>
<body>
<header>
<h1>Giano wallet storybook</h1>
<p>Every screen of the wallet popup and the steps that lead to it, photographed from the running wallet with test data.</p>
<p class="build">${wanted.length - missing.length} of ${wanted.length} screens, from commit <a href="${REPOSITORY}/commit/${escapeHtml(commit)}">${escapeHtml(commit.slice(0, 8))}</a> on ${escapeHtml(day)}.</p>
${missing.length > 0 ? `<p class="gaps">Not captured in this build: ${missing.map(({ lane, id, screen }) => `<a href="#${lane.id}-${id}">${escapeHtml(screen.title)}</a>`).join(", ")}.</p>` : ""}
</header>
<nav aria-label="Lanes and view">
<div class="lanes">${lanes.map((lane) => `<a href="#${lane.id}">${escapeHtml(lane.title)}</a>`).join("")}</div>
<div class="view">
<button type="button" id="theme" aria-pressed="false">Dark screens</button>
<button type="button" id="out" aria-label="Zoom out">−</button>
<button type="button" id="fit">Fit</button>
<button type="button" id="in" aria-label="Zoom in">+</button>
</div>
</nav>
<main>
${lanes.map((lane) => renderLane(lane, captured)).join("\n")}
</main>
<svg class="defs" aria-hidden="true"><defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10z"/></marker></defs></svg>
<dialog id="viewer" aria-labelledby="viewer-title">
<img alt="">
<div><small></small><h3 id="viewer-title"></h3><p class="description"></p><p class="simulated"></p>
<div class="buttons"><button type="button" id="previous">Previous</button><button type="button" id="next">Next</button><button type="button" id="close">Close</button></div></div>
</dialog>
</body>
</html>
`;
}

/** The folders end with a slash. @returns the exit code */
export function buildSite({
	captureDir = CAPTURE_DIR,
	siteDir = SITE_DIR,
} = {}) {
	const manifest = `${captureDir}manifest.json`;
	if (!existsSync(manifest)) {
		console.error(
			`no ${manifest}: run the capture first (pnpm storybook:capture)`,
		);
		return 1;
	}
	/** @type {{ commit: string, date: string, lanes: Lane[] }} */
	const { commit, date, lanes } = JSON.parse(readFileSync(manifest, "utf8"));
	const errors = validate(lanes);
	if (errors.length > 0) {
		for (const error of errors) console.error(error);
		return 1;
	}
	const captured = (/** @type {string} */ lane, /** @type {string} */ screen) =>
		THEMES.every((theme) =>
			existsSync(`${captureDir}${imageName(lane, screen, theme)}`),
		);
	const wanted = toCapture(lanes);
	const present = wanted.filter(({ lane, id }) => captured(lane.id, id));
	if (present.length === 0) {
		console.error("no screen was captured: not building a site");
		return 1;
	}

	rmSync(siteDir, { recursive: true, force: true });
	mkdirSync(`${siteDir}img`, { recursive: true });
	writeFileSync(
		`${siteDir}index.html`,
		renderPage(lanes, { commit, date, captured }),
	);
	for (const file of ["style.css", "app.js"])
		copyFileSync(new URL(`./site/${file}`, import.meta.url), siteDir + file);
	for (const { lane, id } of present) {
		for (const theme of THEMES) {
			const name = imageName(lane.id, id, theme);
			copyFileSync(captureDir + name, `${siteDir}img/${name}`);
		}
	}

	const missing = wanted.filter((screen) => !present.includes(screen));
	const crossings = lanes.flatMap((lane) => layoutLane(lane).crossings);
	for (const crossing of crossings)
		console.warn(`${crossing}: set \`column\` or \`row\` on a screen`);
	console.log(
		`${present.length} of ${wanted.length} screens captured. Site: ${siteDir}index.html`,
	);
	for (const { lane, id } of missing) {
		const text = `not captured: ${lane.id}/${id}`;
		console.warn(process.env.GITHUB_ACTIONS ? `::warning::${text}` : text);
	}
	if (process.env.GITHUB_STEP_SUMMARY) {
		appendFileSync(
			process.env.GITHUB_STEP_SUMMARY,
			[
				"## Wallet storybook",
				"",
				`${present.length} of ${wanted.length} screens captured.`,
				...(missing.length > 0 ? ["", "Not captured:", ""] : []),
				...missing.map(
					({ lane, id, screen }) => `- \`${lane.id}/${id}\`: ${screen.title}`,
				),
				"",
			].join("\n"),
		);
	}
	return 0;
}

if (import.meta.filename === process.argv[1]) process.exitCode = buildSite();
