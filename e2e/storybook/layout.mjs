// Places a lane's screens and routes its arrows. Plain data in, plain data out, in pixels at 100%.

/**
 * @typedef {{ title: string, description: string, app?: boolean, simulated?: string,
 *   unreachable?: string, column?: number, row?: number }} Screen
 * @typedef {{ id: string, title: string, summary: string, screens: Record<string, Screen>,
 *   arrows: [from: string, to: string, label: string, across?: "other-device"][] }} Lane
 * @typedef {{ id: string, screen: Screen, column: number, row: number, x: number, y: number,
 *   w: number, h: number }} Box
 * @typedef {[x: number, y: number]} Point
 * @typedef {{ from: string, to: string, across: boolean, points: Point[],
 *   label: { text: string, x: number, y: number, align: "left" | "right" } }} Route
 */

/** The size of a box, and the space around it. IMAGE is the part of a box that the picture fills. */
export const SIZE = {
	width: 200,
	height: 370,
	image: 305,
	pill: 64,
	gutter: 200,
	rowGap: 64,
	pad: 32,
};

/** @param {Lane} lane */
export function validateLane(lane) {
	const errors = [];
	const ids = Object.keys(lane.screens);
	for (const id of ids) {
		if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(id))
			errors.push(`${lane.id}/${id}: a screen's id must be kebab-case`);
	}
	const seen = new Set();
	for (const [from, to] of lane.arrows) {
		for (const end of [from, to]) {
			if (!Object.hasOwn(lane.screens, end))
				errors.push(
					`${lane.id}: the arrow ${from} -> ${to} names "${end}", which is not a screen of the lane`,
				);
		}
		if (seen.has(`${from} ${to}`))
			errors.push(`${lane.id}: two arrows go from ${from} to ${to}`);
		seen.add(`${from} ${to}`);
	}
	for (const id of ids) {
		if (!lane.arrows.some(([from, to]) => from === id || to === id))
			errors.push(`${lane.id}/${id}: no arrow leads to or from this screen`);
	}
	return errors;
}

/**
 * The arrows without those that lead back to a screen already on the way, such as "Try again".
 * @param {Lane} lane
 */
function forwardArrows(lane) {
	/** @type {Map<string, "open" | "done">} */
	const state = new Map();
	const back = new Set();
	const visit = (/** @type {string} */ id) => {
		state.set(id, "open");
		for (const arrow of lane.arrows) {
			if (arrow[0] !== id) continue;
			if (state.get(arrow[1]) === "open") back.add(arrow);
			else if (!state.has(arrow[1])) visit(arrow[1]);
		}
		state.set(id, "done");
	};
	for (const id of Object.keys(lane.screens)) if (!state.has(id)) visit(id);
	return lane.arrows.filter((arrow) => !back.has(arrow));
}

/**
 * Columns are the longest path from a start of the lane; rows follow the order of declaration, and a
 * short column is centred. `column` and `row` of a screen win over both.
 * @param {Lane} lane
 */
export function place(lane) {
	const forward = forwardArrows(lane);
	/** @type {Map<string, number>} */
	const columns = new Map();
	const columnOf = (/** @type {string} */ id) => {
		const known = columns.get(id);
		if (known !== undefined) return known;
		const before = forward.filter(([, to]) => to === id);
		const column =
			lane.screens[id].column ??
			1 + Math.max(0, ...before.map(([from]) => columnOf(from)));
		columns.set(id, column);
		return column;
	};
	const ids = Object.keys(lane.screens);
	ids.forEach(columnOf);

	const perColumn = Map.groupBy(ids, columnOf);
	const tallest = Math.max(
		...[...perColumn.values()].map((column) => column.length),
	);
	/** @type {Map<string, number>} */
	const rows = new Map();
	for (const column of perColumn.values()) {
		const taken = new Set(column.map((id) => lane.screens[id].row));
		let next = 1 + Math.floor((tallest - column.length) / 2);
		for (const id of column) {
			const fixed = lane.screens[id].row;
			if (fixed === undefined) while (taken.has(next)) next++;
			rows.set(id, fixed ?? next++);
		}
	}

	const { width, height, image, pill, gutter, rowGap, pad } = SIZE;
	/** @type {Map<string, Box>} */
	const boxes = new Map();
	for (const id of ids) {
		const screen = lane.screens[id];
		const column = columnOf(id);
		const row = rows.get(id) ?? 1;
		const top = pad + (row - 1) * (height + rowGap);
		boxes.set(id, {
			id,
			screen,
			column,
			row,
			x: pad + (column - 1) * (width + gutter),
			y: screen.app ? top + (image - pill) / 2 : top,
			w: width,
			h: screen.app ? pill : height,
		});
	}
	const lastColumn = Math.max(...columns.values());
	const lastRow = Math.max(...rows.values());
	return {
		boxes,
		width: 2 * pad + lastColumn * (width + gutter) - gutter,
		height: 2 * pad + lastRow * (height + rowGap) - rowGap,
		rows: lastRow,
	};
}

/** Where arrows meet a box: the middle of its picture, or of the pill. @param {Box} box */
const middle = (box) => box.y + (box.screen.app ? box.h : SIZE.image) / 2;

/** @param {Point} a @param {Point} b @param {Box} box */
export function crosses([x1, y1], [x2, y2], box) {
	return (
		Math.max(x1, x2) > box.x &&
		Math.min(x1, x2) < box.x + box.w &&
		Math.max(y1, y2) > box.y &&
		Math.min(y1, y2) < box.y + box.h
	);
}

/**
 * Routes every arrow with right angles. The arrows of a screen with many share one vertical line next to
 * it, so that they read as one bundle, and each label sits at the other, quieter end of its arrow.
 * @param {Lane} lane
 */
export function layoutLane(lane) {
	const placed = place(lane);
	const { boxes } = placed;
	const { width, height, rowGap, pad } = SIZE;
	const all = [...boxes.values()];
	const box = (/** @type {string} */ id) => {
		const found = boxes.get(id);
		if (!found) throw new Error(`${lane.id}/${id} has no box`);
		return found;
	};
	const clear = (/** @type {Point[]} */ points, /** @type {Box[]} */ skip) =>
		points.every(
			(point, i) =>
				i === 0 ||
				all.every(
					(other) =>
						skip.includes(other) || !crosses(points[i - 1], point, other),
				),
		);
	/** The free line under a row, above the first one for 0. */
	const under = (/** @type {number} */ row) =>
		row === 0
			? pad / 2
			: pad +
				row * (height + rowGap) -
				rowGap / 2 -
				(row === placed.rows ? rowGap / 4 : 0);

	const outgoing = Map.groupBy(lane.arrows, ([from]) => from);
	const incoming = Map.groupBy(lane.arrows, ([, to]) => to);
	const count = (
		/** @type {Map<string, unknown[]>} */ map,
		/** @type {string} */ id,
	) => map.get(id)?.length ?? 0;

	/**
	 * Over the stretch of a forward arrow that it shares with no other: the line under a row, or the end
	 * away from the screen with many arrows.
	 * @returns {Route["label"]}
	 */
	const labelOf = (
		/** @type {string} */ text,
		/** @type {Point[]} */ points,
		/** @type {boolean} */ fansOut,
	) => {
		const above = 5;
		if (points.length === 6) {
			const [x, y] = points[2];
			return { text, x: x + 12, y: y - above, align: "left" };
		}
		const [x, y] = fansOut ? points[points.length - 1] : points[0];
		return fansOut
			? { text, x: x - 14, y: y - above, align: "right" }
			: { text, x: x + 8, y: y - above, align: "left" };
	};

	/** @type {Route[]} */
	const routes = lane.arrows.map(([fromId, toId, text, across]) => {
		const from = box(fromId);
		const to = box(toId);
		const skip = [from, to];
		const y1 = middle(from);
		const y2 = middle(to);
		const base = { from: fromId, to: toId, across: across === "other-device" };

		if (to.column > from.column) {
			const start = /** @type {Point} */ ([from.x + width, y1]);
			const end = /** @type {Point} */ ([to.x, y2]);
			const near = start[0] + 24;
			const far = end[0] - 24;
			const fansOut = count(outgoing, fromId) > count(incoming, toId);
			/** @type {Point[][]} */
			const options = [
				...(y1 === y2 ? [[start, end]] : []),
				...(fansOut
					? [[start, [near, y1], [near, y2], end]]
					: [[start, [far, y1], [far, y2], end]]),
				...(fansOut
					? [[start, [far, y1], [far, y2], end]]
					: [[start, [near, y1], [near, y2], end]]),
				...[...Array(placed.rows + 1).keys()]
					.map(under)
					.sort(
						(a, b) =>
							Math.abs(a - y1) +
							Math.abs(a - y2) -
							Math.abs(b - y1) -
							Math.abs(b - y2),
					)
					.map((y) => [start, [near, y1], [near, y], [far, y], [far, y2], end]),
			];
			const points =
				options.find((option) => clear(option, skip)) ?? options[0];
			return { ...base, points, label: labelOf(text, points, fansOut) };
		}

		// Back to an earlier column, or within one: out of the bottom, and in from below or the right.
		const out = /** @type {Point} */ ([from.x + width / 2, from.y + from.h]);
		const lane1 = under(from.row);
		const below = /** @type {Point} */ ([to.x + width / 2 + 24, to.y + to.h]);
		const right = /** @type {Point} */ ([to.x + width, y2 + 40]);
		/** @type {Point[][]} */
		const options = [
			[out, [out[0], lane1], [below[0], lane1], below],
			[
				out,
				[out[0], lane1],
				[right[0] + 44, lane1],
				[right[0] + 44, right[1]],
				right,
			],
		];
		return {
			...base,
			points: options.find((option) => clear(option, skip)) ?? options[1],
			label: { text, x: out[0] - 8, y: lane1 - 5, align: "right" },
		};
	});

	const crossings = routes.flatMap((route) =>
		clear(route.points, [box(route.from), box(route.to)])
			? []
			: [`${lane.id}: the arrow ${route.from} -> ${route.to} crosses a screen`],
	);
	return { ...placed, boxes: all, routes, crossings };
}

/** An SVG path with rounded corners. @param {Point[]} points */
export function pathOf(points, radius = 10) {
	let d = `M${points[0]}`;
	for (let i = 1; i < points.length - 1; i++) {
		const [x0, y0] = points[i - 1];
		const [x1, y1] = points[i];
		const [x2, y2] = points[i + 1];
		const before = Math.hypot(x1 - x0, y1 - y0);
		const after = Math.hypot(x2 - x1, y2 - y1);
		const r = Math.min(radius, before / 2, after / 2);
		if (r < 1) {
			d += `L${x1},${y1}`;
			continue;
		}
		const at = (
			/** @type {number} */ x,
			/** @type {number} */ y,
			/** @type {number} */ length,
		) => `${x1 + ((x - x1) / length) * r},${y1 + ((y - y1) / length) * r}`;
		d += `L${at(x0, y0, before)}Q${x1},${y1} ${at(x2, y2, after)}`;
	}
	return `${d}L${points[points.length - 1]}`;
}
