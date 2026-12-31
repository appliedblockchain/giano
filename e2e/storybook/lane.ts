import type { Browser, Page } from "@playwright/test";

/** One box of a lane. */
export type Screen = {
	title: string;
	/** What the user sees and when, in one or two sentences. */
	description: string;
	/** The application's side, where a flow starts or ends: a pill with no screenshot. */
	app?: true;
	/** The condition the script creates from outside the wallet, for a screen a normal run cannot reach. */
	simulated?: string;
	/** Why no outside condition reaches this screen: a dashed box with no screenshot. */
	unreachable?: string;
	/** The column or row, from 1, when the computed place is hard to read. */
	column?: number;
	row?: number;
};

export type Scenario<Id extends string> = {
	name: string;
	run: (context: {
		browser: Browser;
		/** A page in a browser context of its own. */
		page: Page;
		/** Photographs a page of the wallet, as it is now, in light and dark. */
		shot: (id: Id, wallet: Page) => Promise<void>;
	}) => Promise<void>;
};

/**
 * One user story: its screens, the arrows between them, and the scenarios that drive the real wallet
 * to photograph them. The site is built from this alone (openspec wallet-storybook). The screens and
 * arrows are data, not a by-product of a run, so a scenario that breaks leaves its boxes on the page.
 */
export type Lane<Id extends string = string> = {
	id: string;
	title: string;
	summary: string;
	screens: Record<Id, Screen>;
	/**
	 * From, to, and the action or condition that leads there. "other-device" is for an arrow that goes
	 * from one device to another, or that waits for what someone does on another one.
	 */
	arrows: [
		from: NoInfer<Id>,
		to: NoInfer<Id>,
		label: string,
		across?: "other-device",
	][];
	/** Each starts from nothing, so that one failing never costs another its screens. */
	scenarios: Scenario<NoInfer<Id>>[];
};

/** Checks that arrows and shots name declared screens, at type level. */
export const defineLane = <const Id extends string>(lane: Lane<Id>): Lane<Id> =>
	lane;
