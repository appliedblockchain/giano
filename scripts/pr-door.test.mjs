import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
	changesetIsMajor,
	classifyDoor,
	openReasons,
	prFilePaths,
} from "./pr-door.mjs";

const ids = (r) => r.reasons.map((x) => x.id);

describe("classifyDoor", () => {
	it("is two-way for a styling and test change", () =>
		assert.deepEqual(
			classifyDoor({
				files: [
					"services/wallet-web/src/App.css",
					"services/wallet-web/src/App.test.tsx",
				],
			}),
			{ door: "two-way", reasons: [] },
		));
	it("flags each one-way rule", () => {
		const r = classifyDoor({
			files: [
				"services/wallet-api/migrations/0015_x.sql",
				"packages/contracts/src/GianoSmartWallet.sol",
				"packages/contracts/address-overrides.json",
				"services/wallet-api/openapi/openapi.json",
				"infra/iac/main.tf",
				".github/workflows/deploy.yml",
			],
		});
		assert.equal(r.door, "one-way");
		assert.deepEqual(ids(r), [
			"db-migration",
			"contracts",
			"wire-format",
			"infrastructure",
		]);
		assert.deepEqual(r.reasons[1].files, [
			"packages/contracts/src/GianoSmartWallet.sol",
			"packages/contracts/address-overrides.json",
		]);
	});
	it("does not match look-alike paths", () =>
		assert.equal(
			classifyDoor({
				files: [
					"packages/contracts/test/Wallet.t.sol",
					"packages/contracts/address-overrides.json.bak",
					".github/workflows/ci.yml",
					"services/wallet-api/src/db/migrate.ts",
				],
			}).door,
			"two-way",
		));
	it("treats a major changeset as one-way", () => {
		const major =
			"---\n'@appliedblockchain/giano-wallet-kit': major\n---\n\nBreaking.\n";
		const minor =
			'---\n"@appliedblockchain/giano-wallet-kit": minor\n---\n\nmajor improvements\n';
		assert.equal(changesetIsMajor(major), true);
		assert.equal(
			changesetIsMajor(minor),
			false,
			"the word major in the body does not count",
		);
		const r = classifyDoor({
			files: [".changeset/a.md"],
			changesets: [{ path: ".changeset/a.md", text: major }],
		});
		assert.deepEqual(ids(r), ["major-release"]);
	});
	it("leaves out overridden rules", () => {
		const r = classifyDoor({
			files: ["infra/iac/main.tf", "services/wallet-api/migrations/1.sql"],
		});
		assert.deepEqual(
			openReasons(r, ["infrastructure"]).map((x) => x.id),
			["db-migration"],
		);
	});
});

describe("prFilePaths", () => {
	it("lists every page's files and the old path of a rename", () =>
		assert.deepEqual(
			prFilePaths(
				[
					[{ filename: "a.ts" }],
					[
						{
							filename: "services/x/m.sql",
							previous_filename: "services/wallet-api/migrations/1.sql",
						},
					],
				],
				2,
			),
			["a.ts", "services/x/m.sql", "services/wallet-api/migrations/1.sql"],
		));
	it("throws on a list shorter than the PR's file count, or without one", () => {
		assert.throws(
			() => prFilePaths([[{ filename: "a.ts" }]], 3500),
			/listed 1 of the PR's 3500/,
		);
		assert.throws(() => prFilePaths([], undefined), /cannot be classified/);
	});
});
