import { createHash } from "node:crypto";

/** The hex SHA-256 of a string: how tokens and keys are stored and looked up. */
export const sha256hex = (value: string) =>
	createHash("sha256").update(value).digest("hex");
