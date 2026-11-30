import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { Address } from "viem";
import type { User } from "../shared/types";

export type StoredEscrow = { address: Address; payer: Address; amount: string };
type State = { users: User[]; escrows: StoredEscrow[] };

/**
 * The client's own records: its users, their first-generation passkeys and accounts, and the
 * escrows it opened. A JSON file, because the example needs nothing more.
 */
export class Store {
	private state: State;

	constructor(private readonly path: string) {
		try {
			this.state = JSON.parse(readFileSync(path, "utf8")) as State;
		} catch {
			this.state = { users: [], escrows: [] };
		}
	}

	private save() {
		mkdirSync(dirname(this.path), { recursive: true });
		writeFileSync(this.path, JSON.stringify(this.state, null, 2));
	}

	addUser(user: User) {
		this.state.users.push(user);
		this.save();
	}

	updateUser(id: string, update: (user: User) => void) {
		const user = this.user(id);
		update(user);
		this.save();
		return user;
	}

	user(id: string): User {
		const user = this.state.users.find((u) => u.id === id);
		if (!user) throw new HttpError(404, "no such user");
		return user;
	}

	userByCredential(credentialId: string) {
		return this.state.users.find((u) => u.credentialId === credentialId);
	}

	addEscrow(escrow: StoredEscrow) {
		this.state.escrows.push(escrow);
		this.save();
	}

	escrowsOf(payer: Address) {
		return this.state.escrows.filter(
			(e) => e.payer.toLowerCase() === payer.toLowerCase(),
		);
	}
}

export class HttpError extends Error {
	constructor(
		readonly status: number,
		message: string,
	) {
		super(message);
	}
}
