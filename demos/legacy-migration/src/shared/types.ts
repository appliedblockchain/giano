import type { Address, Hex } from "viem";

/** What the page needs to know, served by GET /api/config. No secret is ever part of it. */
export type AppConfig = {
	chainId: number;
	chainName: string;
	/** This app's origin, the RP ID of its first-generation passkeys. */
	appOrigin: string;
	/** The Giano tenant's wallet origin (the stock wallet-web). */
	walletUrl: string;
	firstGeneration: {
		factory: Address;
		implementation: Address;
		entryPoint: Address;
	};
	nextGen: { implementation: Address; entryPoint: Address; paymaster: Address };
	dollar: Address;
	escrowFactory: Address;
	freelancer: Address;
};

export type User = {
	id: string;
	name: string;
	credentialId: string;
	x: Hex;
	y: Hex;
	/** Whether the first-generation passkey reported user verification when it was created. */
	createdWithUserVerification: boolean;
	address: Address;
	createdAt: string;
	migration?: {
		importId: string;
		claimCode: string;
		/** The Giano passkey's public key, once Giano reports it deposited. */
		gianoKey?: { x: Hex; y: Hex; fingerprint: string };
		completedAt?: string;
	};
};

export type OwnerView = {
	index: number;
	label: string;
	bytes: Hex;
};

export type EscrowView = {
	address: Address;
	amount: string;
	state: string;
	/** How much dUSD the escrow may take from the payer: funding needs at least `amount`. */
	allowance: string;
};

export type AccountView = {
	address: Address;
	generation: "first-generation" | "next-gen" | "not deployed" | "unknown";
	implementation: Address | null;
	entryPoint: Address | null;
	eth: string;
	dollars: string;
	freelancerDollars: string;
	owners: OwnerView[];
	escrows: EscrowView[];
	migrated: boolean;
};
