import { requireAddress } from "../args";
import { type Command, submit } from "../context";
import { bullet, emit, heading, warn } from "../output";

export const signersCommands: Record<string, Command> = {
	signers: {
		usage: "signers",
		summary: "list the authorised sponsorship signing keys",
		run: async ({ paymaster }) => {
			const signers = await paymaster.getSigners();
			emit(signers);
			heading(`Signing keys (${signers.length})`);
			for (const signer of signers) bullet(signer);
			if (signers.length === 0) warn("none — nothing can be authorised");
		},
	},

	"add-signer": {
		usage: "add-signer <address>",
		summary: "authorise a sponsorship signing key (SIGNER_ADMIN_ROLE)",
		writes: true,
		run: async (context) => {
			const signer = requireAddress(context, 0, "address");
			await submit(context, `authorise signer ${signer}`, () =>
				context.paymaster.addSigner(signer),
			);
		},
	},

	"remove-signer": {
		usage: "remove-signer <address>",
		summary:
			"revoke a sponsorship signing key, effective immediately (SIGNER_ADMIN_ROLE)",
		writes: true,
		run: async (context) => {
			const signer = requireAddress(context, 0, "address");
			await submit(context, `revoke signer ${signer}`, () =>
				context.paymaster.removeSigner(signer),
			);
		},
	},
};
