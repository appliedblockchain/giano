import type { Lane } from "../lane";
import { addAddressLane, addPasskeyLane } from "./add-owner";
import { connect } from "./connect";
import { manage } from "./manage";
import { memberApproval, memberInvite } from "./member-invite";
import { removeOwner } from "./remove-owner";
import { repairOwners } from "./repair-owners";
import { secondDevice } from "./second-device";
import { signature, signatureWarnings } from "./signature";
import { transaction } from "./transaction";

/** The lanes, in the order the page shows them. */
export const LANES: Lane[] = [
	connect,
	transaction,
	signature,
	signatureWarnings,
	manage,
	addPasskeyLane,
	secondDevice,
	addAddressLane,
	removeOwner,
	repairOwners,
	memberInvite,
	memberApproval,
];
