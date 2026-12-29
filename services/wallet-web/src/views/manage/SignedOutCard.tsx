import type { ManagementState } from "@appliedblockchain/giano-wallet-kit";
import type { ReactNode } from "react";
import { PasskeyDeviceGuidance } from "../PasskeyDeviceGuidance";
import { ServiceError } from "../service-error";
import { NOTICES } from "./shared";

/**
 * What a signed-out user sees above the sign-in buttons (WM-57): where passkeys can be used, the
 * screen's title, why they are signed out when there is something to say, what signing in is for
 * (the children), and the error of a sign-in that failed. The buttons differ by screen and stay
 * with it.
 */
export function SignedOutCard({
	title,
	state,
	children,
}: {
	title: string;
	state: ManagementState;
	children: ReactNode;
}) {
	return (
		<>
			<PasskeyDeviceGuidance />
			<div className="card">
				<h2>{title}</h2>
				{state.notice ? (
					<p className="note" data-testid="manage-notice">
						{NOTICES[state.notice]}
					</p>
				) : null}
				<p>{children}</p>
				{state.error ? (
					<ServiceError
						message={state.error}
						code={state.errorCode}
						testId="manage-error"
					/>
				) : null}
			</div>
		</>
	);
}
