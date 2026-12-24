import { GianoError, type GianoErrorOptions } from "../../giano-error";

export class SmartAccountDeploymentError extends GianoError {
	override readonly name: string = "SmartAccountDeploymentError";
}

export class WaitForSmartAccountDeploymentError extends SmartAccountDeploymentError {
	override readonly name: string = "WaitForSmartAccountDeploymentError";
}

export class WaitForSmartAccountDeploymentTimeoutError extends WaitForSmartAccountDeploymentError {
	override readonly name: string = "WaitForSmartAccountDeploymentTimeoutError";

	constructor(
		/** The timeout value in milliseconds. */
		readonly timeout: number,
		options?: GianoErrorOptions,
	) {
		const message = `Timeout waiting for smart account deployment after ${timeout}ms`;
		super(message, options);
	}
}
