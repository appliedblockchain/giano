declare module "*.md?raw" {
	const text: string;
	export default text;
}

/** A source file's text: the export-list test reads the entry points. */
declare module "*.ts?raw" {
	const text: string;
	export default text;
}
