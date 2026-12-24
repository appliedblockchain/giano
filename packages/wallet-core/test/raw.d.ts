/** A source file's text, as Vite's `?raw` import gives it: the export-list test reads the entry point. */
declare module "*.ts?raw" {
	const text: string;
	export default text;
}
