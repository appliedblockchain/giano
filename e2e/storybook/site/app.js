// The storybook page's controls: the theme of the screens, the zoom, and the full-size viewer.
const $ = (selector) => document.querySelector(selector);
const root = document.documentElement;

// Theme: starts as the visitor's own, and one button switches every screenshot and the page with them.
const theme = $("#theme");
function setTheme(dark) {
	root.dataset.theme = dark ? "dark" : "light";
	theme.setAttribute("aria-pressed", String(dark));
	theme.textContent = dark ? "Light screens" : "Dark screens";
	if (viewer.open) show(current);
}

// Zoom: one scale for every lane. "Fit" makes the widest lane as wide as the window.
const sizers = [...document.querySelectorAll(".sizer")];
let scale = 1;
function setScale(next) {
	scale = Math.min(1.5, Math.max(0.2, next));
	for (const sizer of sizers) {
		sizer.style.width = `${sizer.dataset.width * scale}px`;
		sizer.style.height = `${sizer.dataset.height * scale}px`;
		sizer.firstElementChild.style.transform = `scale(${scale})`;
	}
}
const fit = () =>
	setScale(
		Math.min(
			1,
			Math.max(
				0.45,
				root.clientWidth / Math.max(...sizers.map((s) => s.dataset.width)),
			),
		),
	);
$("#in").onclick = () => setScale(scale * 1.2);
$("#out").onclick = () => setScale(scale / 1.2);
$("#fit").onclick = fit;

// Viewer
const viewer = $("#viewer");
const shots = [...document.querySelectorAll(".shot")];
let current = 0;
function show(index) {
	current = (index + shots.length) % shots.length;
	const shot = shots[current];
	const image = viewer.querySelector("img");
	image.src = shot.querySelector(`img.${root.dataset.theme}`).src;
	image.alt = shot.dataset.title;
	viewer.querySelector("small").textContent =
		`${shot.dataset.lane} · ${current + 1} of ${shots.length}`;
	viewer.querySelector("h3").textContent = shot.dataset.title;
	viewer.querySelector(".description").textContent = shot.dataset.description;
	viewer.querySelector(".simulated").textContent = shot.dataset.simulated
		? `Simulated condition: ${shot.dataset.simulated}`
		: "";
}
shots.forEach((shot, index) => {
	shot.onclick = () => {
		show(index);
		viewer.showModal();
	};
});
$("#previous").onclick = () => show(current - 1);
$("#next").onclick = () => show(current + 1);
$("#close").onclick = () => viewer.close();
viewer.onclick = (event) => {
	if (event.target === viewer) viewer.close();
};
viewer.onkeydown = (event) => {
	if (event.key === "ArrowRight") show(current + 1);
	if (event.key === "ArrowLeft") show(current - 1);
};

theme.onclick = () => setTheme(root.dataset.theme !== "dark");
setTheme(matchMedia("(prefers-color-scheme: dark)").matches);
fit();
