// The animation played once when a scan finishes. To remove it, delete this file and
// web/reveal.css, their names in scripts/build.js, and the reveal() call in web/app.js.
const SHIELD = "M256 36 C316 78 376 96 444 100 V256 C444 368 370 438 256 484 C142 438 68 368 68 256 V100 C136 96 196 78 256 36 Z";
const LIFT_AT = 950, LIFT = 350; // When the blur starts to clear, and for how long.

function countUp(node, delay) {
  const total = Number(node.textContent.replace(/\D/g, ""));
  if (!total) return;
  let shown = node.textContent = "0", began;
  const step = now => {
    if (node.textContent !== shown) return; // Something else, such as hovering, took over.
    began ??= now;
    const part = Math.min(1, (now - began) / 600);
    shown = node.textContent = Math.round(total * (1 - (1 - part) ** 3)).toLocaleString("en-US");
    if (part < 1) requestAnimationFrame(step);
  };
  setTimeout(() => requestAnimationFrame(step), delay);
}

function reveal(tone, title) {
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  const line = attributes => shape("path", { d: SHIELD, pathLength: 1, ...attributes });
  const sparks = Array.from({ length: 40 }, (_, i) => h("i", { class: i % 3 ? "spark" : "spark long" }));
  const cover = h("div", { class: `reveal ${tone}`, "aria-hidden": "true" },
    h("div", { class: "stage" },
      h("b", { class: "flash" }), h("b", { class: "ring" }), h("b", { class: "ring late" }), sparks,
      shape("svg", { viewBox: "0 0 512 520", class: "outline" }, line({ class: "outer" }), line({ class: "inner", transform: "translate(256 260) scale(.87) translate(-256 -260)" })),
      h("b", { class: "beam" }),
      h("div", { class: "stamp" }, icon(tone))),
    h("p", null, title));
  document.body.append(cover);
  sparks.forEach((spark, i) => {
    const angle = i / sparks.length * 360 + Math.random() * 8, far = 170 + Math.random() * 190;
    spark.animate([
      { transform: `rotate(${angle}deg) translateX(40px) scaleX(.4)`, opacity: 1 },
      { transform: `rotate(${angle}deg) translateX(${far}px) scaleX(1)`, opacity: 1, offset: .6 },
      { transform: `rotate(${angle}deg) translateX(${far + 40}px) scaleX(0)`, opacity: 0 }
    ], { duration: 600, delay: 380, easing: "cubic-bezier(.1,.8,.3,1)", fill: "forwards" });
  });
  cover.addEventListener("click", () => cover.remove());
  // The report stays in view behind the blur, so the screen never goes blank.
  const clear = { opacity: 0, backdropFilter: "blur(0px)" }, blurred = { opacity: 1, backdropFilter: "blur(12px)" };
  cover.animate([clear, blurred], { duration: 200, easing: "ease-out" });
  cover.animate([blurred, clear], { duration: LIFT, delay: LIFT_AT, easing: "ease-in-out", fill: "forwards" }).finished.then(() => cover.remove(), () => {});
  $("report").animate([{ opacity: 0 }, { opacity: 1 }], { duration: 200 });

  // The charts fill as the blur clears.
  const fill = (node, frames, delay) => node.animate(frames, { duration: 600, delay: LIFT_AT + delay, easing: "cubic-bezier(.2,.9,.25,1)", fill: "backwards" });
  document.querySelectorAll("#report .slice").forEach((slice, i) =>
    fill(slice, [{ strokeDasharray: "0 403" }, { strokeDasharray: slice.getAttribute("stroke-dasharray") }], i * 60));
  document.querySelectorAll("#report .bar i").forEach(part => fill(part, [{ width: "0" }, { width: part.style.width }], 60));
  document.querySelectorAll("#report .middle strong, #report .legend b").forEach(node => countUp(node, LIFT_AT));
}
