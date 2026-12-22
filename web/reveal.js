// The animation played once when a scan finishes. To remove it, delete this file and
// web/reveal.css, their names in scripts/build.js, and the reveal() call in web/app.js.
const SHIELD = "M256 36 C316 78 376 96 444 100 V256 C444 368 370 438 256 484 C142 438 68 368 68 256 V100 C136 96 196 78 256 36 Z";
const REVEAL_AT = 1650; // When the cover starts to lift and the report moves in.

function countUp(node, delay) {
  const total = Number(node.textContent.replace(/\D/g, ""));
  if (!total) return;
  let shown = node.textContent = "0", began;
  const step = now => {
    if (node.textContent !== shown) return; // Something else, such as hovering, took over.
    began ??= now;
    const part = Math.min(1, (now - began) / 900);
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
    ], { duration: 850, delay: 800, easing: "cubic-bezier(.1,.8,.3,1)", fill: "forwards" });
  });
  cover.addEventListener("click", () => cover.remove());
  cover.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 350, delay: REVEAL_AT, fill: "forwards" }).finished.then(() => cover.remove(), () => {});

  // The report arrives piece by piece underneath.
  const enter = (node, frames, delay, duration = 600) => node.animate(frames, { duration, delay: REVEAL_AT + delay, easing: "cubic-bezier(.2,.9,.25,1)", fill: "backwards" });
  document.querySelectorAll("#report .repo, #report .answer, #report .chart, #report .checks > details, #issues").forEach((node, i) =>
    enter(node, [{ opacity: 0, transform: "translateY(28px) scale(.97)" }, { opacity: 1, transform: "none" }], i * 55));
  document.querySelectorAll("#report .slice").forEach((slice, i) =>
    enter(slice, [{ strokeDasharray: "0 403" }, { strokeDasharray: slice.getAttribute("stroke-dasharray") }], 200 + i * 130, 800));
  document.querySelectorAll("#report .bar i").forEach(part => enter(part, [{ width: "0" }, { width: part.style.width }], 350, 900));
  document.querySelectorAll("#report .middle strong, #report .legend b").forEach(node => countUp(node, REVEAL_AT + 200));
}
