// The shield shown over the blurred page. It draws itself while a scan runs, then
// shows the answer and clears to leave the report.
const SHIELD = "M256 36 C316 78 376 96 444 100 V256 C444 368 370 438 256 484 C142 438 68 368 68 256 V100 C136 96 196 78 256 36 Z";
const LIFT_AT = 1050, LIFT = 350; // After the answer shows: when the blur starts to clear, and for how long.
const calm = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
const pause = ms => new Promise(done => setTimeout(done, ms));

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

function openShield() {
  const line = attributes => shape("path", { d: SHIELD, pathLength: 1, ...attributes });
  const inner = { transform: "translate(256 260) scale(.87) translate(-256 -260)" };
  const drawn = [line({ class: "drawn" }), line({ class: "drawn thin", ...inner })];
  const stage = h("div", { class: "stage", "aria-hidden": "true" },
    shape("svg", { viewBox: "0 0 512 520", class: "outline" }, line({ class: "faint" }), line({ class: "faint thin", ...inner }), ...drawn));
  const text = h("p", { role: "status" }, "Starting…");
  const cover = h("div", { class: "reveal" }, stage, text);
  document.body.append(cover);
  // Each stage glides to its share of the outline. A stage of unknown length slows down as it nears its end.
  const draw = (part, ms, easing = "linear") => drawn.forEach(path => {
    path.style.transition = `stroke-dashoffset ${calm() ? 0 : ms}ms ${easing}`;
    path.style.strokeDashoffset = 1 - part;
  });
  cover.getBoundingClientRect(); // Lets the first stage animate from empty.

  return {
    progress(message, part) {
      text.textContent = message;
      if (part === undefined) draw(0.12, 4000, "ease-out");
      else if (part < 1) draw(0.12 + part * 0.58, 400);
      else draw(0.96, 20000, "cubic-bezier(.1,.6,.3,1)");
    },
    async complete() {
      draw(1, 400, "ease-out");
      await pause(calm() ? 0 : 400);
    },
    close() { cover.remove(); },
    answer(tone, title) {
      if (calm()) return cover.remove();
      cover.classList.add("answered", tone);
      text.textContent = title;
      const sparks = Array.from({ length: 40 }, (_, i) => h("i", { class: i % 3 ? "spark" : "spark long" }));
      stage.prepend(h("b", { class: "flash" }), h("b", { class: "ring" }), h("b", { class: "ring late" }), ...sparks);
      stage.append(h("div", { class: "stamp" }, icon(tone)));
      sparks.forEach((spark, i) => {
        const angle = i / sparks.length * 360 + Math.random() * 8, far = 170 + Math.random() * 190;
        spark.animate([
          { transform: `rotate(${angle}deg) translateX(40px) scaleX(.4)`, opacity: 1 },
          { transform: `rotate(${angle}deg) translateX(${far}px) scaleX(1)`, opacity: 1, offset: .6 },
          { transform: `rotate(${angle}deg) translateX(${far + 40}px) scaleX(0)`, opacity: 0 }
        ], { duration: 650, easing: "cubic-bezier(.1,.8,.3,1)", fill: "forwards" });
      });
      cover.addEventListener("click", () => cover.remove());
      cover.animate([{ opacity: 1, backdropFilter: "blur(5px)" }, { opacity: 0, backdropFilter: "blur(0px)" }],
        { duration: LIFT, delay: LIFT_AT, easing: "ease-in-out", fill: "forwards" }).finished.then(() => cover.remove(), () => {});
      $("report").animate([{ opacity: 0 }, { opacity: 1 }], { duration: 300 });

      // The charts fill as the blur clears.
      const fill = (node, frames, delay) => node.animate(frames, { duration: 600, delay: LIFT_AT + delay, easing: "cubic-bezier(.2,.9,.25,1)", fill: "backwards" });
      document.querySelectorAll("#report .slice").forEach((slice, i) =>
        fill(slice, [{ strokeDasharray: "0 403" }, { strokeDasharray: slice.getAttribute("stroke-dasharray") }], i * 60));
      document.querySelectorAll("#report .bar i").forEach(part => fill(part, [{ width: "0" }, { width: part.style.width }], 60));
      document.querySelectorAll("#report .middle strong, #report .legend b").forEach(node => countUp(node, LIFT_AT));
    }
  };
}
