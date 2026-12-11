// LATERAL dashboard tour (10 Dec 2026). A hidden frame adds this script to the console page itself, so it keeps working
// when Streamlit redraws the frame. It draws on the page: one highlighted
// part at a time with a short explanation, Back, Next and Skip. Esc closes it. Steps whose part is not on the page
// (for example a role that cannot see it) are left out. Nothing here talks to the server.
(function () {
  const d = document;
  if (d.__lateralTour) return;                       // already running in this tab
  d.__lateralTour = true;
  const STEPS = __STEPS__;
  const css = d.createElement("style");
  css.textContent = `
  .lt-hole { position: fixed; z-index: 2147483000; border: 2px solid #5B91D8; border-radius: 8px; pointer-events: none;
    box-shadow: 0 0 0 9999px rgba(8,10,14,.62); transition: all .18s ease-out; }
  .lt-card { position: fixed; z-index: 2147483001; width: 340px; max-width: calc(100vw - 24px); background: #1B2028; color: #E6EAF0;
    border: 1px solid #353E4B; border-radius: 8px; padding: 16px 18px 14px; font: 400 14px/1.5 'IBM Plex Sans', system-ui, sans-serif;
    box-shadow: 0 12px 32px rgba(0,0,0,.45); }
  .lt-card .lt-n { font: 600 11px/1 'IBM Plex Sans', sans-serif; letter-spacing: .06em; color: #8A94A2; text-transform: uppercase; }
  .lt-card h4 { margin: 6px 0 6px; font: 600 16px/1.3 'IBM Plex Sans', sans-serif; color: #E6EAF0; }
  .lt-card p { margin: 0 0 14px; color: #C5CDD8; }
  .lt-row { display: flex; gap: 8px; align-items: center; }
  .lt-row .lt-sp { flex: 1; }
  .lt-card button { font: 500 13px/1 'IBM Plex Sans', sans-serif; border-radius: 6px; padding: 8px 12px; cursor: pointer;
    border: 1px solid #353E4B; background: transparent; color: #C5CDD8; }
  .lt-card button.lt-go { background: #5B91D8; border-color: #5B91D8; color: #0E1420; font-weight: 600; }
  .lt-card button:hover { border-color: #5B91D8; } .lt-card button:focus-visible { outline: 2px solid #8DB5EA; outline-offset: 2px; }
  .lt-dots { display: flex; gap: 4px; margin: 0 0 12px; } .lt-dots i { width: 6px; height: 6px; border-radius: 50%; background: #353E4B; }
  .lt-dots i.on { background: #5B91D8; }
  @media (prefers-reduced-motion: reduce) { .lt-hole { transition: none; } }`;
  d.head.appendChild(css);
  const hole = d.createElement("div"); hole.className = "lt-hole";
  const card = d.createElement("div"); card.className = "lt-card";
  card.setAttribute("role", "dialog"); card.setAttribute("aria-modal", "true"); card.setAttribute("aria-labelledby", "lt-title");
  let steps = [], i = 0, timer = null;

  function find(sel) {
    for (const s of sel.split("||")) {
      const el = [...d.querySelectorAll(s.trim())].find(e => {          // drawn, and not slid off the screen (a folded sidebar)
        const r = e.getBoundingClientRect(); return r.width > 0 && r.right > 0 && r.left < window.innerWidth; });
      if (el) return el;
    }
    return null;
  }
  function place() {
    const st = steps[i]; if (!st) return;
    const el = find(st.sel); if (!el) return;
    const r = el.getBoundingClientRect(), pad = 6;
    Object.assign(hole.style, { left: (r.left - pad) + "px", top: (r.top - pad) + "px", width: (r.width + 2 * pad) + "px",
                                height: (r.height + 2 * pad) + "px" });
    const vw = window.innerWidth, vh = window.innerHeight, cw = card.offsetWidth, ch = card.offsetHeight;
    let top = r.bottom + 14, left = Math.min(Math.max(12, r.left), vw - cw - 12);
    if (top + ch > vh - 12) top = r.top - ch - 14;                       // no room below: above
    if (top < 12) {                                                      // no room above either: beside, if it fits
      if (r.right + 14 + cw < vw) { left = r.right + 14; top = Math.min(Math.max(12, r.top), vh - ch - 12); }
      else if (r.left - cw - 14 > 0) { left = r.left - cw - 14; top = Math.min(Math.max(12, r.top), vh - ch - 12); }
      else { top = vh - ch - 12; left = Math.max(12, (vw - cw) / 2); }   // small screen: at the bottom, over the least
    }
    Object.assign(card.style, { top: top + "px", left: left + "px" });
  }
  function show(n) {
    i = n; const st = steps[i];
    const el = find(st.sel); if (el) el.scrollIntoView({ block: "center", behavior: "instant" });
    card.innerHTML = `<div class="lt-n">Step ${i + 1} of ${steps.length}</div><h4 id="lt-title"></h4><p></p>
      <div class="lt-dots">${steps.map((_, k) => `<i class="${k === i ? "on" : ""}"></i>`).join("")}</div>
      <div class="lt-row"><button class="lt-skip">${i === steps.length - 1 ? "Close" : "Skip tour"}</button><span class="lt-sp"></span>
      ${i ? '<button class="lt-back">Back</button>' : ""}<button class="lt-go">${i === steps.length - 1 ? "Done" : "Next"}</button></div>`;
    card.querySelector("h4").textContent = st.title;              // text, never HTML
    card.querySelector("p").textContent = st.text;
    card.querySelector(".lt-skip").onclick = end;
    card.querySelector(".lt-go").onclick = () => (i === steps.length - 1 ? end() : show(i + 1));
    const back = card.querySelector(".lt-back"); if (back) back.onclick = () => show(i - 1);
    setTimeout(() => { place(); card.querySelector(".lt-go").focus(); }, 60);
  }
  function key(e) {
    if (e.key === "Escape") { e.preventDefault(); end(); }
    else if (e.key === "ArrowRight") { e.preventDefault(); i < steps.length - 1 ? show(i + 1) : end(); }
    else if (e.key === "ArrowLeft" && i) { e.preventDefault(); show(i - 1); }
  }
  function end() {
    clearInterval(timer); hole.remove(); card.remove(); css.remove();
    d.removeEventListener("keydown", key, true); d.__lateralTour = false; d.__lateralTourDone = true;
  }
  let waited = 0, seen = 0;
  const wait = setInterval(() => {                  // start once the dashboard has drawn: the band, then two more seconds
    waited += 250;                                  // for the chart and the live stream, which arrive a moment later
    if (find(".tband")) seen += 250;
    if (seen >= 2000 || waited > 15000) {
      clearInterval(wait);
      steps = STEPS.filter(s => find(s.sel));
      if (!steps.length) { d.__lateralTour = false; return; }
      d.body.appendChild(hole); d.body.appendChild(card);
      d.addEventListener("keydown", key, true);
      timer = setInterval(place, 300);              // the live parts redraw; keep the box on them
      window.addEventListener("resize", place);
      show(0);
    }
  }, 250);
})();
