// The first time someone opens a game: a short welcome, in the game's own look, saying what it is
// and what to do, without anything technical. Shown once per browser; a "How it works" link brings
// it back.
export type Look = { bg: string; edge: string; ink: string; muted: string; accent: string; accentInk: string; accentEdge: string };
export type Welcome = { key: string; kicker: string; title: string; lead: string; steps: [string, string][]; note?: string; button: string; colors: Look };

export function welcome(w: Welcome, onClose?: () => void, force = false) {
  let seen = false; try { seen = localStorage.getItem(`games.welcome.${w.key}`) === "1"; } catch {}
  if (seen && !force) return;
  const c = w.colors, el = document.createElement("div");
  el.className = "welcome";
  el.setAttribute("role", "dialog"); el.setAttribute("aria-modal", "true"); el.setAttribute("aria-label", w.title);
  el.innerHTML = `<style>
    .welcome { position: fixed; inset: 0; z-index: 30; display: grid; place-items: center; padding: 16px; background: rgba(6,8,12,.7); overflow-y: auto; animation: wfade .2s steps(3); }
    .welcome .card { width: min(520px, 100%); background: ${c.bg}; color: ${c.ink}; border-radius: 4px; padding: 26px 24px 22px; box-shadow: 0 0 0 3px #08090c, inset 0 0 0 3px ${c.edge}, 0 24px 70px rgba(0,0,0,.6); animation: wrise .3s steps(4); font: 15px/1.5 -apple-system, "Segoe UI", Inter, Helvetica, Arial, sans-serif; }
    .welcome .k { margin: 0; font: 800 11px -apple-system, "Segoe UI", Inter, sans-serif; letter-spacing: .22em; text-transform: uppercase; color: ${c.accent}; }
    .welcome h2 { margin: 6px 0 8px; font: 800 26px/1.15 -apple-system, "Segoe UI", Inter, sans-serif; }
    .welcome .lead { margin: 0 0 16px; color: ${c.muted}; }
    .welcome ol { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; }
    .welcome li { display: grid; grid-template-columns: 30px 1fr; gap: 12px; align-items: start; padding: 10px 12px; border-radius: 3px; background: rgba(0,0,0,.22); box-shadow: inset 0 0 0 2px rgba(255,255,255,.04); }
    .welcome li span { width: 30px; height: 30px; display: grid; place-items: center; border-radius: 2px; background: ${c.accent}; color: ${c.accentInk}; font-weight: 900; box-shadow: inset 0 -3px 0 ${c.accentEdge}; }
    .welcome li b { display: block; margin-bottom: 1px; }
    .welcome li p { margin: 0; color: ${c.muted}; font-size: 14px; }
    .welcome .note { margin: 14px 2px 0; font-size: 13px; color: ${c.muted}; }
    .welcome .two { display: flex; gap: 10px; } .welcome .two button { flex: 1; }
    .welcome button.second { background: transparent; color: ${c.muted}; box-shadow: inset 0 0 0 2px ${c.edge}; }
    .welcome button { margin-top: 18px; width: 100%; padding: 12px; border: 0; border-radius: 3px; background: ${c.accent}; color: ${c.accentInk}; font: 800 16px -apple-system, "Segoe UI", Inter, sans-serif; cursor: pointer; box-shadow: inset 0 -3px 0 ${c.accentEdge}; }
    @keyframes wfade { from { opacity: 0; } } @keyframes wrise { from { transform: translateY(14px); opacity: 0; } }
    @media (prefers-reduced-motion: reduce) { .welcome, .welcome .card { animation: none; } }
  </style><div class="card"><p class="k">${w.kicker}</p><h2>${w.title}</h2><p class="lead">${w.lead}</p>
    <ol>${w.steps.map(([t, d], i) => `<li><span>${i + 1}</span><div><b>${t}</b><p>${d}</p></div></li>`).join("")}</ol>
    ${w.note ? `<p class="note">${w.note}</p>` : ""}<button type="button">${w.button}</button></div>`;
  document.body.appendChild(el);
  const close = () => { try { if (w.key) localStorage.setItem(`games.welcome.${w.key}`, "1"); } catch {} el.remove(); onClose?.(); };
  el.querySelector("button")!.addEventListener("click", close);
  el.addEventListener("click", e => { if (e.target === el) close(); });
  (el.querySelector("button") as HTMLButtonElement).focus();
}

// A panel in the same look, for something the player needs to know before going on (running out,
// say). Numbered points like the welcome's; a main button, and maybe a second one. onClose gets
// true for the main button.
export function notice(n: { look: Look; kicker: string; title: string; lead: string; points: [string, string][]; button: string; secondary?: string; onClose?: (main: boolean) => void }) {
  document.querySelector(".welcome.notice")?.remove();
  welcome({ key: "", kicker: n.kicker, title: n.title, lead: n.lead, steps: n.points, button: n.button, colors: n.look }, undefined, true);
  const el = document.querySelectorAll<HTMLElement>(".welcome")[document.querySelectorAll(".welcome").length - 1];
  el.classList.add("notice");
  const main = el.querySelector("button")!;
  const done = (yes: boolean) => { el.remove(); n.onClose?.(yes); };
  const fresh = main.cloneNode(true) as HTMLButtonElement; main.replaceWith(fresh); // drop the welcome's own close
  fresh.onclick = () => done(true);
  if (n.secondary) {
    const two = document.createElement("div"); two.className = "two";
    const b = document.createElement("button"); b.type = "button"; b.className = "second"; b.textContent = n.secondary; b.onclick = () => done(false);
    fresh.replaceWith(two); two.append(b, fresh);
  }
  el.onclick = e => { if (e.target === el) done(false); };
  fresh.focus();
}
