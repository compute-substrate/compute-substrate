// 512: all code. Every program there is, in one window: laid out by what stands on what, with the
// lines between them, and beside it the code of whichever one you pick, where every name leads to
// where it comes from. Nothing here is kept anywhere: it's read off the cartridges themselves.
import { M } from "./engine.ts";
import type { Machine } from "./rule.ts";
import { net } from "./session.ts";
import { bootCart, type Cart } from "./net.ts";
import { runShared, type Live } from "./live.ts";
import { makeFace, type Face } from "./face.ts";
import { outline, families, type Outline, type Link } from "./read.ts";
import { codeHtml, nameLine, esc, and } from "./codeview.ts";
import { versions, copies } from "./versions.ts";
const { PALETTE, W, H, FPS } = M;

// what the desk does for this window
export type Host = {
  carts: () => Cart[];                               // everything to show: what's on the network, then the launch library's that aren't yet
  online: () => boolean;
  glyph: (c: Cart) => HTMLCanvasElement | null;      // the drawn icon of a program that has one
  plain: () => HTMLCanvasElement;                    // ...and the icon of one that hasn't
  paper: () => HTMLCanvasElement;                    // ...and of one whose face is a page of words
  open: (c: Cart) => void;                           // run it
  remix: (c: Cart) => void;                          // the editor, on a copy of it
  write: (code: string) => void;                     // the editor, on something new
};
type Focus = { cart: string; name: string };

const RGB = PALETTE.map(h => [parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16)]);
export function makeAll(host: Host) {
  const el = document.createElement("div"); el.className = "all";
  el.innerHTML = `<div class="map"><input class="seek" placeholder="search all code: a title, a writer, a line" spellcheck="false" autocomplete="off" autocapitalize="off"><div class="count"></div><div class="lay"></div></div>
    <div class="read"><div class="page"></div><div class="strip" hidden></div></div>`;
  const q = <T extends HTMLElement = HTMLElement>(s: string) => el.querySelector(s) as T;
  const lay = q(".lay"), page = q(".page"), strip = q(".strip"), seek = q<HTMLInputElement>(".seek");
  let ver = versions<Cart>([]), dup = copies<Cart>([]);        // (dup: copies of a program posted before; the map shows one of each)
  let list: Cart[] = [], key = "", sel: string | null = null, focus: Focus | null = null, wasNarrow: boolean | null = null;
  const trail: { id: string; focus: Focus | null }[] = [];
  const byId = (id: string | null) => list.find(c => c.id === id) ?? null;
  const outlines = new Map<string, Outline>();
  const read = (c: Cart) => outlines.get(c.id) ?? outlines.set(c.id, outline(c.code, c.built, id => byId(id)?.built ?? null)).get(c.id)!;
  const doorAs = (c: Cart, words: string) => `<a class="door" role="link" tabindex="0" data-go="${esc(c.id)}">${words}</a>`;
  const door = (c: Cart, keep = false) => `<a class="door" role="link" tabindex="0" data-go="${esc(c.id)}"${keep ? ` data-keep="1"` : ""}>${esc(c.title)}</a>`;

  // ---- a face for each program: its drawn icon, or its own screen a moment after it starts ----
  const faces = new Map<string, HTMLCanvasElement>(), todo: Cart[] = []; let working = false;
  function faceOf(c: Cart) {
    let cv = faces.get(c.id); if (cv) return cv;
    cv = document.createElement("canvas"); cv.width = W; cv.height = H; faces.set(c.id, cv);
    const g = host.glyph(c), x = cv.getContext("2d")!; x.imageSmoothingEnabled = false; x.drawImage(g ?? host.plain(), 0, 0, W, H);
    if (!g) { todo.push(c); if (!working) { working = true; requestAnimationFrame(work); } }
    return cv;
  }
  function work() {
    const t0 = performance.now();
    while (todo.length && performance.now() - t0 < 9) still(todo.shift()!);
    if (todo.length) requestAnimationFrame(work); else working = false;
  }
  function still(c: Cart) {
    try {
      const m = bootCart(c, "face"), t0 = performance.now();
      // (a hand on the buttons now and then, the way the shelf's little screens play themselves)
      for (let f = 0; f < 48 && !m.ended && !m.fault && performance.now() - t0 < 14; f++) m.step((f % 47 < 6 ? 16 : 0) | (f % 90 < 30 ? 1 : f % 90 < 60 ? 2 : 0));
      if (m.fault) return;
      // (one that says its face in words and draws nothing: a sheet of paper; one that does neither keeps the plain icon)
      if (!m.drawn) { if (m.spoke) { const x = faces.get(c.id)!.getContext("2d")!; x.imageSmoothingEnabled = false; x.clearRect(0, 0, W, H); x.drawImage(host.paper(), 0, 0, W, H); } return; }
      const cv = faces.get(c.id)!, x = cv.getContext("2d")!, im = x.createImageData(W, H), d = im.data;
      for (let i = 0; i < W * H; i++) { const p = RGB[m.screen[i]]; d[i * 4] = p[0]; d[i * 4 + 1] = p[1]; d[i * 4 + 2] = p[2]; d[i * 4 + 3] = 255; }
      x.putImageData(im, 0, 0);
    } catch { /* it keeps the plain icon */ }
  }

  // ---- the map ----
  const narrow = () => innerWidth <= 720;
  let links: Link[] = [];
  function node(c: Cart) {
    const b = document.createElement("button"); b.className = "node"; b.dataset.id = c.id; b.title = `${c.title}, by ${c.who}`;
    b.appendChild(faceOf(c)); b.insertAdjacentHTML("beforeend", `<span>${esc(c.title)}</span>`);
    b.addEventListener("click", () => go(c.id, null));
    return b;
  }
  function drawMap() {
    wasNarrow = narrow();
    const tile = wasNarrow ? 48 : 64, cw = wasNarrow ? 76 : 96, ch = wasNarrow ? 92 : 106, gap = wasNarrow ? 28 : 46;
    const here = list.filter(c => !c.builtin && !dup.of(c)), lib = list.filter(c => c.builtin);
    links = [];
    for (const c of here) { for (const b of c.built) links.push({ a: dup.shown(b.id), b: c.id, k: b.see ? "see" : "use" }); if (c.parent) links.push({ a: dup.shown(c.parent), b: c.id, k: "from" }); }
    const f = families(here.map(c => ({ id: c.id, age: c.height })), links);
    links = f.families.flatMap(x => x.links);
    lay.replaceChildren();
    for (const fam of f.families) {
      const wrap = document.createElement("div"); wrap.className = "famwrap";
      const box = document.createElement("div"); box.className = "fam";
      const w = fam.cols * cw + (fam.cols - 1) * gap, h = fam.rows * ch;
      box.style.width = `${w}px`; box.style.height = `${h}px`;
      const xy = (id: string) => { const p = fam.at.get(id)!; return { x: p.col * (cw + gap), y: p.row * ch }; };
      box.innerHTML = `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-hidden="true">${fam.links.map(l => {
        const a = xy(l.a), b = xy(l.b), x1 = a.x + cw / 2 + tile / 2 + 4, y1 = a.y + 4 + tile / 2, x2 = b.x + cw / 2 - tile / 2 - 4, y2 = b.y + 4 + tile / 2, bend = (x2 - x1) / 2;
        return `<path class="${l.k}" data-a="${esc(l.a)}" data-b="${esc(l.b)}" d="M${x1} ${y1}C${x1 + bend} ${y1} ${x2 - bend} ${y2} ${x2} ${y2}"/>`;
      }).join("")}</svg>`;
      for (const id of fam.at.keys()) { const n = node(byId(id)!), p = xy(id); n.style.left = `${p.x}px`; n.style.top = `${p.y}px`; box.appendChild(n); }
      wrap.appendChild(box); lay.appendChild(wrap);
    }
    const grid = (label: string, cs: Cart[]) => {
      if (!cs.length) return;
      if (label) lay.insertAdjacentHTML("beforeend", `<div class="label">${label}</div>`);
      const g = document.createElement("div"); g.className = "loose"; for (const c of cs) g.appendChild(node(c)); lay.appendChild(g);
    };
    grid(f.families.length ? "On their own" : "", f.alone.map(id => byId(id)!));
    grid(here.length ? "Not on the network yet" : "", lib);
    if (f.families.length) lay.insertAdjacentHTML("beforeend", `<div class="legend"><span><svg width="34" height="8"><path class="use" d="M1 4H33"/></svg>built from</span><span><svg width="34" height="8"><path class="see" d="M1 4H33"/></svg>sees</span><span><svg width="34" height="8"><path class="from" d="M1 4H33"/></svg>a remix of</span></div>`);
    mark();
  }
  // which are picked out: the one being read and what it's joined to, and whatever the search finds
  function mark() {
    const want = seek.value.trim().toLowerCase(), has = (c: Cart) => !want || c.title.toLowerCase().includes(want) || c.who.toLowerCase().includes(want) || c.code.toLowerCase().includes(want);
    const near = new Set<string>(); for (const l of links) { if (l.a === sel) near.add(l.b); if (l.b === sel) near.add(l.a); }
    for (const n of Array.from(lay.querySelectorAll<HTMLElement>(".node"))) { const c = byId(n.dataset.id!); n.classList.toggle("sel", n.dataset.id === (sel && dup.shown(sel))); n.classList.toggle("old", !!c && ver.old(c)); n.classList.toggle("near", near.has(n.dataset.id!)); n.classList.toggle("out", !!c && !has(c)); }
    for (const p of Array.from(lay.querySelectorAll<SVGPathElement>(".fam path"))) { const on = p.dataset.a === sel || p.dataset.b === sel; p.classList.toggle("on", on); p.classList.toggle("off", !!sel && !on); }
    const one = list.filter(c => !dup.of(c)), here = one.filter(c => !c.builtin), people = new Set(here.map(c => c.by)).size, found = one.filter(has).length;
    q(".count").textContent = want ? `${found} of ${one.length} with "${want}"`
      : here.length ? `${here.length} ${here.length === 1 ? "program" : "programs"} by ${people} ${people === 1 ? "person" : "people"}`
      : "Nothing is on the network yet";
  }
  seek.addEventListener("input", mark);

  // ---- the one being read, running beside its own code: a shared program as it stands, a game playing itself ----
  let live: Live | null = null, game: Machine | null = null, rest = 0, running: Cart | null = null, last = 0, acc = 0, ticks = 0, looping = false, face: Face | null = null;
  const off = document.createElement("canvas"); off.width = W; off.height = H; const octx = off.getContext("2d")!, im = octx.createImageData(W, H);
  function show(screen: Uint8Array, cv: HTMLCanvasElement | null) {
    if (!cv) return;
    const d = im.data; for (let i = 0; i < W * H; i++) { const p = RGB[screen[i]]; d[i * 4] = p[0]; d[i * 4 + 1] = p[1]; d[i * 4 + 2] = p[2]; d[i * 4 + 3] = 255; }
    octx.putImageData(im, 0, 0);
    const k = Math.max(1, Math.min(4, Math.round((cv.clientWidth || W) * (devicePixelRatio || 1) / W))); if (cv.width !== W * k) { cv.width = W * k; cv.height = H * k; }
    const x = cv.getContext("2d")!; x.imageSmoothingEnabled = false; x.drawImage(off, 0, 0, cv.width, cv.height);
  }
  function stop() { live?.stop(); live = null; game = null; running = null; }
  function run(c: Cart | null) {
    stop(); running = c; rest = 0; if (!c) return;
    if (c.shared || c.seeing) { try { live = runShared(c, net, { quiet: true }); } catch { live = null; } }
    if (!looping) { looping = true; last = performance.now(); acc = 0; requestAnimationFrame(loop); }
  }
  function step(c: Cart) {
    if (live) { live.frame(0, 4); return live.view; }
    if (c.shared || c.seeing) return null;
    if (!game || game.ended || game.fault) { if (rest-- > 0) return game; try { game = bootCart(c, "shelf"); } catch { game = null; rest = 1e9; return null; } rest = 40; }
    const f = game.frame; game.step((f % 47 < 6 ? 16 : 0) | (f % 90 < 30 ? 1 : f % 90 < 60 ? 2 : 0) | (f % 70 < 8 ? 4 : 0));
    return game;
  }
  function loop(now: number) {
    if (!running || !el.isConnected) { looping = false; stop(); return; }
    acc += Math.min(0.2, (now - last) / 1000); last = now;
    let m: Machine | null = null, stepped = false;
    while (acc >= 1 / FPS) { acc -= 1 / FPS; m = step(running); stepped = true; ticks++; }
    if (stepped && m) {
      show(m.screen, page.querySelector<HTMLCanvasElement>("canvas.running"));
      // (its plain face, if it says anything in words: here only to be read. Open is where it's used.)
      if (m.spoke && face) { face.draw(m); const a = page.querySelector<HTMLElement>(".asit"); if (a?.hidden) a.hidden = false; page.classList.toggle("words", !m.drawn); }
      // once a shared program has caught up, its face on the map is how it stands (the desk's own keep their drawn icons)
      if (live && m.drawn && ticks % 45 === 0 && live.status.loaded && !live.status.behind && !host.glyph(running)) { const f = faces.get(running.id); if (f) { f.width = W; f.getContext("2d")!.drawImage(off, 0, 0); } }
    }
    requestAnimationFrame(loop);
  }

  // ---- the one being read ----
  function drawRead() {
    const c = byId(sel);
    if (!c) {
      page.innerHTML = `<h3>All code</h3>
        <p>Every program there is, each to the right of what it builds on. Pick one to read it.</p>`;
      strip.hidden = true; face = null; page.classList.remove("words"); return;
    }
    const o = read(c), rel = (label: string, cs: (Cart | null)[]) => { const l = cs.filter((x): x is Cart => !!x); return l.length ? `<dt>${label}</dt><dd>${l.map(x => door(x)).join(", ")}</dd>` : ""; };
    const onMe = list.filter(u => u.built.some(b => b.id === c.id && !b.see)), seeMe = list.filter(u => u.built.some(b => b.id === c.id && b.see));
    const newest = ver.old(c) ? ver.newest(c) : null, stoodOn = c.built.map(b => byId(b.id)).filter((x): x is Cart => !!x).map(x => door(x) + (ver.old(x) ? ` (an older version: there's ${doorAs(ver.newest(x), "a newer one")})` : ""));
    const rels = (ver.older(c) ? rel("A newer version of", [ver.older(c)]) : rel("A remix of", [byId(c.parent)])) + (stoodOn.length ? `<dt>Builds on</dt><dd>${stoodOn.join(", ")}</dd>` : "")
      + rel("Built on by", [...onMe, ...seeMe]) + rel("Remixed into", list.filter(u => u.parent === c.id && ver.newer(c) !== u));
    const whose = c.builtin ? "Not on the network yet." : `By ${esc(c.who)}.`;
    const on = !c.builtin && c.id.startsWith("0x"), a = [...c.title.toLowerCase()].find(ch => /[a-z]/.test(ch) && !"fmbt".includes(ch)) ?? "a";
    const line = `${c.shared ? "see" : "use"} ${a}="${c.id.slice(2, 14)}"`;
    const gives = and(c.shared ? [...o.held.slice(0, 8).map(v => `<code>${a}.${esc(v)}</code>`), `<code>${a}.send()</code>`] : o.fns.slice(0, 8).map(f => `<code>${a}.${esc(f.name)}(${esc(f.args.join(","))})</code>`));
    page.innerHTML = `<div class="nav"><button class="tomap">← All code</button><button class="back"${trail.length ? "" : " hidden"}>← Back</button></div>
      <canvas class="running" width="${W}" height="${H}"></canvas>
      <h3>${esc(c.title)}</h3>
      <div class="by">${whose} ${c.bytes} bytes.</div>
      ${newest ? `<p class="newer">Its writer has posted ${doorAs(newest, "a newer version")}. This one stays as it is.</p>` : dup.of(c) ? `<p class="newer">The same as ${doorAs(dup.of(c)!, "a program posted before")}. Lists show that one.</p>` : ""}
      ${rels ? `<dl class="rel">${rels}</dl>` : ""}
      <div class="asit" hidden></div>
      <div class="code">${codeHtml(o, id => !!byId(id))}</div>
      <div class="acts"><button class="btn teal open">Open</button><button class="btn ghost remix">Remix</button></div>
      ${on ? `<div class="onit"><p>To build on it:</p>
        <p><code class="useline">${esc(line)}</code> <button class="btn ghost copy">Copy</button></p>
        ${gives ? `<p>It gives ${gives}.</p>` : ""}
        <div class="acts"><button class="btn ghost start">Start a program from it</button></div></div>` : ""}`;
    page.classList.remove("words"); face = makeFace(page.querySelector<HTMLElement>(".asit")!, { fields: {}, press: "" }, { still: true });
    page.querySelector(".open")!.addEventListener("click", () => host.open(c));
    page.querySelector(".remix")!.addEventListener("click", () => host.remix(c));
    page.querySelector(".start")?.addEventListener("click", () => host.write(c.shared
      ? `see ${a}="${c.id.slice(2, 14)}"\n// ${c.title} holds: ${o.held.slice(0, 8).join(", ")}\nf(){cls(1)\ntext(${a}.${o.held[0] ?? "x"},8,8,7)\n}\n`
      : `use ${a}="${c.id.slice(2, 14)}"\n// ${c.title} has: ${o.fns.map(f => `${f.name}(${f.args.join(",")})`).join(" ")}\nf(){cls(1)\n\n}\n`));
    page.querySelector(".copy")?.addEventListener("click", async e => {
      const b = e.currentTarget as HTMLElement, t = page.querySelector(".useline")!;
      try { await navigator.clipboard.writeText(t.textContent ?? ""); b.textContent = "Copied"; setTimeout(() => { b.textContent = "Copy"; }, 1500); }
      catch { const r = document.createRange(); r.selectNodeContents(t); getSelection()?.removeAllRanges(); getSelection()?.addRange(r); }
    });
    light();
  }
  // the name being followed: lit wherever this code means it, and a line at the foot saying whose it is and who else uses it
  function light() {
    const c = byId(sel), owner = focus && byId(focus.cart);
    for (const s of Array.from(page.querySelectorAll<HTMLElement>(".code [data-n]"))) s.classList.toggle("lit", !!focus && s.dataset.n === focus.name && (s.classList.contains("own") ? focus.cart === sel : s.dataset.go === focus.cart));
    if (!c || !focus || !owner) { strip.hidden = true; return; }
    strip.innerHTML = nameLine(focus, c, owner, list, read, x => door(x, true));
    strip.hidden = false;
  }
  function settle() {
    const lit = page.querySelector<HTMLElement>(".code .lit");
    // from the top, unless the name being followed is further down than can be seen
    page.scrollTop = 0; el.closest(".body")?.scrollTo(0, 0);
    if (lit && !narrow()) { const r = lit.getBoundingClientRect(), pr = page.getBoundingClientRect(); if (r.bottom > pr.bottom - 24) page.scrollTop = r.top - pr.top - page.clientHeight / 3; }
    if (lit && narrow() && lit.getBoundingClientRect().bottom > innerHeight - 120) lit.scrollIntoView({ block: "center" });
    const n = lay.querySelector<HTMLElement>(`.node.sel`), map = q(".map");
    if (n && !narrow()) { const r = n.getBoundingClientRect(), m = map.getBoundingClientRect(); if (r.top < m.top + 40 || r.bottom > m.bottom - 8) map.scrollTop += r.top - m.top - m.height / 3; const w = n.closest<HTMLElement>(".famwrap"); if (w) { const x = w.getBoundingClientRect(); if (r.left < x.left || r.right > x.right) w.scrollLeft += r.left - x.left - x.width / 3; } }
  }
  function go(id: string, f: Focus | null, back = false) {
    if (!byId(id)) return;
    if (!back && sel && sel !== id) { trail.push({ id: sel, focus }); if (trail.length > 60) trail.shift(); }
    sel = id; focus = f; el.classList.add("reading");
    drawRead(); mark(); settle(); run(byId(id));
  }
  page.addEventListener("click", e => {
    const t = e.target as HTMLElement;
    if (t.closest(".tomap")) { el.classList.remove("reading"); lay.querySelector(".node.sel")?.scrollIntoView({ block: "center" }); return; }
    if (t.closest(".back")) { const p = trail.pop(); if (p) go(p.id, p.focus, true); return; }
    const d = t.closest<HTMLElement>(".door"), own = t.closest<HTMLElement>(".own");
    if (d) go(d.dataset.go!, d.dataset.n ? { cart: d.dataset.go!, name: d.dataset.n } : null);
    else if (own && sel) { focus = focus?.cart === sel && focus.name === own.dataset.n ? null : { cart: sel, name: own.dataset.n! }; light(); }
  });
  strip.addEventListener("click", e => { const d = (e.target as HTMLElement).closest<HTMLElement>(".door"); if (d) go(d.dataset.go!, focus); });
  el.addEventListener("keydown", e => { const d = (e.target as HTMLElement).closest<HTMLElement>(".door"); if (d && e.key === "Enter") { e.preventDefault(); d.click(); } });
  addEventListener("resize", () => { if (el.isConnected && wasNarrow !== null && wasNarrow !== narrow()) drawMap(); });

  return {
    el,
    // what's there may have changed
    refresh() {
      const now = host.carts(), k = now.map(c => c.id).join();
      if (k === key) return; key = k; list = now; ver = versions(list); dup = copies(list.filter(c => !c.builtin && !c.shared && !ver.old(c))); outlines.clear();
      if (sel && !byId(sel)) { sel = null; focus = null; trail.length = 0; el.classList.remove("reading"); stop(); }
      drawMap(); drawRead();
    },
    show(id?: string) { this.refresh(); if (id) go(id, null); else if (sel && !running) run(byId(sel)); },
    stop,
  };
}
