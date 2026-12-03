// 512: the page. The console, the shelf, the code, the scores.
import { M } from "./engine.ts";
import type { Machine } from "./rule.ts";
import { brokenOf, probe, bootCart, type Cart, type Score } from "./net.ts";
const { boot, PALETTE, W, H, FPS, MAX_FRAMES, byteLen, cartPages } = M;
import { runShared, sealMark, sharedText, askText, type Live } from "./live.ts";
import { makeFace, type Hand } from "./face.ts";
import { net, params } from "./session.ts";
import { copies } from "./versions.ts";
import { wake, beep } from "./sound.ts";
import { LIBRARY } from "./library.gen.ts";

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const esc = (s: string) => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
// On the desk (desk.ts) the console is one window among others: it listens to the keys only while it's
// the window in front, and stands still while it's shut.
const onDesk = !!document.body.dataset.desk;
const inFront = () => !onDesk || document.body.dataset.front === "console";
const isOpen = () => !onDesk || document.body.dataset.console === "open";

// ---- the shelf ----
const libCart = (l: { title: string; code: string }): Cart => ({ id: "lib-" + l.title.toLowerCase().replace(/\W+/g, "-"), title: l.title, parent: null, code: l.code, by: "512", who: "the launch library", height: 0, pending: false, you: false, bytes: byteLen(l.code), pages: 1 + cartPages({ title: l.title, parent: null, code: l.code }).rest.length, ...probe(l.code, "lib"), builtin: true });
const library = LIBRARY.map(libCart);
let onNet: Cart[] = [], scores = new Map<string, Score[]>();
const all = () => [...onNet, ...library];
const byId = (id: string) => all().find(c => c.id === id) ?? null;
async function refresh() {
  onNet = (await net.carts()).sort((a, b) => b.height - a.height);
  scores = await net.scores(new Map(onNet.map(c => [c.id, c])));
  if (!onDesk) $("netdot").classList.toggle("on", net.online());
  if (!onDesk) $("nettext").textContent = net.online() ? `on the network: ${onNet.length} ${onNet.length === 1 ? "cartridge" : "cartridges"}` : net.pretend ? "a stand-in: nothing here is on the network, and the other people are pretend" : "away from the network: what you publish is kept in this browser";
  drawShelf(); drawNow(); drawScores();
}

// ---- the screen ----
const scr = $<HTMLCanvasElement>("screen"), sctx = scr.getContext("2d")!, img = sctx.createImageData(W, H);
const RGB = PALETTE.map(h => [parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16)]);
function paint(ctx: CanvasRenderingContext2D, im: ImageData, screen: Uint8Array) {
  const d = im.data;
  for (let i = 0; i < W * H; i++) { const c = RGB[screen[i]]; d[i * 4] = c[0]; d[i * 4 + 1] = c[1]; d[i * 4 + 2] = c[2]; d[i * 4 + 3] = 255; }
  ctx.putImageData(im, 0, 0);
}

// ---- buttons ----
let pad = 0, latch = 0;   // latch: pressed since the last frame, so a quick tap is never missed
const KEYS: Record<string, number> = { ArrowLeft: 0, ArrowRight: 1, ArrowUp: 2, ArrowDown: 3, KeyZ: 4, KeyC: 4, KeyN: 4, KeyX: 5, KeyV: 5, KeyM: 5 };
const typing = () => { const a = document.activeElement as HTMLElement | null; return !!a && (a.tagName === "TEXTAREA" || a.tagName === "INPUT"); };
addEventListener("keydown", e => {
  if (!inFront()) return;
  if (typing()) { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); runDraft(); } return; }
  if (e.code in KEYS) { pad |= 1 << KEYS[e.code]; latch |= 1 << KEYS[e.code]; e.preventDefault(); wake(); }
  if (e.code === "KeyR") start(cur);
});
addEventListener("keyup", e => { if (e.code in KEYS) pad &= ~(1 << KEYS[e.code]); });
addEventListener("blur", () => pad = 0);
for (const b of Array.from(document.querySelectorAll<HTMLButtonElement>("[data-b]"))) {
  const bit = 1 << Number(b.dataset.b);
  b.addEventListener("pointerdown", e => { e.preventDefault(); wake(); pad |= bit; latch |= bit; b.classList.add("on"); b.setPointerCapture(e.pointerId); });
  const up = () => { pad &= ~bit; b.classList.remove("on"); };
  b.addEventListener("pointerup", up); b.addEventListener("pointercancel", up);
}

// ---- running a cartridge ----
let waiting = true, cur: Cart = library[0], m: Machine | null = null, seed = { block: 0, seed: "512" }, inputs: number[] = [], endedAt = 0, saved = false;
let live: Live | null = null, landTimer: ReturnType<typeof setTimeout> | null = null;
const over = $("over"), line = $<HTMLInputElement>("line");
// a cartridge's plain face, if it says anything in words: under the console, in the page's own lettering
const hand: Hand = { fields: {}, press: "" }, face = makeFace($("face"), hand);
async function start(c: Cart) {
  cur = c; saved = false; inputs = []; endedAt = 0;
  live?.stop(); live = null; if (landTimer) clearTimeout(landTimer);
  $("catch").hidden = true; line.hidden = true; line.value = ""; face.clear(); hand.press = ""; face.draw(null); $("face").hidden = true;
  // a shared program: one world for everyone, worked out here (live.ts)
  if ((c.shared || c.seeing) && !c.broken) {
    live = runShared(c, net, { onChange: drawShared, hand }); m = live.view; waiting = false;
    over.hidden = true; if (live.fault) showFault(live.fault);
    line.hidden = !/\btyped\s*\(/.test(c.code);
    // one that's still landing is tried out here until it's in a block, then it starts for everyone
    if (c.pending) landTimer = setTimeout(async function look() { await refresh(); const n = byId(c.id); if (cur !== c) return; if (n && !n.pending) start(n); else landTimer = setTimeout(look, 20000); }, 20000);
    $("lamp").classList.add("on"); drawNow(); drawScores(); markShelf();
    return;
  }
  seed = await net.seedNow();
  try {
    m = bootCart(c, seed.seed); waiting = true;
    m.step(0); inputs.push(0);   // its first frame, to show while it waits (and recorded like any other)
    // the first frame is drawn, then it waits for a button
    over.hidden = false; over.className = "overlay ready"; over.innerHTML = `<div><div class="big">${esc(c.title.toUpperCase())}</div><div style="opacity:.75;font-size:12px;margin-top:6px">PRESS A TO START</div></div>`;
  } catch (e) { m = null; showFault((e as Error).message); }
  $("lamp").classList.add("on");
  drawNow(); drawScores(); markShelf();
}
function showFault(msg: string) { over.hidden = false; over.className = "overlay fault"; over.textContent = `The cartridge stopped.\n\n${msg}`; over.style.whiteSpace = "pre-wrap"; }
function frame() {
  if (live) {
    const b = pad | latch; latch = 0;
    live.typed = line.value.toUpperCase();
    live.frame(b); m = live.view;
    if (m) { for (const s of m.sounds) beep(s.note, s.len, s.wave); if (m.spoke) { face.draw(m); $("face").hidden = false; } }
    if (live.fault && over.hidden) showFault(live.fault);
    // while it's catching up with the network, you watch it happen
    const st = live.status, c = $("catch"), far = st.loaded && st.behind > 0 && st.span > 40;
    if (far) { (c.firstElementChild as HTMLElement).style.width = `${(1 - st.behind / st.span) * 100}%`; c.lastElementChild!.textContent = `BLOCK ${(st.height - st.birth).toLocaleString("en")} OF ${(st.tip - st.birth).toLocaleString("en")}`; }
    if (c.hidden === far) { c.hidden = !far; drawShared(); }
    return;
  }
  if (!m) return;
  if (m.ended || m.fault) {
    if (!endedAt) {
      endedAt = performance.now();
      if (m.fault) showFault(m.fault);
      else { over.hidden = false; over.className = "overlay"; over.innerHTML = `<div><div>GAME OVER</div><div class="big">${esc(String(m.score))}</div><div style="opacity:.7;font-size:12px">A TO PLAY AGAIN</div></div>`; }
      drawNow();
    }
    if (performance.now() - endedAt > 600 && (pad | latch) & 16) { pad &= ~16; latch = 0; start(cur); }
    latch = 0; return;
  }
  if (m.frame >= MAX_FRAMES) return;
  if (waiting) { if (!((pad | latch) & 63)) return; waiting = false; over.hidden = true; }
  const b = pad | latch; latch = 0;
  m.at.fields = hand.fields; m.at.press = hand.press; hand.press = "";
  inputs.push(b); m.step(b);
  if (m.spoke) { face.draw(m); $("face").hidden = false; }
  for (const s of m.sounds) beep(s.note, s.len, s.wave);
}

// ---- the panel under the console ----
function drawNow() {
  $("nowTitle").textContent = cur.title;
  const parent = cur.parent ? byId(cur.parent) : null;
  const tag = (cur.shared ? `<span class="chip shared">SHARED</span>` : "") + (cur.builtin ? `<span class="chip built">LAUNCH LIBRARY</span>` : cur.id === "draft" ? `<span class="chip built">DRAFT</span>` : cur.you ? `<span class="chip you">YOURS</span>` : `<span class="chip">ON THE NETWORK</span>`);
  $("nowMeta").innerHTML = `${tag}${cur.id === "draft" ? "your code, not published" : `by ${esc(cur.who)}`}, ${cur.bytes} bytes${cur.pages > 1 ? ` on ${cur.pages} pages` : ""}${parent ? `, a remix of <a data-go="${esc(parent.id)}">${esc(parent.title)}</a>` : ""}${cur.built.some(b => !b.see) ? `, built from ${cur.built.filter(b => !b.see).map(b => `<a data-go="${esc(b.id)}">${esc(b.title)}</a>`).join(" and ")}` : ""}${cur.built.some(b => b.see) ? `, sees ${cur.built.filter(b => b.see).map(b => `<a data-go="${esc(b.id)}">${esc(b.title)}</a>`).join(" and ")}` : ""}${cur.pending ? ", landing…" : ""}`;
  const canKeep = !!m && m.ended && !m.fault && m.score > 0 && !saved;
  $("saveScore").hidden = !(canKeep && !cur.builtin && cur.id !== "draft");
  $("putOn").hidden = !cur.builtin || onNet.some(c => c.code === cur.code);
  if (m?.ended && cur.builtin && m.score > 0) $("nowStatus").textContent = "Scores count on cartridges that are on the network. Put this one on, and its scores can be kept.";
  else if (!saved) $("nowStatus").textContent = "";
  drawShared();
}
// ---- a shared program's own lines: where it has got to, its seal, and what it asks to send ----
const sealCv = $<HTMLCanvasElement>("seal"), sealCtx = sealCv.getContext("2d")!;
let sealShown = "";
const num = (n: number) => n.toLocaleString("en");
function drawShared() {
  const box = $("sharedBox"); box.hidden = !live; $("sendbar").hidden = !live?.ask;
  if (!live) return;
  const st = live.status, t = sharedText(live);
  $("sharedText").textContent = t;
  if (st.seal !== sealShown) {
    sealShown = st.seal; const k = sealMark(st.seal);
    sealCtx.clearRect(0, 0, 5, 5); sealCtx.fillStyle = PALETTE[k.colour]; k.cells.forEach((on, i) => { if (on) sealCtx.fillRect(i % 5, Math.floor(i / 5), 1, 1); });
    $("sealWord").textContent = st.seal ? k.word : ""; (sealCv.parentElement as HTMLElement).hidden = !st.seal;
  }
  if (live.ask) {
    const a = askText(live);
    $("sendWhat").textContent = a.what; $("sendGo").textContent = a.go; $("sendCost").textContent = a.cost;
    $<HTMLButtonElement>("sendGo").disabled = live.askBad || live.sending;
  }
}
$("sendGo").addEventListener("click", async () => { if (!live) return; const l = live; if (await l.send(say("nowStatus")) && live === l) { line.value = ""; face.clear(); } });
$("sendNo").addEventListener("click", () => live?.drop());
line.addEventListener("keydown", e => { if (e.key === "Enter") { e.preventDefault(); latch |= 16; wake(); } });
document.addEventListener("click", e => { const a = (e.target as HTMLElement).closest("[data-go]") as HTMLElement | null; if (a) { const c = byId(a.dataset.go!); if (c) start(c); } });
$("restart").addEventListener("click", () => { wake(); start(cur); });
$("viewcode").addEventListener("click", () => { openEditor(cur, false); });
$("fork").addEventListener("click", () => { openEditor(cur, true); });
const say = (el: string) => (s: string, done?: boolean) => { $(el).textContent = s; $(el).className = "status" + (done ? " ok" : ""); };
$("saveScore").addEventListener("click", async () => {
  if (!m) return; const btn = $<HTMLButtonElement>("saveScore"); btn.disabled = true;
  const id = await net.saveScore({ cart: cur.id, seedBlock: seed.block, frames: m.frame, score: m.score, inputs: inputs.slice(0, m.frame) }, say("nowStatus"));
  btn.disabled = false; if (id) { saved = true; drawNow(); refresh(); }
});
$("putOn").addEventListener("click", async () => {
  const btn = $<HTMLButtonElement>("putOn"); btn.disabled = true;
  const id = await net.publish({ title: cur.title, parent: null, code: cur.code }, say("nowStatus"));
  btn.disabled = false; if (id) { await refresh(); const c = byId(id); if (c) start(c); }
});

// ---- the shelf, with every cartridge running in its own little screen ----
type Thumb = { c: Cart; cv: HTMLCanvasElement; ctx: CanvasRenderingContext2D; im: ImageData; m: Machine | null; rest: number; seen: boolean; live?: Live };
const LIVE_THUMBS = 10;                     // so many shared programs on the shelf are the real thing, running
const thumbs: Thumb[] = [];
const io = new IntersectionObserver(es => { for (const e of es) { const t = thumbs.find(x => x.cv === e.target); if (t) t.seen = e.isIntersecting; } });
function card(c: Cart) {
  const el = document.createElement("button"); el.className = "cart"; el.dataset.id = c.id;
  const cv = document.createElement("canvas"); cv.width = W; cv.height = H; el.appendChild(cv);
  const best = scores.get(c.id)?.[0];
  el.insertAdjacentHTML("beforeend", `${c.builtin ? (c.shared ? `<span class="tag net">SHARED</span>` : "") : `<span class="tag ${c.you ? "you" : "net"}">${c.pending ? "LANDING" : c.shared ? "SHARED" : c.you ? "YOURS" : "ON NET"}</span>`}<div class="t">${esc(c.title)}</div><div class="m"><span>${esc(c.builtin ? `${c.bytes} bytes` : c.who)}</span><span>${best ? `★ ${best.score}` : c.builtin ? "" : `${c.bytes} b`}</span></div>`);
  el.addEventListener("click", () => { wake(); start(c); scrollToConsole(); });
  const ctx = cv.getContext("2d")!, t: Thumb = { c, cv, ctx, im: ctx.createImageData(W, H), m: null, rest: 0, seen: false };
  thumbs.push(t); io.observe(cv);
  return el;
}
function drawShelf() {
  for (const t of thumbs) { io.unobserve(t.cv); t.live?.stop(); } thumbs.length = 0;
  const netShelf = $("netShelf"), builtShelf = $("builtShelf");
  netShelf.innerHTML = ""; builtShelf.innerHTML = "";
  // (the search goes through every cartridge's title, writer and code: they're all here, in this browser)
  const want = $<HTMLInputElement>("find").value.trim().toLowerCase(), has = (c: Cart) => !want || c.title.toLowerCase().includes(want) || c.who.toLowerCase().includes(want) || c.code.toLowerCase().includes(want);
  // (a program posted twice is on the shelf once: the first of them)
  const dup = copies(onNet.filter(c => !c.broken && !c.shared)), one = onNet.filter(c => !c.broken && !dup.of(c)), found = one.filter(has);
  $("found").textContent = want ? `${found.length} of ${one.length} on the network have "${want}" in their title, writer or code` : "";
  for (const c of found) netShelf.appendChild(card(c));
  const blank = document.createElement("button"); blank.className = "cart newcart"; blank.textContent = "+ WRITE ONE"; blank.addEventListener("click", () => openEditor(null, false, true)); netShelf.appendChild(blank);
  if (!onNet.length) netShelf.insertAdjacentHTML("afterbegin", `<div class="empty" style="grid-column:1/-1">${net.online() ? "Nothing on the network yet. Put one of the launch library's cartridges on, or write your own." : "Away from the network, cartridges you publish are kept in this browser."}</div>`);
  for (const c of library.filter(c => !onNet.some(n => n.code === c.code) && has(c))) builtShelf.appendChild(card(c));
  markShelf();
}
$("find").addEventListener("input", drawShelf);
function markShelf() { for (const el of Array.from(document.querySelectorAll<HTMLElement>(".cart[data-id]"))) el.classList.toggle("sel", el.dataset.id === cur.id); }
// a thumbnail plays itself: a hand on the buttons, now and then
function thumbStep(t: Thumb) {
  // a shared program on the shelf is the world itself, as it stands
  if ((t.c.shared || t.c.seeing) && !t.c.broken && (t.live || thumbs.filter(x => x.live).length < LIVE_THUMBS)) { t.live ??= runShared(t.c, net, { quiet: true }); t.live.frame(0, 2); t.m = t.live.view; return; }
  if (!t.m || t.m.ended || t.m.fault) { if (t.rest-- > 0) return; try { t.m = bootCart(t.c, "shelf"); } catch { t.m = null; t.rest = 1e9; return; } t.rest = 40; }
  const f = t.m.frame, b = (f % 47 < 6 ? 16 : 0) | (f % 90 < 30 ? 1 : f % 90 < 60 ? 2 : 0) | (f % 70 < 8 ? 4 : 0);
  t.m.step(b);
}
const scrollToConsole = () => { if (onDesk || innerWidth < 980) scr.scrollIntoView({ behavior: "smooth", block: "center" }); };

// ---- the code ----
let forkOf: string | null = null;
// (`writing`: opened to write something, not to read what's there: a newcomer's free start is looked for now)
function openEditor(c: Cart | null, fork: boolean, writing = fork) {
  if (writing) net.welcome();
  showTab("code");
  if (!c) { $<HTMLInputElement>("title").value = ""; $<HTMLTextAreaElement>("code").value = `// a dot you can steer\nx=64 y=64\nf(){\ncls(1)\nif(btn(0))x-=2\nif(btn(1))x+=2\nif(btn(2))y-=2\nif(btn(3))y+=2\ncirc(x,y,4,10)\ntext("HELLO, NETWORK",8,8,7)\n}\n`; forkOf = null; }
  else { $<HTMLInputElement>("title").value = fork ? `${c.title} remix`.slice(0, 24) : c.title; $<HTMLTextAreaElement>("code").value = c.code; forkOf = fork && !c.builtin ? c.id : c.parent; }
  $("from").innerHTML = forkOf ? `a remix of ${esc(byId(forkOf)?.title ?? "another cartridge")}: publishing remembers where it came from` : c && fork ? `from the launch library` : "";
  // one that's on the network can be built on: the line that brings it into another cartridge
  // (under a letter from its title, but not f, m, b or t: those mean something already)
  const on = c && !c.builtin && !c.pending && c.id.startsWith("0x") ? c : null;
  $("useBox").hidden = !on;
  if (on) { const name = [...on.title.toLowerCase()].find(ch => /[a-z]/.test(ch) && !"fmbt".includes(ch)) ?? "a"; $("useLine").textContent = `use ${name}="${on.id.slice(2, 14)}"`; $("useWhat").textContent = `Put this line in another cartridge and everything in ${on.title} is there as ${name}.name:`; }
  measure();
}
$("useCopy").addEventListener("click", async () => {
  const t = $("useLine").textContent ?? "";
  try { await navigator.clipboard.writeText(t); $("useCopy").textContent = "Copied"; } catch { const r = document.createRange(); r.selectNodeContents($("useLine")); getSelection()?.removeAllRanges(); getSelection()?.addRange(r); }
  setTimeout(() => { $("useCopy").textContent = "Copy"; }, 1500);
});
function measure() {
  const code = $<HTMLTextAreaElement>("code").value, title = $<HTMLInputElement>("title").value || "untitled";
  const p = cartPages({ title, parent: forkOf, code }), pages = 1 + p.rest.length, b = byteLen(code);
  $("cost").textContent = pages === 1 ? "one post to publish" : `${pages} posts to publish`;
  const room = 512 - byteLen(`5c1|${title}|${forkOf ?? "-"}|1|`);
  const meter = $("meter"); meter.classList.toggle("over", pages > 1); (meter.firstElementChild as HTMLElement).style.width = `${Math.min(100, b / room * 100)}%`;
  $("bytes").textContent = `${b} bytes: ${pages === 1 ? `fits one record, with ${room - b} to spare` : `${pages} pages`}`;
  const err = brokenOf(code, "draft"); $("err").textContent = err ?? "";
  $<HTMLButtonElement>("publish").disabled = !!err || !code.trim() || pages > 8;
}
$("code").addEventListener("input", () => { net.welcome(); measure(); }); $("title").addEventListener("input", () => { net.welcome(); measure(); });
$("code").addEventListener("keydown", e => { if (e.key === "Tab") { e.preventDefault(); const ta = e.target as HTMLTextAreaElement, s = ta.selectionStart; ta.setRangeText("  ", s, ta.selectionEnd, "end"); measure(); } });
function runDraft() {
  const code = $<HTMLTextAreaElement>("code").value, title = $<HTMLInputElement>("title").value || "draft";
  wake(); start({ id: "draft", title, parent: forkOf, code, by: "you", who: "you", height: 0, pending: false, you: true, bytes: byteLen(code), pages: 1 + cartPages({ title, parent: forkOf, code }).rest.length, ...probe(code, "draft") });
  scrollToConsole();
}
$("run").addEventListener("click", runDraft);
$("publish").addEventListener("click", async () => {
  const code = $<HTMLTextAreaElement>("code").value, title = $<HTMLInputElement>("title").value || "untitled";
  const btn = $<HTMLButtonElement>("publish"); btn.disabled = true;
  const id = await net.publish({ title, parent: forkOf, code }, say("pubStatus"));
  btn.disabled = false;
  if (id) { await refresh(); const c = byId(id); if (c) start(c); }
});

// ---- scores and the family tree ----
function drawScores() {
  $("scoresFor").textContent = `SCORES: ${cur.title.toUpperCase()}`;
  const list = scores.get(cur.id) ?? [];
  $("board").innerHTML = cur.shared ? `<div class="empty">A shared program keeps no scores: there's nothing to win. Everyone who opens it sees the same thing, and anyone can change it.</div>` : cur.seeing ? `<div class="empty">A cartridge that shows other programs as they stand keeps no scores.</div>` : cur.builtin ? `<div class="empty">This cartridge is in the launch library, not on the network yet, so its scores can't be kept. Put it on the network from the panel under the console.</div>`
    : cur.id === "draft" ? `<div class="empty">A draft has no scores: publish it first.</div>`
    : list.length ? list.slice(0, 25).map((s, i) => `<div class="e${s.you ? " you" : ""}"><span>${i + 1}</span><span>${esc(s.who)}${s.you ? " (you)" : ""}${s.pending ? ", landing…" : ""}</span><b>${s.score}</b></div>`).join("")
    : `<div class="empty">No scores yet. Every one that shows up here has been played again in your browser, button for button.</div>`;
  const chain: Cart[] = []; let p = cur.parent ? byId(cur.parent) : null; while (p && chain.length < 12) { chain.unshift(p); p = p.parent ? byId(p.parent) : null; }
  const kids = onNet.filter(c => c.parent === cur.id), users = onNet.filter(c => c.built.some(b => b.id === cur.id));
  $("tree").innerHTML = (chain.length ? chain.map(c => `<a data-go="${esc(c.id)}">${esc(c.title)}</a> → `).join("") : "") + `<b>${esc(cur.title)}</b>` + (kids.length ? `<div style="margin-top:8px">remixed into: ${kids.map(c => `<a data-go="${esc(c.id)}">${esc(c.title)}</a> by ${esc(c.who)}`).join(", ")}</div>` : `<div class="empty">No remixes yet. Fork it from the panel under the console.</div>`)
    + (cur.built.some(b => !b.see) ? `<div style="margin-top:8px">built from: ${cur.built.filter(b => !b.see).map(b => `<a data-go="${esc(b.id)}">${esc(b.title)}</a>`).join(", ")}</div>` : "")
    + (cur.built.some(b => b.see) ? `<div style="margin-top:8px">sees: ${cur.built.filter(b => b.see).map(b => `<a data-go="${esc(b.id)}">${esc(b.title)}</a>`).join(", ")}</div>` : "")
    + (users.some(c => c.built.some(b => b.id === cur.id && !b.see)) ? `<div style="margin-top:8px">built on by: ${users.filter(c => c.built.some(b => b.id === cur.id && !b.see)).map(c => `<a data-go="${esc(c.id)}">${esc(c.title)}</a> by ${esc(c.who)}`).join(", ")}</div>` : "")
    + (users.some(c => c.built.some(b => b.id === cur.id && b.see)) ? `<div style="margin-top:8px">seen by: ${users.filter(c => c.built.some(b => b.id === cur.id && b.see)).map(c => `<a data-go="${esc(c.id)}">${esc(c.title)}</a> by ${esc(c.who)}`).join(", ")}</div>` : "");
}

// ---- tabs ----
function showTab(name: string) { for (const b of Array.from(document.querySelectorAll<HTMLElement>(".tabs button"))) b.classList.toggle("on", b.dataset.tab === name); for (const p of ["shelf", "code", "scores", "how"]) $(`pane-${p}`).classList.toggle("hide", p !== name); }
for (const b of Array.from(document.querySelectorAll<HTMLElement>(".tabs button"))) b.addEventListener("click", () => showTab(b.dataset.tab!));
$("pal").innerHTML = PALETTE.map((c, i) => `<span style="background:${c}">${i}</span>`).join("");

// ---- the clock: 30 frames a second, whatever the screen's rate ----
let last = performance.now(), acc = 0, tick = 0;
function loop(now: number) {
  acc += Math.min(0.2, (now - last) / 1000); last = now;
  if (!isOpen()) { acc = 0; requestAnimationFrame(loop); return; }
  while (acc >= 1 / FPS) { acc -= 1 / FPS; frame(); tick++; if (tick % 2 === 0) for (const t of thumbs) if (t.seen) thumbStep(t); }
  if (m) paint(sctx, img, m.screen);
  if (tick % 2 === 0) for (const t of thumbs) if (t.seen && t.m) paint(t.ctx, t.im, t.m.screen);
  requestAnimationFrame(loop);
}
await refresh();
openEditor(null, false); showTab("shelf");
// it opens on the first of the launch library: the one on the network (the oldest copy of it), if there is one.
// (On the desk the shared programs have windows of their own, so the console opens on a game.)
await start(onDesk ? library.find(c => !c.shared) ?? library[0] : onNet.filter(c => c.code === library[0].code && !c.pending).sort((a, b) => a.height - b.height)[0] ?? library[0]);
requestAnimationFrame(loop);
// what the desk asks of the console: show a cartridge's code, play one, or start a new one
export const consoleDoes = {
  code: (c: Cart, fork: boolean) => { openEditor(byId(c.id) ?? c, fork); },
  fresh: () => { openEditor(null, false, true); $<HTMLTextAreaElement>("code").value = `// a number everyone shares\nn=0\nm(){n+=1}\nf(){cls(1)text(n,60,60,7)\nif(btnp(4))send()}\n`; measure(); },
  play: (c: Cart) => { showTab("shelf"); wake(); start(byId(c.id) ?? c); scrollToConsole(); },
  write: (code: string) => { openEditor(null, false, true); $<HTMLTextAreaElement>("code").value = code; measure(); },
  refresh,
};
if (params.has("debug") || net.pretend) (window as any).five = { get m() { return m; }, get live() { return live; }, start, library, all, get pad() { return pad; }, set pad(v: number) { pad = v; }, tap: (b: number) => { latch |= 1 << b; } };
