// 512: the desk. A computer everyone shares, shown as one. Every icon in the left-hand column is a
// program in the network's memory; a window is that program worked out on this machine. The console
// (page.ts) is one of its windows: games are played there, and programs are written there.
import { net } from "./session.ts";
import { runShared, sealMark, sharedText, askText, type Live } from "./live.ts";
import { M } from "./engine.ts";
import { probe, type Cart } from "./net.ts";
const { PALETTE, W, H, FPS, byteLen, cartPages } = M;
import { wake, beep } from "./sound.ts";
import { LIBRARY } from "./library.gen.ts";
import { makeAll } from "./all.ts";
import { makeFace, type Hand } from "./face.ts";

document.body.dataset.desk = "1";            // (the console, when it's opened, looks for this)
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const esc = (s: string) => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const num = (n: number) => n.toLocaleString("en");
const get = (k: string) => { try { return localStorage.getItem(k); } catch { return null; } };
const set = (k: string, v: string) => { try { localStorage.setItem(k, v); } catch {} };
const narrow = () => innerWidth <= 720;

// ---- a program's screen, drawn at a whole number of the display's dots so every dot is square ----
const RGB = PALETTE.map(h => [parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16)]);
type Pic = { cv: HTMLCanvasElement; ctx: CanvasRenderingContext2D; off: HTMLCanvasElement; octx: CanvasRenderingContext2D; im: ImageData; k: number };
function picOf(cv: HTMLCanvasElement): Pic {
  const off = document.createElement("canvas"); off.width = W; off.height = H; const octx = off.getContext("2d")!;
  return { cv, ctx: cv.getContext("2d")!, off, octx, im: octx.createImageData(W, H), k: 0 };
}
function fit(p: Pic) {
  const k = Math.max(1, Math.min(12, Math.round(p.cv.clientWidth * (devicePixelRatio || 1) / W)));
  if (k !== p.k) { p.k = k; p.cv.width = W * k; p.cv.height = H * k; }
}
function paint(p: Pic, screen: Uint8Array) {
  const d = p.im.data;
  for (let i = 0; i < W * H; i++) { const c = RGB[screen[i]]; d[i * 4] = c[0]; d[i * 4 + 1] = c[1]; d[i * 4 + 2] = c[2]; d[i * 4 + 3] = 255; }
  p.octx.putImageData(p.im, 0, 0);
  if (!p.k) fit(p);
  p.ctx.imageSmoothingEnabled = false; p.ctx.drawImage(p.off, 0, 0, p.cv.width, p.cv.height);
}

// ---- what's on the network ----
const libCart = (l: { title: string; code: string }): Cart => ({ id: "lib-" + l.title.toLowerCase().replace(/\W+/g, "-"), title: l.title, parent: null, code: l.code, by: "512", who: "the launch library", height: 0, pending: false, you: false, bytes: byteLen(l.code), pages: 1 + cartPages({ title: l.title, parent: null, code: l.code }).rest.length, ...probe(l.code, "lib"), builtin: true });
const libraryAll = LIBRARY.map(libCart), library = libraryAll.filter(c => c.shared);
let onNet: Cart[] = [];
// the copy of a program that everyone means: the first one on the network with exactly that code
const first = (l: Cart) => onNet.filter(c => c.code === l.code && !c.pending && !c.broken).sort((a, b) => a.height - b.height)[0] ?? l;
const onDesk = () => library.map(first);
const others = () => { const here = new Set(onDesk().map(c => c.id)); return onNet.filter(c => (c.shared || c.seeing) && !c.broken && !c.pending && !here.has(c.id)).sort((a, b) => b.height - a.height); };

// ---- programs, running: each for as long as its window is open ----
const runs = new Map<string, Live>(), changed = new Set<string>();

// ---- windows ----
type Win = { id: string; el: HTMLElement; cart?: Cart; pad: number; latch: number; pic?: Pic; line?: HTMLInputElement; draw?: () => void; look?: () => void; shut?: () => void; keep?: boolean };
const wins: Win[] = [], desk = $("desk"); let z = 10, opened = 0;
function front(w: Win | null) {
  for (const x of wins) x.el.classList.toggle("front", x === w);
  if (w) w.el.style.zIndex = String(++z);
  document.body.dataset.front = w?.id ?? "";
}
function place(el: HTMLElement, x: number, y: number) {
  const r = desk.getBoundingClientRect();
  el.style.left = `${Math.round(Math.max(86 - el.offsetWidth, Math.min(r.width - 80, x)))}px`; el.style.top = `${Math.round(Math.max(6, Math.min(r.height - 44, y)))}px`;
}
// where a new window goes: clear of the icons, each a little further along than the last
function spot(el: HTMLElement) {
  if (!wins.some(w => w.el !== el)) opened = 0;
  const r = desk.getBoundingClientRect(), clear = $("iconsLeft").getBoundingClientRect().right - r.left + 28, k = opened++ % 5;
  place(el, Math.max(8, Math.min(r.width - el.offsetWidth - 16, clear + k * 36)), 16 + k * 28);
}
function wire(w: Win) {
  const bar = w.el.querySelector<HTMLElement>(".bar")!;
  w.el.addEventListener("pointerdown", () => { if (wins.includes(w)) front(w); }, true);
  w.el.querySelector(".x")!.addEventListener("click", e => { e.stopPropagation(); shut(w); });
  let from: { x: number; y: number; l: number; t: number } | null = null;
  bar.addEventListener("pointerdown", e => { if (narrow() || (e.target as HTMLElement).closest(".x")) return; from = { x: e.clientX, y: e.clientY, l: w.el.offsetLeft, t: w.el.offsetTop }; try { bar.setPointerCapture(e.pointerId); } catch {} });
  bar.addEventListener("pointermove", e => { if (from) place(w.el, from.l + e.clientX - from.x, from.t + e.clientY - from.y); });
  const up = () => { from = null; }; bar.addEventListener("pointerup", up); bar.addEventListener("pointercancel", up);
}
function openWin(id: string, title: string, body: HTMLElement, o: Partial<Win> = {}, cls = ""): Win {
  const had = wins.find(w => w.id === id); if (had) { front(had); return had; }
  const el = document.createElement("section"); el.className = "win" + (cls ? " " + cls : "");
  el.innerHTML = `<div class="bar"><span class="t">${esc(title)}</span><button class="x" aria-label="close">×</button></div>`;
  const b = document.createElement("div"); b.className = "body"; b.appendChild(body); el.appendChild(b); desk.appendChild(el);
  const w: Win = { id, el, pad: 0, latch: 0, ...o }; wins.push(w); wire(w);
  spot(el); front(w); return w;
}
function shut(w: Win) {
  const i = wins.indexOf(w); if (i < 0) return; wins.splice(i, 1);
  if (w.keep) w.el.hidden = true; else w.el.remove();
  w.shut?.();
  front([...wins].sort((a, b) => Number(b.el.style.zIndex) - Number(a.el.style.zIndex))[0] ?? null);
}

// ---- the console, in its window ----
const consoleWin: Win = { id: "console", el: $("win-console"), pad: 0, latch: 0, keep: true, shut: () => { document.body.dataset.console = ""; } };
wire(consoleWin);
let consoleMod: Promise<typeof import("./page.ts")> | null = null;
function openConsole() {
  consoleMod ??= import("./page.ts");
  if (!wins.includes(consoleWin)) { wins.push(consoleWin); consoleWin.el.hidden = false; document.body.dataset.console = "open"; spot(consoleWin.el); consoleWin.el.style.top = "10px"; }
  front(consoleWin);
  return consoleMod;
}

// ---- a program's window ----
function openProgram(c: Cart, at?: { x: number; y: number }) {
  const had = wins.find(w => w.cart?.id === c.id); if (had) { front(had); return had; }
  const hand: Hand = { fields: {}, press: "" };
  const live = runShared(c, net, { onChange: () => changed.add(c.id), hand }); runs.set(c.id, live);
  const body = document.createElement("div"); body.className = "prog";
  body.innerHTML = `<div class="scr"><canvas width="${W}" height="${H}"></canvas><div class="catch" hidden><i></i><span></span></div></div>
    <div class="face" hidden></div>
    <input class="typeline" maxlength="31" placeholder="type a line, then Enter" spellcheck="false" autocomplete="off" autocapitalize="off"${/\btyped\s*\(/.test(c.code) ? "" : " hidden"}>
    <div class="keys">Arrows move, Z is A, X is B.</div>
    <div class="minipad"><div class="mp-arrows"><button data-b="0" aria-label="left">◀</button><button data-b="2" aria-label="up">▲</button><button data-b="3" aria-label="down">▼</button><button data-b="1" aria-label="right">▶</button></div><div class="mp-ab"><button data-b="5" aria-label="B">B</button><button data-b="4" aria-label="A">A</button></div></div>
    <div class="sendbar" hidden><div class="what"></div><div class="acts"><button class="btn teal go">Send</button><button class="btn ghost no">Not now</button></div><div class="cost"></div></div>
    <div class="status"></div>
    <div class="sharedbox"><div class="sealbox" title="Its seal: the same on every machine that has worked it out this far"><canvas width="5" height="5"></canvas><span></span></div><div class="txt"></div></div>
    <div class="acts"><button class="btn ghost code">Code</button><button class="btn teal puton"${c.builtin && !onNet.some(n => n.code === c.code) ? "" : " hidden"}>Put it on the network</button></div>`;
  const q = <T extends HTMLElement = HTMLElement>(s: string) => body.querySelector(s) as T;
  const sealCtx = q<HTMLCanvasElement>(".sealbox canvas").getContext("2d")!, line = q<HTMLInputElement>(".typeline"), status = q(".status");
  const say = (s: string, done?: boolean) => { status.textContent = s; status.className = "status" + (done ? " ok" : ""); };
  let sealShown = "?", faceShown = "";
  const face = makeFace(q(".face"), hand);
  const w = openWin("p-" + c.id, c.title, body, {
    // its plain face, if it says anything in words; and with no picture drawn, no screen and no buttons
    look: () => {
      const v = live.view; if (!v || !v.spoke) return;
      face.draw(v);
      const now = `${v.drawn}`; if (now !== faceShown) { faceShown = now; q(".face").hidden = false; body.classList.toggle("words", !v.drawn); }
    },
    cart: c, pic: picOf(q<HTMLCanvasElement>(".scr canvas")), line,
    shut: () => { live.stop(); runs.delete(c.id); },
    draw: () => {
      const st = live.status, bar = q(".catch"), far = st.loaded && st.behind > 0 && st.span > 40;
      if (far) { (bar.firstElementChild as HTMLElement).style.width = `${(1 - st.behind / st.span) * 100}%`; bar.lastElementChild!.textContent = `BLOCK ${num(st.height - st.birth)} OF ${num(st.tip - st.birth)}`; }
      bar.hidden = !far;
      q(".txt").textContent = sharedText(live);
      if (st.seal !== sealShown) { sealShown = st.seal; const k = sealMark(st.seal); sealCtx.clearRect(0, 0, 5, 5); sealCtx.fillStyle = PALETTE[k.colour]; k.cells.forEach((on, i) => { if (on) sealCtx.fillRect(i % 5, Math.floor(i / 5), 1, 1); }); q(".sealbox span").textContent = st.seal ? k.word : ""; q(".sealbox").hidden = !st.seal; }
      q(".sendbar").hidden = !live.ask;
      if (live.ask) { const a = askText(live); q(".what").textContent = a.what; q(".go").textContent = a.go; q(".cost").textContent = a.cost; q<HTMLButtonElement>(".go").disabled = live.askBad || live.sending; }
      if (live.fault) say(live.fault);
    },
  });
  if (at && !narrow()) place(w.el, at.x, at.y);
  for (const b of Array.from(body.querySelectorAll<HTMLButtonElement>("[data-b]"))) {
    const bit = 1 << Number(b.dataset.b);
    b.addEventListener("pointerdown", e => { e.preventDefault(); wake(); w.pad |= bit; w.latch |= bit; b.classList.add("on"); b.setPointerCapture(e.pointerId); });
    const up = () => { w.pad &= ~bit; b.classList.remove("on"); }; b.addEventListener("pointerup", up); b.addEventListener("pointercancel", up);
  }
  line.addEventListener("keydown", e => { if (e.key === "Enter") { e.preventDefault(); w.latch |= 16; wake(); } });
  q(".go").addEventListener("click", async () => { if (await live.send(say)) { line.value = ""; face.clear(); } });
  q(".no").addEventListener("click", () => live.drop());
  q(".code").addEventListener("click", () => openAll(c.id));
  q(".puton").addEventListener("click", async e => {
    const b = e.currentTarget as HTMLButtonElement; b.disabled = true;
    const id = await net.publish({ title: c.title, parent: null, code: c.code }, say);
    b.disabled = false; if (id) { b.hidden = true; refresh(); }
  });
  w.draw!();
  return w;
}

// ---- icons: all on one grid, sixteen dots square (a letter for each of the machine's colours, "." for nothing) ----
const GLYPHS: Record<string, string[]> = {
  // programs: bright on a dark tile
  garden: ["................", "................", "......888.......", ".....88888......", ".....88a88......", ".....88888......", "......888.......", ".......b........", "...bb..b........", "...bbb.b..bb....", "....bbbb.bbb....", "......bbbbb.....", ".......b........", ".......b........", "....3333333.....", "................"],
  wall: ["................", "................", "................", "..777777777777..", "..7cccccccccc7..", "..7ccccccaacc7..", "..7ccccccaacc7..", "..7cccccccccc7..", "..7ccbbcccccc7..", "..7cbbbbccbbc7..", "..7bbbbbbbbbb7..", "..7bbbbbbbbbb7..", "..777777777777..", "................", "................", "................"],
  pet: ["................", "................", "..bb........bb..", "..bbb......bbb..", "..bbbbbbbbbbbb..", "..bbbbbbbbbbbb..", "..bb00bbbb00bb..", "..bb00bbbb00bb..", "..bbbbbbbbbbbb..", "..bbb0bbbb0bbb..", "..bbbb0000bbbb..", "...bbbbbbbbbb...", "....bbbbbbbb....", "................", "................", "................"],
  notes: ["................", "................", "................", "..aaaaaaaa......", "................", "..cccccccccccc..", "................", "..eeeeee........", "................", "..9999999999....", "................", "..bbbbbbb.......", "................", "................", "................", "................"],
  counter: ["................", "................", "................", "..........aa....", ".........aaa....", "...a....aaaa....", "...a......aa....", ".aaaaa....aa....", "...a......aa....", "...a......aa....", "..........aa....", "........aaaaaa..", "................", "................", "................", "................"],
  "sign-up sheet": ["................", "................", "................", "..bb.77777777...", "..bb.77777777...", "................", "................", "..bb.777777.....", "..bb.777777.....", "................", "................", "..66.777777777..", "..66.777777777..", "................", "................", "................"],
  "show of hands": ["................", "................", "................", "................", ".......bbb......", ".......bbb......", ".......bbb......", ".......bbb......", "..888..bbb......", "..888..bbb......", "..888..bbb..666.", "..888..bbb..666.", "..888..bbb..666.", "................", "................", "................"],
  // a program whose face is a page of words, and has no drawn icon of its own
  paper: ["................", "................", "..777777777777..", "..777777777777..", "..771111117777..", "..777777777777..", "..771111111177..", "..777777777777..", "..771111111177..", "..777777777777..", "..771111177777..", "..777777777777..", "..777777777777..", "..777777777777..", "................", "................"],
  program: ["................", "................", "................", ".....cc.........", ".....cccc.......", ".....cccccc.....", ".....cccccccc...", ".....cccccccc...", ".....cccccc.....", ".....cccc.......", ".....cc.........", "................", "................", "................", "................", "................"],
  // things
  folder: ["................", "................", "..99999.........", ".9aaaaa9999999..", ".9aaaaaaaaaaaa9.", ".99999999999999.", ".9aaaaaaaaaaaa9.", ".9aaaaaaaaaaaa9.", ".9aaaaaaaaaaaa9.", ".9aaaaaaaaaaaa9.", ".9aaaaaaaaaaaa9.", ".9aaaaaaaaaaaa9.", ".99999999999999.", "................", "................", "................"],
  console: ["................", "...ffffffffff...", "..ffffffffffff..", "..f1111111111f..", "..f1bbbbbbbb1f..", "..f1bbbbbbbb1f..", "..f1bbbbbbbb1f..", "..f1bbbbbbbb1f..", "..f1111111111f..", "..ffffffffffff..", "..ff5ffffff8ff..", "..f555ffff8fff..", "..ff5fffffffff..", "..ffffffffffff..", "...ffffffffff...", "................"],
  fresh: ["................", "...77777777.....", "...777777777....", "...7777777777...", "...7777777777...", "...7777bb7777...", "...7777bb7777...", "...77bbbbbb77...", "...77bbbbbb77...", "...7777bb7777...", "...7777bb7777...", "...7777777777...", "...7777777777...", "...7777777777...", "................", "................"],
  readme: ["................", "...77777777.....", "...777777777....", "...7777777777...", "...7755555577...", "...7777777777...", "...7755555577...", "...7777777777...", "...7755555577...", "...7777777777...", "...7755557777...", "...7777777777...", "...7777777777...", "...7777777777...", "................", "................"],
  computer: ["................", "..666666666666..", "..611111111116..", "..61cccccccc16..", "..61c7cccc7c16..", "..61cccccccc16..", "..61c7cccc7c16..", "..61cc7777cc16..", "..61cccccccc16..", "..611111111116..", "..666666666666..", "......6666......", "......6666......", "....66666666....", "................", "................"],
  all: ["................", "................", ".aaaa...........", ".aaaa...........", ".aaaa66666......", ".aaaa....6......", ".........6.cccc.", ".........66cccc.", ".........6.cccc.", ".bbbb....6.cccc.", ".bbbb66666......", ".bbbb...........", ".bbbb...........", "................", "................", "................"],
  bin: ["................", "......6666......", "...6666666666...", "................", "....66666666....", "....65665665....", "....65665665....", "....65665665....", "....65665665....", "....65665665....", "....65665665....", "....66666666....", ".....666666.....", "................", "................", "................"],
};
function glyph(name: string) {
  const g = GLYPHS[name] ?? GLYPHS.program, cv = document.createElement("canvas"); cv.width = cv.height = 16;
  const ctx = cv.getContext("2d")!;
  g.forEach((row, y) => [...row].forEach((ch, x) => { if (ch !== ".") { ctx.fillStyle = PALETTE[parseInt(ch, 16)]; ctx.fillRect(x, y, 1, 1); } }));
  return cv;
}
const glyphOf = (c: Cart) => { const l = library.find(l => l.code === c.code); return l ? l.title.toLowerCase() : "program"; };
function icon(label: string, pic: string, open: () => void, prog = false) {
  const el = document.createElement("button"); el.className = "icon" + (prog ? " tile" : ""); el.title = label;
  el.appendChild(glyph(pic)); el.insertAdjacentHTML("beforeend", `<span>${esc(label)}</span>`);
  el.addEventListener("click", () => { wake(); open(); });
  return el;
}
let deskKey = "";
function drawIcons() {
  const progs = onDesk(), key = progs.map(c => c.id).join();
  if (key !== deskKey) {
    deskKey = key;
    $("iconsLeft").replaceChildren(...progs.map(c => icon(c.title, glyphOf(c), () => openProgram(c), true)), icon("Programs", "folder", openPrograms));
    const bin = icon("Wastebasket", "bin", openBin); bin.classList.add("last");
    $("iconsRight").replaceChildren(icon("This computer", "computer", openAbout), icon("512", "console", () => { openConsole(); }), icon("All code", "all", () => openAll()), icon("New program", "fresh", openNew), icon("Read me", "readme", openReadme), bin);
    // a program that has landed on the network takes over from the copy that was being tried out
    for (const w of [...wins]) if (w.cart?.builtin) { const now = first(w.cart); if (now !== w.cart) { const at = { x: w.el.offsetLeft, y: w.el.offsetTop }; shut(w); openProgram(now, at); } }
  }
  if (wins.some(w => w.id === "programs")) fillPrograms();
  if (wins.some(w => w.id === "all")) all.refresh();
}

// ---- the windows of words ----
function words(id: string, title: string, html: string, cls = "note") { const d = document.createElement("div"); d.className = cls; d.innerHTML = html; return openWin(id, title, d); }
let tipNow = 0, machineThere: boolean | null = null, machineBusy = false;
function factsHtml() {
  const progs = onNet.filter(c => c.shared && !c.broken).length, carts = onNet.filter(c => !c.broken).length, k = sealMark(net.machine.hash);
  return `<dt>Processor</dt><dd>yours</dd><dt>Memory</dt><dd>shared${net.online() ? `, ${num(tipNow)} blocks so far` : ""}</dd><dt>Machine</dt><dd>${k.word}</dd><dt>Programs</dt><dd>${progs ? `${num(progs)} shared, ${num(carts - progs)} ${carts - progs === 1 ? "game" : "games"}` : "none on the network yet"}</dd><dt>Servers</dt><dd>none</dd><dt>Owner</dt><dd>nobody</dd>`;
}
// the machine: where this page got it, and whether the network's memory has it
function machineHtml() {
  const n = net.machine.pages, what = "Every program here runs on one machine: a small file, known by its fingerprint, which this page checked before running a line of it.";
  const whose = "Nobody can change the machine, not even whoever holds this page: a page that ran programs some other way would show different seals from the rest.";
  if (machineThere) return `<p>${what} It's kept in the network's memory too, as ${n} records. ${whose}</p>`;
  if (!net.online() || machineThere === null) return `<p>${what} ${whose}</p>`;
  return `<p>${what} ${whose}</p><p>It isn't in the network's memory yet: for now it comes with this page.</p>
    <div class="acts"><button class="btn teal putmachine">Put the machine on the network</button></div><p class="status" style="margin-top:8px">It's ${n} records, so ${n} posts, once. Anyone can do it, and if it stops part-way it carries on from there next time.</p>`;
}
function openAbout() {
  const w = words("about", "This computer", `<h3>This computer</h3><dl class="facts"></dl>
    <p>Everyone who opens this is at the same computer. The network is its memory: it keeps each program's code and every message the program has been sent, and it never runs anything.</p>
    <p>The running is done by whoever is looking. Your machine goes through a program's messages in order and arrives at what everyone else's arrives at, so the garden you see is the garden they see.</p>
    <div class="mach" style="margin:10px 0"></div>
    ${net.pretend ? `<p><b>This is a stand-in.</b> There's no network behind it: a block passes every five seconds, and the other people are pretend.</p>` : net.online() ? "" : `<p><b>You're away from the network</b>, so what you see lives in this browser only. Open it through Doorway for the real one.</p>`}`);
  const q = <T extends HTMLElement = HTMLElement>(sel: string) => w.el.querySelector(sel) as T;
  let shown = "";
  w.draw = () => {
    q(".facts").innerHTML = factsHtml();
    const key = `${machineThere}|${net.online()}`; if (machineBusy || key === shown) return; shown = key;
    q(".mach").innerHTML = machineHtml();
    q<HTMLButtonElement>(".putmachine")?.addEventListener("click", async e => {
      const b = e.currentTarget as HTMLButtonElement, st = q(".mach .status"); b.disabled = true; machineBusy = true;
      const done = await net.machine.put((t, ok) => { st.textContent = t; st.className = "status" + (ok ? " ok" : ""); }).catch(() => false);
      machineBusy = false; b.disabled = false; if (done) b.hidden = true;
      lookForMachine();
    });
  };
  w.draw(); lookForMachine();
}
async function lookForMachine() { try { machineThere = (await net.machine.state()).there; } catch {} wins.find(w => w.id === "about")?.draw?.(); }
function openReadme() {
  words("readme", "Read me", `<h3>A computer everyone shares</h3>
    <p>Open anything on the desk. What you see is what everyone sees, and if you change it, it's changed for everyone.</p>
    <p>Nothing runs them for you. Each is a small program kept in the network's memory, and your own machine works it out.</p>`);
}
function openBin() { words("bin", "Wastebasket", `<h3>Empty</h3><p>And it stays empty. Nothing on this computer can be thrown away: what's written to the network's memory is there for as long as the network runs.</p>`); }
async function openNew() { (await openConsole()).consoleDoes.fresh(); }
function fillPrograms() {
  const w = wins.find(w => w.id === "programs"); if (!w) return;
  const box = w.el.querySelector<HTMLElement>(".list")!, list = others(); box.innerHTML = "";
  if (!list.length) { box.innerHTML = `<p>Every shared program anyone publishes turns up here. So far there are only the ones on the desk. To write one, open <b>New program</b>.</p>`; return; }
  for (const c of list.slice(0, 80)) {
    const b = document.createElement("button"); b.appendChild(glyph(glyphOf(c)));
    b.insertAdjacentHTML("beforeend", `<span><b>${esc(c.title)}</b><br><small>by ${esc(c.who)}</small></span><small>${c.bytes} bytes</small>`);
    b.addEventListener("click", () => openProgram(c)); box.appendChild(b);
  }
}
// ---- all code: every program there is, and the lines between them (all.ts) ----
const all = makeAll({
  // what's on the network, then whatever of the launch library isn't there yet
  carts: () => [...onNet.filter(c => !c.broken && !c.pending), ...libraryAll.filter(l => !onNet.some(n => n.code === l.code))],
  online: () => net.online(),
  glyph: c => { const l = library.find(l => l.code === c.code); return l ? glyph(l.title.toLowerCase()) : null; },
  plain: () => glyph("program"),
  paper: () => glyph("paper"),
  open: c => { if (c.shared || c.seeing) openProgram(c); else openConsole().then(m => m.consoleDoes.play(c)); },
  remix: c => { openConsole().then(m => m.consoleDoes.code(c, true)); },
  write: code => { openConsole().then(m => m.consoleDoes.write(code)); },
});
function openAll(id?: string) { openWin("all", "All code", all.el, { shut: () => all.stop() }, "wide"); all.show(id); }
function openPrograms() { const d = document.createElement("div"); d.className = "list"; openWin("programs", "Programs", d); fillPrograms(); }
$("mLogo").addEventListener("click", openAbout); $("mAbout").addEventListener("click", openAbout); $("mNew").addEventListener("click", openNew); $("mAll").addEventListener("click", () => openAll());

// ---- the keys go to the window in front ----
const KEYS: Record<string, number> = { ArrowLeft: 0, ArrowRight: 1, ArrowUp: 2, ArrowDown: 3, KeyZ: 4, KeyC: 4, KeyN: 4, KeyX: 5, KeyV: 5, KeyM: 5 };
const typing = () => { const a = document.activeElement as HTMLElement | null; return !!a && (a.tagName === "TEXTAREA" || a.tagName === "INPUT"); };
const frontWin = () => wins.find(w => w.id === document.body.dataset.front) ?? null;
addEventListener("keydown", e => {
  const w = frontWin(); if (!w || typing()) return;
  if (e.key === "Escape") { shut(w); return; }
  if (w.cart && e.code in KEYS) { w.pad |= 1 << KEYS[e.code]; w.latch |= 1 << KEYS[e.code]; e.preventDefault(); wake(); }
});
addEventListener("keyup", e => { if (e.code in KEYS) for (const w of wins) w.pad &= ~(1 << KEYS[e.code]); });
addEventListener("blur", () => { for (const w of wins) w.pad = 0; });
addEventListener("resize", () => { for (const w of wins) if (w.pic) fit(w.pic); });

// ---- the clock: thirty frames a second ----
let last = performance.now(), acc = 0;
function loop(now: number) {
  acc += Math.min(0.2, (now - last) / 1000); last = now;
  let stepped = false;
  while (acc >= 1 / FPS) {
    acc -= 1 / FPS; stepped = true;
    const f = frontWin();
    for (const w of wins) {
      const l = w.cart && runs.get(w.cart.id); if (!l) continue;
      const b = w.pad | w.latch; w.latch = 0; l.typed = (w.line?.value ?? "").toUpperCase();
      l.frame(w === f ? b : 0, w === f ? 8 : 3);
      if (w === f && l.view) for (const s of l.view.sounds) beep(s.note, s.len, s.wave);
    }
  }
  if (stepped) {
    for (const w of wins) { const l = w.cart && runs.get(w.cart.id); if (!l) continue; if (l.view && w.pic) paint(w.pic, l.view.screen); w.look?.(); if (changed.has(w.cart!.id) || l.status.behind > 0) w.draw?.(); }
    changed.clear();
  }
  requestAnimationFrame(loop);
}

// ---- keeping up with the network ----
let soon: ReturnType<typeof setTimeout> | null = null;
async function refresh() {
  try { onNet = await net.carts(); } catch {}
  drawIcons();
  // while one of the desk's own programs is landing, look again sooner
  if (soon) clearTimeout(soon); soon = null;
  if (onNet.some(c => c.pending && library.some(l => l.code === c.code))) soon = setTimeout(refresh, 20000);
}
async function clock() {
  try { tipNow = await net.tip(); } catch {}
  $("deskDot").classList.toggle("on", net.online());
  $("deskClock").textContent = net.online() ? `Block ${num(tipNow)}` : net.pretend ? "A stand-in" : "Away from the network";
  wins.find(w => w.id === "about")?.draw?.();
}
drawIcons(); requestAnimationFrame(loop);
await Promise.all([refresh(), clock()]);
setInterval(refresh, 60000); setInterval(clock, 15000);
// come to for one program (desk.html#<the start of its id>, from Laft's front): it opens
const asked = decodeURIComponent(location.hash.slice(1)), wanted = asked ? [...onNet, ...libraryAll].find(c => !c.broken && (c.id === asked || (asked.length >= 8 && c.id.replace(/^0x/, "").startsWith(asked)))) : null;
if (wanted) { if (wanted.shared || wanted.seeing) openProgram(first(wanted)); else openConsole().then(m => m.consoleDoes.play(wanted)); }
// the first time, a word about what this is
else if (!get("laft.desk.seen")) { set("laft.desk.seen", "1"); openReadme(); }
(window as any).desk = { openProgram, onDesk, runs, wins, openConsole, openAll, refresh };
