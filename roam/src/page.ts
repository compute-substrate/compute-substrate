// Roam's page: play in real time, save at a campfire. Saving writes your inputs since the last save
// and where you ended up, as records; the next stretch of play is drawn from the block after it.
// On opening, every save is checked by playing it again. This prototype keeps its records in this
// browser (a stand-in for the network) and waits seconds where the network takes a couple of
// minutes, so the rhythm can be felt without spending anything.
import * as S from "./sim";
import { saveText, toRecords, fromRecords, PER_RECORD } from "./log";
import { draw, paintAround, TS, type View } from "./draw";
import { sound } from "../../games/sound";

const $ = (id: string) => document.getElementById(id) as HTMLElement;
const sha = async (t: string) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t)))].map(b => b.toString(16).padStart(2, "0")).join("");
const get = <T,>(k: string, d: T): T => { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch { return d; } };
const set = (k: string, v: any) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch {} };
const LANDS_MS = 7000; // how long a save takes to land here (the network: a couple of minutes)

// ── the stand-in network: saves, in order ──
type Save = { tag: string; records: string[]; seed: string; minutes: number; at: number };
const key = get<string>("roam.key", "") || (() => { const k = "0x" + [...crypto.getRandomValues(new Uint8Array(20))].map(b => b.toString(16).padStart(2, "0")).join(""); set("roam.key", k); return k; })();
let saves = get<Save[]>("roam.saves", []);
const seedAfter = (sv: Save | undefined) => sha(sv ? `${sv.tag}|the block after` : `roam|first|${key}`);

// ── the loading screen ──
const loading = (title: string, line: string, expect = 1500) => {
  $("loadtitle").textContent = title; $("loadline").textContent = line;
  const bar = $("loadbar").firstElementChild as HTMLElement, t0 = performance.now();
  $("loading").hidden = false;
  let done = false;
  const tick = () => { if (done) return; bar.style.width = `${Math.min(97, (1 - Math.exp(-(performance.now() - t0) / expect * 1.7)) * 100)}%`; requestAnimationFrame(tick); };
  tick();
  return { line: (l: string) => { $("loadline").textContent = l; }, end: async () => { done = true; bar.style.width = "100%"; await new Promise(r => setTimeout(r, 250)); $("loading").hidden = true; bar.style.width = "0"; } };
};

// ── play ──
let s: S.Session, seed = "", from: S.Player = S.NEW_PLAYER, log: S.Ev[] = [], pending: S.Ev[] = [], saving = false, started = Date.now();
const v: View = { s: null as any, a: 0, foesPrev: new Map(), time: 0, floats: [], bits: [], arcs: [], flash: new Map(), zoom: 1, key, hover: null };

async function open() {
  const l = loading("Loading your world", "Reading your saves");
  // every save checked: played again from the one before, it must end exactly where it says
  const t0 = performance.now();
  let you = S.NEW_PLAYER, fine = 0, ticks = 0;
  for (let i = 0; i < saves.length; i++) {
    const r = fromRecords(saves[i].records);
    const again = r && S.replay(you, saves[i].seed, r.evs);
    if (!r || !again || JSON.stringify(again.you) !== JSON.stringify(r.you)) break;
    you = r.you; fine++; ticks += again.tick;
  }
  const ms = performance.now() - t0;
  if (fine < saves.length) saves = saves.slice(0, fine);
  const mins = Math.max(1, Math.round(ticks / S.TPS / 60));
  l.line(saves.length ? `Checked ${saves.length === 1 ? "your save" : `all ${saves.length} saves`} (${mins} minute${mins === 1 ? "" : "s"} of play) by playing ${saves.length === 1 ? "it" : "them"} again, in ${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms` : "A new world");
  from = you; seed = await seedAfter(saves[saves.length - 1]);
  // play since the last save, kept in this browser until you save
  const live = get<{ seed: string; evs: S.Ev[]; tick: number; at: number } | null>("roam.live", null);
  if (live && live.seed === seed) { s = S.replay(from, seed, live.evs, live.tick); log = live.evs; started = live.at; }
  else { s = S.start(from, seed); log = []; started = Date.now(); }
  v.s = s;
  await new Promise(r => setTimeout(r, 600));
  paintAround(s.x, s.y);
  await new Promise(r => setTimeout(r, 600));
  await l.end();
  showSaves(); hud();
}

// one tick of the world: what you did, then everything moves
function tick() {
  v.foesPrev = new Map(s.foes.map(f => [f.id, [f.x, f.y]]));
  const now = pending.splice(0).map(e => ({ ...e, t: s.tick }) as S.Ev);
  S.step(s, now);
  log.push(...now);
  for (const f of s.fx.splice(0)) effect(f);
  if (s.saved) { s.saved = false; save(); }
}
function effect(f: S.Fx) {
  const x = f.x / S.U * TS, y = f.y / S.U * TS, t = v.time;
  const bits = (n: number, colors: string[], spread = 60) => { for (let i = 0; i < n; i++) v.bits.push({ x, y: y - 10, vx: (Math.random() - 0.5) * spread * 2, vy: -40 - Math.random() * spread, color: colors[i % colors.length], born: t, life: 600 + Math.random() * 400 }); };
  if (f.kind === "swing") { v.arcs.push({ x, y, face: f.n!, born: t }); }
  else if (f.kind === "hit") { v.floats.push({ x, y, text: String(f.n), color: "#fff", born: t }); bits(5, ["#ffffff", "#ffd27a"]); const id = s.foes.find(o => o.x === f.x && o.y === f.y)?.id; if (id !== undefined) v.flash.set(id, t + 110); sound.swing(true); }
  else if (f.kind === "miss") { v.floats.push({ x, y, text: "miss", color: "#b8c0c8", born: t }); if (f.x !== s.x || f.y !== s.y) sound.swing(false); }
  else if (f.kind === "hurt") { v.floats.push({ x, y, text: `-${f.n}`, color: "#ff6a55", born: t }); bits(4, ["#d8402c"]); sound.hurt(); }
  else if (f.kind === "kill") { bits(14, ["#ffffff", "#d8d0c0", "#a8a090"], 90); if (f.text) v.floats.push({ x, y, text: f.text, color: "#f3d36a", born: t }); sound.swing(true, true); }
  else if (f.kind === "chop") { bits(4, ["#c9a26b", "#8a6a44"]); sound.chop(); }
  else if (f.kind === "fall") { if (f.text) v.floats.push({ x, y, text: f.text, color: "#ff8a75", born: t, big: true }); else bits(18, ["#3f8446", "#5aa25a", "#c9a26b"], 110); }
  else if (f.kind === "log" || f.kind === "herb") { v.floats.push({ x, y, text: f.text!, color: f.kind === "log" ? "#e8c26a" : "#d7a8f5", born: t }); sound.loot("common"); }
  else if (f.kind === "level") { v.floats.push({ x, y, text: `${f.text}!`, color: "#9fe7ff", born: t, big: true }); sound.level(); }
  else if (f.kind === "heal") v.floats.push({ x, y, text: "Rested", color: "#a8f0a0", born: t });
  hud();
}

// ── saving: at a campfire, a loading screen while it's written down and lands ──
async function save() {
  saving = true; pending = [];
  const text = saveText(s.you, log), tag = (await sha(`${seed}|${text}`)).slice(0, 12), records = toRecords(tag, text);
  const minutes = Math.max(1, Math.round(s.tick / S.TPS / 60));
  const l = loading("Saving", `Writing ${records.length} record${records.length === 1 ? "" : "s"} (${text.length} characters: ${minutes} minute${minutes === 1 ? "" : "s"} of play)`, LANDS_MS);
  for (let i = 0; i < records.length; i++) await new Promise(r => setTimeout(r, 350));
  l.line("Waiting for the network to take it in. On the real network this is a couple of minutes; here, a few seconds.");
  await new Promise(r => setTimeout(r, LANDS_MS));
  saves.push({ tag, records, seed, minutes, at: Date.now() }); set("roam.saves", saves);
  from = structuredClone(s.you); seed = await seedAfter(saves[saves.length - 1]);
  l.line("Saved. The world wakes again from the block after it.");
  await new Promise(r => setTimeout(r, 700));
  s = S.start(from, seed); v.s = s; log = []; started = Date.now(); set("roam.live", null);
  paintAround(s.x, s.y);
  await l.end();
  saving = false; showSaves(); hud();
}

// ── what's on screen besides the world ──
const skillBar = (i: 0 | 1 | 2) => {
  const xp = s.you.xp[i], l = S.levelOf(xp), a = S.xpFor(l), b = S.xpFor(Math.min(99, l + 1));
  return `<div class="skill"><b>${l}</b><span>${S.SKILLS[i]}</span><i><u style="width:${l >= 99 ? 100 : Math.floor((xp - a) / (b - a) * 100)}%"></u></i></div>`;
};
let lastHud = "";
function hud() {
  if (!s) return;
  const camp = S.atCamp(s) >= 0, mins = Math.floor((Date.now() - started) / 60000);
  const chars = saveText(s.you, log).length, recs = Math.ceil(chars / PER_RECORD);
  const html = `<div class="hp"><i style="width:${Math.max(0, s.you.hp / S.maxHp(s.you) * 100)}%"></i><span>${s.you.hp} / ${S.maxHp(s.you)}</span></div>
    <div class="skills">${skillBar(0)}${skillBar(1)}${skillBar(2)}</div>
    <div class="pack"><span><b>${s.you.logs}</b> logs</span><span><b>${s.you.herbs}</b> herbs</span><span><b>${s.you.hides}</b> hides</span></div>`;
  if (html !== lastHud) { $("hud").innerHTML = html; lastHud = html; }
  $("unsaved").textContent = log.length ? `Not saved yet: ${mins < 1 ? "under a minute" : `${mins} min`}, ${chars} characters, ${recs} record${recs === 1 ? "" : "s"}` : "All saved";
  $("save").hidden = !camp || saving;
}
setInterval(hud, 1000);
function showSaves() {
  $("saves").innerHTML = saves.length ? saves.map((sv, i) => {
    const chars = sv.records.reduce((n, r) => n + r.length, 0);
    return `<li><b>Save ${i + 1}</b> ${sv.minutes} minute${sv.minutes === 1 ? "" : "s"} of play, ${sv.records.length} record${sv.records.length === 1 ? "" : "s"}, ${chars} characters</li>`;
  }).join("") : `<li class="muted">Nothing saved yet. Find a campfire.</li>`;
}

// ── input ──
const held = new Set<string>();
const KEYS: Record<string, [number, number]> = { ArrowUp: [0, -1], KeyW: [0, -1], ArrowDown: [0, 1], KeyS: [0, 1], ArrowLeft: [-1, 0], KeyA: [-1, 0], ArrowRight: [1, 0], KeyD: [1, 0] };
let dirNow = 0;
const dirOf = () => {
  let x = 0, y = 0; for (const k of held) { const d = KEYS[k]; if (d) { x += d[0]; y += d[1]; } }
  x = Math.sign(x); y = Math.sign(y);
  return [[8, 1, 2], [7, 0, 3], [6, 5, 4]][y + 1][x + 1];
};
const keyDir = () => { const d = dirOf(); if (d !== dirNow) { dirNow = d; pending.push({ t: 0, k: "dir", d }); } };
addEventListener("keydown", e => {
  if (saving || !s || (e.target as HTMLElement)?.tagName === "INPUT") return;
  if (KEYS[e.code]) { held.add(e.code); keyDir(); e.preventDefault(); }
  else if (e.code === "Space" || e.code === "KeyE" || e.code === "Enter") { pending.push({ t: 0, k: "act" }); e.preventDefault(); }
});
addEventListener("keyup", e => { if (KEYS[e.code]) { held.delete(e.code); keyDir(); } });
addEventListener("blur", () => { held.clear(); keyDir(); });
const cv = $("world") as HTMLCanvasElement, g = cv.getContext("2d")!;
let cam = { cx: 0, cy: 0 };
// what's at a point on screen: a creature, a tree (or its canopy), an herb; else the tile
function at(px: number, py: number): { id: number | null; tx: number; ty: number } {
  const r = cv.getBoundingClientRect(), dpr = cv.width / r.width, wx = (px - r.left) * dpr / v.zoom + cam.cx, wy = (py - r.top) * dpr / v.zoom + cam.cy;
  const tx = Math.floor(wx / TS), ty = Math.floor(wy / TS), w = S.theWorld();
  let best: number | null = null, bd = (TS * 0.9) ** 2;
  for (const f of s.foes) { if (f.dead) continue; const d = (f.x / S.U * TS - wx) ** 2 + (f.y / S.U * TS - 10 - wy) ** 2; if (d < bd) { bd = d; best = f.id; } }
  if (best !== null) return { id: S.idOf.foe(best), tx, ty };
  for (const yy of [ty, ty + 1]) { const i = tx >= 0 && yy >= 0 && tx < S.W && yy < S.H ? w.treeAt[yy * S.W + tx] : -1; if (i >= 0 && s.treeBack[i] <= s.tick) return { id: S.idOf.tree(s, i), tx, ty }; }
  const h = w.herbs.findIndex((hh, i) => hh.x === tx && hh.y === ty && s.herbBack[i] <= s.tick);
  if (h >= 0) return { id: S.idOf.herb(s, h), tx, ty };
  return { id: null, tx, ty };
}
cv.addEventListener("pointerdown", e => {
  if (saving || !s) return;
  const a = at(e.clientX, e.clientY);
  if (a.id !== null) pending.push({ t: 0, k: "on", id: a.id });
  else if (a.tx >= 0 && a.ty >= 0 && a.tx < S.W && a.ty < S.H) pending.push({ t: 0, k: "to", x: a.tx, y: a.ty });
  if (dirNow) { held.clear(); dirNow = 0; }
});
cv.addEventListener("pointermove", e => { if (s && e.pointerType === "mouse") v.hover = at(e.clientX, e.clientY).id; });
cv.addEventListener("pointerleave", () => { v.hover = null; });
$("save").onclick = () => { if (!saving) pending.push({ t: 0, k: "save" }); };
$("reset").onclick = () => { if ($("reset").dataset.sure) { set("roam.saves", []); set("roam.live", null); location.reload(); } else { $("reset").dataset.sure = "1"; $("reset").textContent = "Tap again to start over"; } };
sound.button($("sound") as HTMLButtonElement);
sound.sea();

// ── the loop: the world at 20 ticks a second, drawn as often as the screen allows ──
let last = performance.now(), acc = 0, kept = 0;
function frame(now: number) {
  const dt = Math.min(250, now - last); last = now; v.time = now;
  if (s && !saving) {
    acc += dt;
    while (acc >= 1000 / S.TPS) { tick(); acc -= 1000 / S.TPS; }
    v.a = acc / (1000 / S.TPS);
    if (now - kept > 2000) { kept = now; set("roam.live", { seed, evs: log, tick: s.tick, at: started }); }
  }
  const r = cv.getBoundingClientRect(), dpr = Math.min(2, devicePixelRatio || 1);
  if (cv.width !== Math.round(r.width * dpr) || cv.height !== Math.round(r.height * dpr)) { cv.width = Math.round(r.width * dpr); cv.height = Math.round(r.height * dpr); }
  v.zoom = (r.width < 600 ? 1.5 : 2) * dpr;
  if (s) {
    g.setTransform(1, 0, 0, 1, 0, 0);
    const c = draw(g, cv.width, cv.height, v); cam = { cx: c.cx, cy: c.cy };
    v.floats = v.floats.filter(f => now - f.born < 2300); v.bits = v.bits.filter(b => now - b.born < b.life); v.arcs = v.arcs.filter(a => now - a.born < 200);
  }
  requestAnimationFrame(frame);
}
requestAnimationFrame(frame);
open();
