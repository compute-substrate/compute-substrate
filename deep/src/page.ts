// Lamplight: one dungeon for everyone. Go down (a post), from the top or down the deepest rope; play
// it here at your own pace; climb out with what you found and post your way back up, or fall and
// leave your name where you fell (a post). Anyone can replay the moves, so every relic belongs to
// whoever brought it up first, for good (src/rules.ts). Records are on their own page.
import { blockReader } from "../../games/blocks";
import { connect, writingKey } from "../../kit/src/index";
import { nameOf, loadNames } from "../../games/names";
import { start, step, pack, tileAt, onRope, relicName, copiesOf, isBottom, rarityOf, FW, FH, FLOOR, LAMP, MAX_HP, DEPTH, EMPTY, type Run } from "./dungeon";
import { createScene, visible, type Ghost } from "./scene";
import * as R from "./rules";
import { sound } from "../../games/sound";
import { waitBar, clearWait } from "../../games/wait";
import { loadWorld, banner, type World } from "../../games/world";
import { descend, atStairs, TORCH, type Start } from "./dungeon";
import { keepSafe } from "../../games/keepsafe";
import { makeWriter, welcomeNew, FREE_STARTS } from "../../games/writing";
import { welcome as hello } from "../../games/welcome";

const $ = (id: string) => document.getElementById(id) as HTMLElement;
const esc = (s: string) => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
const net = connect({ node: new URLSearchParams(location.search).get("node") ?? undefined });
// one key for both games: on the same site, you're the same person at the water and down below
const me = await writingKey("stillwater-lamplight");
const mine = me.address.toLowerCase();
const who = (a?: string) => !a ? "someone" : a.toLowerCase() === mine ? "you" : nameOf(a);
const cap = (s: string) => s[0].toUpperCase() + s.slice(1);
const list = (xs: string[]) => xs.length <= 1 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`;
const the = (id: string) => isBottom(id) ? `the ${relicName(id)}` : relicName(id);
// which one of its kind a relic is, in the order they came up: "bone dice, the 2nd of 4"
function nthOf(id: string) {
  const name = relicName(id), same = [...(hist?.home.entries() ?? [])].filter(([i]) => relicName(i) === name).sort((a, b) => a[1].height - b[1].height || a[0].localeCompare(b[0]));
  return same.findIndex(([i]) => i === id) + 1;
}
const owned = (id: string) => { const c = copiesOf(relicName(id)); return c === 1 ? `${the(id)}, the only one` : `${the(id)}, the ${R.ordinal(nthOf(id))} of ${c}`; };
const say = (t: string) => { $("said").textContent = t; };
// writing that waits for a first-timer's free start by itself
const LOOK = { bg: "#17151c", edge: "#3b3546", ink: "#eeebe6", muted: "#aaa5b0", accent: "#f3b45c", accentInk: "#1a140c", accentEdge: "#b97f31" };
const write = makeWriter(net, me, html => { $("said").innerHTML = html; }, LOOK, FREE_STARTS, () => {});
// lines from the game name people as "@0x…"
const named = (line: string) => line.replace(/@(0x[0-9a-fA-F]{40})/g, (_, a) => who(a));

// ── reading ──
// blocks, the settled ones kept in this browser
const block = blockReader(net.node);

let W: World | null = null;
let tip = 0, gos: R.Rec[] = [], ends: R.Rec[] = [], hist: R.History | null = null;
const OFFLINE = "Couldn't reach the network just now. It tries again by itself.";
let misses = 0;
async function refresh() {
  try {
    W = await loadWorld(net as any, block, "lamplight");
    tip = W.tip; gos = W.gos; ends = W.ends; hist = W.deep;
    // chosen names (got in Doorway): once read, everyone is shown by theirs
    loadNames(net.node, tip).then(changed => { if (changed) { ghostLabels.forEach(el => el.remove()); ghostLabels.clear(); refresh(); } });
    banner($("news"), W.messages, tip, a => who(a));
    $("sleepsign").hidden = W.eventNow !== "sleep";
    scene.setLook(W.look(mine), mine);
    $("sleepsign").title = "For this hour, monsters won't stir until you're right beside them.";
    await sync();
    keepSafe($("keepsafe"), me, { who: "You", game: "Fathom", file: "fathom-key.txt", show: !!myGo() });
    misses = 0; if ($("said").textContent === OFFLINE) say("");
  } catch (e) {
    // one miss is nothing (it tries again by itself); say so only when it keeps missing
    console.error(e);
    if (++misses >= 3) say(OFFLINE);
  }
}

// ── the run you're on: floor by floor, each floor's moves a part of its own ──
const scene = createScene($("scene") as HTMLCanvasElement);
type Here = { go: string; g: R.Rec; run: Run; parts: string[]; seeds: string[]; seen: Set<string>; log: string[] };
let here: Here | null = null;
const saved = (go: string): string[] => { try { const v = JSON.parse(localStorage.getItem(`deep.parts.${go}`) ?? "null"); return Array.isArray(v) && v.length ? v.map(String) : [""]; } catch { return [""]; } };
const save = () => { try { if (here) localStorage.setItem(`deep.parts.${here.go}`, JSON.stringify(here.parts)); } catch {} };
const look = (h: Here) => { for (const k of visible(h.run)) h.seen.add(k); };
// my down records for a descent, in the order they landed (still-pending ones last)
const myDowns = (go: string) => ends.filter(e => e.author?.toLowerCase() === mine && (() => { const p = R.parseEnd(e.text); return p?.kind === "down" && p.go === go.toLowerCase(); })()).sort((a, b) => (a.pending ? 1e12 : a.height) - (b.pending ? 1e12 : b.height));
const part = () => here!.parts.length - 1;
// how many floors each of my saves covers, and so the first floor no save covers yet
const covers = (go: string) => myDowns(go).map(d => R.parseEnd(d.text)?.floors.length ?? 1);
const unsaved = () => covers(here!.go).reduce((a, b) => a + b, 0);
// waiting on the stairs: this floor's save is written, and the next floor isn't drawn yet
const sentDown = () => !!here && unsaved() > part();
// the moves since the last save, a floor at a time
const packed = () => here!.parts.slice(unsaved(), part() + 1).map(pack).join(".");
// the save ending on floor `i`, if there is one
const saveEnding = (go: string, i: number) => { let n = -1; for (const d of myDowns(go)) { n += R.parseEnd(d.text)?.floors.length ?? 1; if (n === i) return d; if (n > i) return null; } return null; };
// the block the floors since the last save come from: the one after it (or after going down)
const lastHash = async (h: Here, upTo: number) => { let at = h.g.height, n = -1; for (const d of myDowns(h.go)) { n += R.parseEnd(d.text)?.floors.length ?? 1; if (n < upTo && !d.pending) at = d.height; } return (await block(at + 1)).hash; };

async function load(g: R.Rec, with_: Start): Promise<Here> {
  const st = hist ? hist.stateAt(g.height) : EMPTY;
  const seeds = [await R.seedFor(g, block)];
  const run = start(seeds[0], st, R.goFrom(g.text) ?? 1, with_), h: Here = { go: g.id, g, run, parts: [""], seeds, seen: new Set(), log: [] };
  look(h);
  h.log.push(run.from > 1 ? `Down the rope to floor ${run.from}.` : `Floor ${run.from}.`);
  if (run.sleep) h.log.push("The deep is sleeping. Its monsters won't stir until you're beside them.");
  if (run.food.length) h.log.push(`You brought ${run.food.length} fish, cooked at Stillwater. Press Q to eat.`);
  if (run.torches) h.log.push(`You brought ${run.torches} torch${run.torches === 1 ? "" : "es"} from the woods. Press T to light one.`);
  const parts = saved(g.id), per = R.perOf(g.text);
  let hash = (await block(g.height + 1)).hash;
  for (let i = 0; i < parts.length; i++) {
    for (const m of parts[i]) { h.log.push(...step(run, m)); look(h); }
    h.parts[i] = parts[i];
    if (i < parts.length - 1) {
      if (!atStairs(run)) break;
      const d = saveEnding(g.id, i);
      if (d) { if (d.pending || tip < d.height + 1) break; hash = (await block(d.height + 1)).hash; }
      else if (per === 1) break;
      const seed = await R.seedOf(hash, g.id, i + 1);
      h.seeds.push(seed); h.log.push(...descend(run, seed)); h.parts.push(""); h.seen = new Set(); look(h);
    }
  }
  h.log = h.log.slice(-40);
  return h;
}
const downTo = (seed: string) => { here!.seeds.push(seed); here!.log.push(...descend(here!.run, seed)); here!.parts.push(""); save(); here!.seen = new Set(); look(here!); sound.down(); };
// the next floor, once the block after this floor's save exists
async function advance() {
  if (!here || !atStairs(here.run)) return;
  const d = saveEnding(here.go, part());
  if (!d || d.pending || tip < d.height + 1) return;
  downTo(await R.seedOf((await block(d.height + 1)).hash, here.go, part() + 1));
}

// ── the panel in the corner: strength, light, and what you carry ──
const px = (rows: string[], pal: Record<string, string>) => `<svg viewBox="0 0 ${rows[0].length} ${rows.length}" shape-rendering="crispEdges" aria-hidden="true">${rows.flatMap((r, y) => [...r].map((c, x) => c === "." ? "" : `<rect x="${x}" y="${y}" width="1" height="1" fill="${pal[c]}"/>`)).join("")}</svg>`;
const ICON = {
  heart: px([".rr.rr.", "rRRrrrr", "rRrrrrr", "rrrrrrr", ".rrrrr.", "..rrr..", "...r..."], { r: "#c8413a", R: "#f08a7e" }),
  lamp: px(["..hhh..", ".h...h.", "..ggg..", ".gyyyg.", ".gyYyg.", ".gyyyg.", "..ggg..", ".bbbbb."], { h: "#8a7a62", g: "#b97f31", y: "#f3b45c", Y: "#fff0b8", b: "#5a4a36" }),
  torch: px(["...r...", "..ryr..", "..ryyr.", "..ryr..", "...b...", "...b...", "...b...", "...b..."], { r: "#f08436", y: "#f8d35e", b: "#6b4a30" }),
  food: px(["..........", "...ddd....", "..dbbbd.d.", ".dbbwbbdd.", ".dbbbbbdd.", "..dbbbd.d.", "...ddd....", "pppppppppp", ".pppppppp."], { d: "#6b3a1c", b: "#b0652e", w: "#f3e2b8", p: "#c9d0d4" }),
  relic: px(["........", ".bbbbbb.", "byyyyyyb", "bbbkkbbb", "byyyyyyb", "byyyyyyb", ".bbbbbb."], { b: "#6b4a30", y: "#e8b54a", k: "#2a1d12" }),
};
let hudWas = "";
function drawHud(r: Run | null) {
  const el = $("hud");
  if (!r || r.over) { el.hidden = true; hudWas = ""; return; }
  el.hidden = false;
  const lit = r.torch > 0, light = lit ? r.torch / TORCH : Math.max(0, 1 - r.burnt / LAMP);
  const slots: [string, number, string][] = [["food", r.food.length, "Cooked fish: Q to eat"], ["torch", r.torches, "Torches: T to light one"], ["relic", r.carried.length, r.carried.length ? `Carrying ${list(r.carried.map(the))}` : ""]];
  const was = hudWas.split(","), now = slots.map(x => String(x[1]));
  el.innerHTML = `<div class="meters">
      <div class="meter" title="Strength ${r.hp} of ${MAX_HP}">${ICON.heart}<span class="pips">${Array.from({ length: MAX_HP }, (_, i) => `<i class="${i < r.hp ? "on" : ""}"></i>`).join("")}</span></div>
      <div class="meter${lit ? " lit" : light < 0.25 ? " low" : ""}" title="${lit ? "A torch is burning" : "Your lamp's oil"}">${lit ? ICON.torch : ICON.lamp}<span class="oil"><i style="width:${(light * 100).toFixed(1)}%"></i></span></div>
    </div>${slots.filter(x => x[1] > 0).map(([k, n, t]) => `<div class="slot${hudWas && was[slots.findIndex(x => x[0] === k)] !== String(n) ? " got" : ""}" title="${esc(t)}">${ICON[k as keyof typeof ICON]}<b>${n}</b></div>`).join("")}`;
  hudWas = now.join(",");
}
function move(m: string): string[] {
  if (!here || here.run.over || state !== "down" || sentDown()) return [];
  const r = here.run;
  const d: Record<string, [number, number]> = { n: [0, -1], s: [0, 1], e: [1, 0], w: [-1, 0] };
  if (d[m]) {
    const x = r.x + d[m][0], y = r.y + d[m][1];
    if (tileAt(r.floor, x, y) !== FLOOR && !r.floor.monsters.some(o => o.hp > 0 && o.x === x && o.y === y)) return []; // no turn spent walking into a wall
  }
  if (m === "x" && !onRope(r)) return [];
  if (m === "q" && !r.food.length) return [];
  if (m === "t" && (!r.torches || r.torch > 0)) return [];
  const hp = r.hp, me0 = { x: r.x, y: r.y };
  const carriedBefore = [...r.carried];
  const before = new Map(r.floor.monsters.map(o => [o.id, { hp: o.hp, x: o.x, y: o.y }]));
  const target = d[m] ? r.floor.monsters.find(o => o.hp > 0 && o.x === r.x + d[m][0] && o.y === r.y + d[m][1]) : undefined;
  const ev = step(r, m);
  // the fight, shown: your swing, then whatever came for you
  if (target) { const b = before.get(target.id)!, dmg = b.hp - target.hp; scene.swing(me0, { x: b.x, y: b.y, id: target.id }, dmg, target.hp <= 0); }
  const attacks = ev.map(l => /^The (\w+) (hits|misses)/.exec(l)).filter(Boolean) as RegExpExecArray[];
  if (attacks.length) {
    const lost = Math.max(0, hp - r.hp), hits = attacks.filter(a => a[2] === "hits").length, used = new Set<number>();
    for (const a of attacks) {
      const o = r.floor.monsters.find(o => !used.has(o.id) && o.kind === a[1] && o.hp > 0 && Math.abs(o.x - r.x) + Math.abs(o.y - r.y) === 1);
      if (!o) continue; used.add(o.id);
      scene.struck({ x: o.x, y: o.y, id: o.id }, { x: r.x, y: r.y }, a[2] === "hits" ? Math.max(1, Math.round(lost / Math.max(1, hits))) : 0);
    }
  }
  here.parts[part()] += m; save();
  look(here);
  here.log.push(...ev); here.log = here.log.slice(-40);
  if (r.hp < hp) scene.hurt();
  // what it sounds like
  const said = ev.join(" ");
  if (/kills you|lamp goes out/.test(said)) sound.death();
  else if (/You climb out/.test(said)) sound.out();
  else {
    if (/You (hit|kill) the/.test(said)) sound.swing(true, /You kill the/.test(said)); else if (/You miss/.test(said)) sound.swing(false); else if (d[m]) sound.step();
    // whatever came for you, by what it is, landing or not
    for (const a of attacks) sound.struck(a[1], a[2] === "hits");
    // what you found: a relic by its rarity, an empty chest, a grave's leavings, a whetstone
    const found = r.carried.filter(id => !carriedBefore.includes(id));
    if (/In the chest/.test(said) && found.length) sound.loot(isBottom(found[0]) ? "one" : rarityOf(relicName(found[0])));
    else if (/You take/.test(said)) sound.grave();
    else if (/The chest is empty/.test(said)) sound.empty();
    if (/You sharpen/.test(said)) sound.whet();
    if (/You drink/.test(said) || m === "q") sound.drink();
    if (m === "t") sound.torch();
    if (/The stairs down/.test(said)) sound.stairs();
  }
  render();
  return ev;
}

// ── tap somewhere and you walk there; tap a monster and you go for it ──
// Each step is still one move, made for you a moment apart. It stops on its own when something
// happens: you're hurt (or, fighting, badly hurt), something new comes for you, a chest, the stairs.
type Auto = { to?: { x: number; y: number }; foe?: number };
let auto: Auto | null = null, autoTimer = 0;
const DIRS: [string, number, number][] = [["n", 0, -1], ["s", 0, 1], ["e", 1, 0], ["w", -1, 0]];
function pathStep(r: Run, goal: (x: number, y: number) => boolean): string | null {
  // the shortest way over floor you've seen, around monsters
  const key = (x: number, y: number) => y * FW + x, from = new Map<number, [number, string]>(), q: [number, number][] = [[r.x, r.y]];
  from.set(key(r.x, r.y), [-1, ""]);
  const blocked = (x: number, y: number) => r.floor.monsters.some(o => o.hp > 0 && o.x === x && o.y === y);
  while (q.length) {
    const [x, y] = q.shift()!;
    if ((x !== r.x || y !== r.y) && goal(x, y)) {
      let k = key(x, y), first = "";
      while (from.get(k)![0] !== -1) { first = from.get(k)![1]; k = from.get(k)![0]; }
      return first;
    }
    for (const [m, dx, dy] of DIRS) {
      const nx = x + dx, ny = y + dy, k = key(nx, ny);
      if (from.has(k) || tileAt(r.floor, nx, ny) !== FLOOR || !here!.seen.has(`${nx},${ny}`) || blocked(nx, ny)) continue;
      from.set(k, [key(x, y), m]); q.push([nx, ny]);
    }
  }
  return null;
}
function stopAuto() { auto = null; clearTimeout(autoTimer); }
function autoStep() {
  if (!auto || !here || here.run.over || state !== "down" || sentDown()) return stopAuto();
  const r = here.run, hp = r.hp;
  const awakeBefore = r.floor.monsters.filter(o => o.hp > 0 && o.awake).length;
  let m: string | null = null;
  if (auto.foe !== undefined) {
    const o = r.floor.monsters.find(o => o.id === auto!.foe && o.hp > 0);
    if (!o) return stopAuto();
    const dx = o.x - r.x, dy = o.y - r.y;
    m = Math.abs(dx) + Math.abs(dy) === 1 ? DIRS.find(([, x, y]) => x === dx && y === dy)![0] : pathStep(r, (x, y) => Math.abs(x - o.x) + Math.abs(y - o.y) === 1);
  } else if (auto.to) {
    if (r.x === auto.to.x && r.y === auto.to.y) return stopAuto();
    m = pathStep(r, (x, y) => x === auto!.to!.x && y === auto!.to!.y);
  }
  if (!m) return stopAuto();
  const said = move(m).join(" ");
  const fighting = auto?.foe !== undefined;
  if (!auto || r.over || (fighting ? r.hp <= 4 && r.hp < hp : r.hp < hp) || /chest|stairs|grave|wakes|You take|You drink/i.test(said)
    || (!fighting && r.floor.monsters.filter(o => o.hp > 0 && o.awake).length > awakeBefore)) return stopAuto();
  if (fighting && !r.floor.monsters.some(o => o.id === auto!.foe && o.hp > 0)) return stopAuto();
  autoTimer = setTimeout(autoStep, fighting ? 260 : 150) as any;
}

// ── where you are: up here, on your way down, down there, or done ──
type State = "none" | "going" | "opening" | "down" | "ending" | "home" | "grave" | "late";
let state: State = "none";
const myGo = () => gos.filter(g => g.author?.toLowerCase() === mine && R.goFrom(g.text)).sort((a, b) => (b.pending ? 1e12 : b.height) - (a.pending ? 1e12 : a.height))[0];
const endFor = (go: string) => ends.find(o => o.author?.toLowerCase() === mine && (() => { const p = R.parseEnd(o.text); return p && p.kind !== "down" && p.go === go.toLowerCase(); })());

async function sync() {
  const g = myGo();
  if (!g) { state = "none"; here = null; }
  else if (g.pending) state = "going";
  else if (tip < g.height + 1) state = "opening";
  else {
    if (!here || here.go !== g.id) here = await load(g, await R.startOf(g, block, hist?.torches.get(g.id.toLowerCase()) ?? 0, hist?.food.get(g.id.toLowerCase()) ?? []));
    else await advance();
    const e = endFor(g.id), id = g.id.toLowerCase();
    state = e ? (e.pending ? "ending" : hist?.returns.some(r => r.go === id) ? "home" : hist?.falls.some(f => f.go === id) ? "grave" : "down")
      : tip > g.height + R.END_WITHIN ? "late" : "down";
  }
  // the way down is open (or nothing's opening): the next wait starts from empty
  if (!writing && state !== "going" && state !== "opening") clearWait("go.next");
  render();
}

// up here, before going down: the first floor, all of it seen
let doorwayAge = 0;
const doorwayOf = () => { const st = hist?.stateAt(tip) ?? EMPTY; if (st.age.n !== doorwayAge) { doorwayAge = st.age.n; doorway = makeDoorway(st); } return doorway; };
const makeDoorway = (st: typeof EMPTY) => { const run = start("the way down", { ...st, graves: [], rope: null }), seen = new Set<string>(); for (let y = 0; y < FH; y++) for (let x = 0; x < FW; x++) if (tileAt(run.floor, x, y) === FLOOR || tileAt(run.floor, x, y + 1) === FLOOR) seen.add(`${x},${y}`); return { run, seen }; };
let doorway = makeDoorway(EMPTY);

// the line about everyone: how deep, how much is still down there

function bar(html: string) { $("bar").innerHTML = html; }
function render() {
  const r = here?.run;
  if (r && state !== "none") scene.show(r, here!.seen); else { const d = doorwayOf(); scene.show(d.run, d.seen); }
  drawHud(r && state === "down" ? r : null);
  scene.setGhosts(ghostsFor(r && state !== "none" ? r.floor.depth : 1));
  $("log").innerHTML = here ? here.log.slice(-6).reverse().map((l, i) => `<li${i ? "" : ` class="new"`}>${esc(named(l))}</li>`).join("") : "";
  const rope = hist?.stateAt(Infinity).rope;
  const downs = `<button class="quiet" id="go">Go down${here ? " again" : ""}</button>${rope && rope.depth > 1 ? `<button id="rope">Down ${who(rope.by) === "you" ? "your" : esc(who(rope.by)) + "'s"} rope to floor ${rope.depth}</button>` : ""}`;
  const downsOnly = rope && rope.depth > 1 ? downs : `<button id="go">Go down${here ? " again" : ""}</button>`;
  const food = W?.foodNow(mine).length ?? 0, torches = W?.torchesNow(mine) ?? 0;
  const brings = [food ? `${food} cooked fish` : "", torches ? `${torches} torch${torches === 1 ? "" : "es"}` : ""].filter(Boolean);
  const prep = ` ${brings.length ? `You'll bring ${brings.join(" and ")} from Stillwater.` : "Cook fish and chop wood at Stillwater to bring food and torches down with you."}`;
  // one loading bar from the moment you choose until it's open, whatever it takes in between
  if (loading && writing) bar(`<div class="text"><b>${loading.label}</b>${waitBar(loading.key)}</div>`);
  else if (state === "none") bar(`<div class="text"><b>The way down.</b> <span>One dungeon, the same for everyone. Every relic in it can only be brought up once.${prep}</span></div>${downsOnly}`);
  else if (state === "going" || state === "opening") bar(`<div class="text"><b>The way down is opening</b>${waitBar("go.next")}</div>`);
  else if (state === "ending") bar(`<div class="text"><b>${r?.over === "out" ? "Bringing it home" : "Leaving your name"}</b>${waitBar(`end.${here?.go}`)}</div>`);
  else if (state === "home") {
    const ret = hist!.returns.find(x => x.go === here!.go.toLowerCase())!;
    const got = ret.relics.map(owned), lost = ret.beaten.map(the);
    bar(`<div class="text"><b>${got.length ? `Yours for good: ${esc(got.join("; "))}.` : `Back up from floor ${ret.depth}.`}</b> <span>${lost.length ? `Someone got ${esc(list(lost))} home before you.` : hist!.stateAt(Infinity).rope?.depth === ret.depth && ret.depth > 1 ? `Your rope down to floor ${ret.depth} is the deepest.` : got.length ? "Nobody else can ever have them." : "Nothing carried this time."}</span></div>${downsOnly}`);
  } else if (state === "grave") bar(`<div class="text"><b>Your name is on floor ${r!.floor.depth}.</b> <span>${r!.carried.length ? `${esc(cap(list(r!.carried.map(the))))} lie${r!.carried.length === 1 ? "s" : ""} with you, for whoever comes next.` : "For whoever comes next."}</span></div>${downsOnly}`);
  else if (state === "late") bar(`<div class="text">This one's too old to put on the record. <span>A descent has a day to end.</span></div>${downsOnly}`);
  else if (r && (r.over === "dead" || r.over === "dark")) {
    bar(`<div class="text"><b>${r.over === "dark" ? `Your lamp went out on floor ${r.floor.depth}.` : `The ${r.killedBy} killed you on floor ${r.floor.depth}.`}</b> <span>${r.carried.length ? `Leave your name here, and ${esc(list(r.carried.map(the)))} lie${r.carried.length === 1 ? "s" : ""} with you for whoever comes next.` : "Leave your name here, for whoever comes next."}</span></div><button class="quiet" id="fell">Leave your name</button><button id="fellgo">Go down again</button>`);
  } else if (r && r.over === "out") {
    bar(`<div class="text"><b>You're out${r.carried.length ? `, with ${esc(list(r.carried.map(the)))}` : ""}.</b> <span>${r.carried.length ? "Bring it home first and it's yours, for good. Nobody else can ever have it." : `Floor ${r.deepest} and back. Bring it home to put it on the record${r.deepest > (hist?.stateAt(Infinity).rope?.depth ?? 0) ? ", and leave your rope as the deepest" : ""}.`}</span></div><button class="quiet" id="homego">Home, and down again</button><button id="home">Bring it home</button>`);
  } else if (r && sentDown()) {
    bar(`<div class="text"><b>Down to floor ${r.floor.depth + 1}</b>${waitBar(`down.${here!.go}.${part()}`)}</div>`);
  } else if (r && atStairs(r)) {
    bar(`<div class="text"><b>The stairs down to floor ${r.floor.depth + 1}.</b></div><button id="stairs">Go down</button>`);
  } else if (r) {
    bar(`<div class="text"><b>Floor ${r.floor.depth}${r.floor.depth === DEPTH ? ", the bottom" : ""}.</b></div>
      <button class="quiet" id="wait">Wait</button>${r.food.length ? `<button class="quiet" id="drink">Eat</button>` : ""}${r.torches && !r.torch ? `<button class="quiet" id="torch">Light a torch</button>` : ""}${onRope(r) ? `<button id="climb">Climb out</button>` : ""}`);
  }
  if ($("go")) $("go").onclick = () => goDown(1);
  if ($("rope")) $("rope").onclick = () => goDown(rope!.depth);
  if ($("home")) $("home").onclick = () => end("up");
  if ($("fell")) $("fell").onclick = () => end("fell");
  if ($("fellgo")) $("fellgo").onclick = () => end("fell", true);
  if ($("homego")) $("homego").onclick = () => end("up", true);
  if ($("wait")) $("wait").onclick = () => move("z");
  if ($("drink")) $("drink").onclick = () => move("q");
  if ($("torch")) $("torch").onclick = () => move("t");
  if ($("stairs")) $("stairs").onclick = () => goDownStairs();
  if ($("climb")) $("climb").onclick = () => move("x");
  $("help").hidden = state !== "down" || !!r?.over || (here?.parts.join("").length ?? 0) > 12;
}

// ── ghosts: every ending played again, floor by floor ──
type Track = { key: string; by: string; steps: { x: number; y: number }[]; end: Ghost["end"] };
const tracks = new Map<string, Map<number, Track>>(); // ending id -> floor -> the walk on it
function tracksOf(id: string, by: string, r: R.Replay, fell: boolean) {
  const had = tracks.get(id); if (had) return had;
  const out = new Map<number, Track>(), run = start(r.seeds[0], r.state, r.from, r.with);
  const at = () => { const d = run.floor.depth; if (!out.has(d)) out.set(d, { key: `${id}:${d}`, by, steps: [], end: "down" }); out.get(d)!.steps.push({ x: run.x, y: run.y }); };
  at();
  r.segments.forEach((seg, i) => { for (const m of seg) { step(run, m); at(); } if (i < r.segments.length - 1) { descend(run, r.seeds[i + 1]); at(); } });
  const last = out.get(run.floor.depth); if (last) last.end = fell ? "fell" : "out";
  tracks.set(id, out);
  return out;
}
function ghostsFor(depth: number): Ghost[] {
  const age = (here?.run ?? doorwayOf().run).state.age.n;
  const ends = [...(hist?.returns ?? []).filter(x => x.age === age).map(x => ({ id: x.id, by: x.by, r: x.replay, fell: false, h: x.height, go: x.go })), ...(hist?.falls ?? []).filter(x => x.age === age).map(x => ({ id: x.id, by: x.by, r: x.replay, fell: true, h: x.height, go: x.go }))]
    .filter(e => e.go !== here?.go.toLowerCase()).sort((a, b) => b.h - a.h).slice(0, 40);
  const out: Ghost[] = [];
  for (const e of ends) { const t = tracksOf(e.id, e.by, e.r, e.fell).get(depth); if (t && t.steps.length > 1) out.push({ key: t.key, by: e.by, name: who(e.by), steps: t.steps, end: t.end }); if (out.length >= 6) break; }
  return out;
}
const ghostLabels = new Map<string, HTMLElement>();
function drawGhostLabels() {
  const over = $("labels"), seen = new Set<string>(), placed: { x: number; y: number }[] = [];
  for (const h0 of scene.heads()) {
    // ghosts standing together get their names stacked, not printed over each other
    const h = { ...h0 };
    while (placed.some(p => Math.abs(p.x - h.x) < 0.09 && Math.abs(p.y - h.y) < 0.03)) h.y -= 0.032;
    placed.push(h);
    seen.add(h.key);
    let el = ghostLabels.get(h.key);
    if (!el) { el = document.createElement("div"); el.className = "ghostname"; el.textContent = h.name; over.appendChild(el); ghostLabels.set(h.key, el); }
    el.style.left = `${h.x * 100}%`; el.style.top = `${h.y * 100}%`;
  }
  for (const [k, el] of ghostLabels) if (!seen.has(k)) { el.remove(); ghostLabels.delete(k); }
  requestAnimationFrame(drawGhostLabels);
}
requestAnimationFrame(drawGhostLabels);

// ── moving: keys, or a tap toward where you want to go ──
addEventListener("keydown", e => {
  if (e.metaKey || e.ctrlKey || e.altKey || (e.target as HTMLElement)?.tagName === "INPUT") return;
  const m = ({ ArrowUp: "n", ArrowDown: "s", ArrowRight: "e", ArrowLeft: "w", w: "n", s: "s", d: "e", a: "w", k: "n", j: "s", l: "e", h: "w", " ": "z", ".": "z", q: "q", t: "t" } as Record<string, string>)[e.key];
  if (!m) return;
  e.preventDefault(); stopAuto(); move(m);
});
($("scene") as HTMLCanvasElement).addEventListener("click", e => {
  if (!here || state !== "down") return;
  const t = scene.at(e.clientX, e.clientY), r = here.run, dx = t.x - r.x, dy = t.y - r.y;
  stopAuto();
  if (!dx && !dy) { move("z"); return; } // tapping yourself waits a turn
  const foe = r.floor.monsters.find(o => o.hp > 0 && o.x === t.x && o.y === t.y && visible(r).has(`${o.x},${o.y}`));
  // next to you: one step (or one swing), as before; further: walk there, or go for it
  if (Math.abs(dx) + Math.abs(dy) === 1 && !foe) { move(DIRS.find(([, x, y]) => x === dx && y === dy)![0]); return; }
  if (foe) auto = { foe: foe.id };
  else {
    // somewhere you can't see (or a wall): as close to it as the floor you've seen goes
    let best: { x: number; y: number } | null = null, bd = Math.abs(dx) + Math.abs(dy);
    for (const k of here.seen) { const [x, y] = k.split(",").map(Number); if (tileAt(r.floor, x, y) !== FLOOR) continue; const d = Math.abs(x - t.x) + Math.abs(y - t.y); if (d < bd || (d === bd && best && Math.abs(x - r.x) + Math.abs(y - r.y) < Math.abs(best.x - r.x) + Math.abs(best.y - r.y))) { bd = d; best = { x, y }; } }
    if (!best) { move(Math.abs(dx) >= Math.abs(dy) ? (dx > 0 ? "e" : "w") : (dy > 0 ? "s" : "n")); return; }
    auto = { to: best };
  }
  autoStep();
});

// ── writing: one thing at a time, so a second tap never writes twice ──
let writing = false, loading: { label: string; key: string } | null = null;
const loadingFor = (label: string, key: string) => { loading = { label, key }; say(""); render(); };
const failed = (key: string) => { loading = null; clearWait(key); render(); };
const once = <A extends any[]>(f: (...a: A) => Promise<void>) => async (...a: A) => { if (writing) return; writing = true; try { await f(...a); } finally { writing = false; } };
const goDown = once(async (from: number) => {
  loadingFor("The way down is opening", "go.next");
  try { await write(R.GO, R.goText(from)); say(""); await refresh(); }
  catch (e: any) { failed("go.next"); await trouble(e); }
});
// `again`: go straight back down in the same record (going again costs nothing extra), if it fits
const end = once(async (kind: "up" | "fell", again = false) => {
  if (!here) return;
  const key = again ? "go.next" : `end.${here.go}`;
  loadingFor(again ? "The way down is opening" : kind === "up" ? "Bringing it home" : "Leaving your name", key);
  const plain = R.endText(kind, here.go, packed()), both = R.endText(kind, here.go, packed(), 1);
  const fits = new TextEncoder().encode(both).length <= 500;
  try {
    await write(kind === "up" ? R.UP : R.FELL, again && fits ? both : plain);
    if (again && !fits) await write(R.GO, R.goText(1));
    say(""); await refresh();
  }
  catch (e: any) { failed(key); await trouble(e); }
});
// going down the stairs: this floor's moves, written, and the next floor waits for the block after
const goDownStairs = once(async () => {
  if (!here || !atStairs(here.run) || sentDown()) return;
  // the first of a pair of floors: straight down, saved along with the next
  if (part() - unsaved() + 1 < R.perOf(here.g.text) && packed().length < 200) {
    downTo(await R.seedOf(await lastHash(here, part()), here.go, part() + 1)); render(); return;
  }
  const key = `down.${here.go}.${part()}`;
  loadingFor(`Down to floor ${here.run.floor.depth + 1}`, key);
  try { await write(R.DOWN, R.endText("down", here.go, packed())); say(""); sound.down(); await refresh(); }
  catch (e: any) { failed(key); await trouble(e); }
});
// anything the writer didn't already say: in plain words, never the raw error
async function trouble(e: any) {
  if (e?.handled) return;
  console.error(e);
  say("That didn't go through. Nothing was spent. Try again in a minute.");
}

welcomeNew(net, me).catch(() => {});
sound.cave(); sound.button($("sound") as HTMLButtonElement);
// the first time here: what this is
const HELLO = {
  key: "lamplight", kicker: "Fathom", title: "Lamplight", button: "Take a look",
  lead: "One dungeon, the same for everyone, twenty floors deep. Every relic in it comes up once, and there's one thing at the bottom.",
  steps: [
    ["Go down", "Find chests, fight what lives there or slip past it, and eat when you're hurt. Your lamp burns as you go, and its light closes in as the oil runs low."],
    ["Take the stairs, a floor at a time", "Each new floor takes a little while to open after you go down. Catch your breath on the stairs meanwhile."],
    ["Climb the rope out", "What you carry out is yours for good. If you fall, it stays down there with your name, for whoever comes next."],
  ] as [string, string][],
  note: "Fish you cook at Stillwater come down with you as food, and wood you chop there makes torches for your lamp. Starting is free. Every move you make is saved to a public record that nobody owns. That takes a minute or so, and it's why Fathom needs no server and nobody can take your progress away.",
  colors: LOOK,
};
hello(HELLO);
$("howto").onclick = e => { e.preventDefault(); hello(HELLO, undefined, true); };
render();
await refresh();
setInterval(refresh, 20_000);
