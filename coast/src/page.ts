// Stillwater: sit down at a spot, and every block is a cast. Your fishing level grows with every one,
// whether you're watching or not. When you come back, what bit while you were away comes in as a
// haul: keep what's worth keeping, and it's yours for good, numbered and checked by anyone
// (src/rules.ts). Drawn as a small pixel scene of where you are (src/scene.ts).
import { connect, writingKey, welcome, friendlyName } from "../../kit/src/index";
import { castable, waterOf, WATER_NAME, SHALLOWS, REEDS, LEDGE, OPEN, type TreeKind } from "./world";
import { TORCH_LOGS } from "../../deep/src/dungeon";
import { rarity, FISH, type Catch } from "./fish";
import { createScene, drawMap, tintRGB, standOf, type Person } from "./scene";
import { copiesOf, ageOfId, ordinalWord } from "../../deep/src/dungeon";
import { fishImage } from "./fishart";
import * as R from "./rules";
import { keepSafe } from "../../games/keepsafe";
import { makeWriter } from "../../games/writing";
import { welcome as hello } from "../../games/welcome";
import { sound } from "../../games/sound";
import { loadWorld, banner, type World } from "../../games/world";

const INVITES = "csd.welcome";
const $ = (id: string) => document.getElementById(id) as HTMLElement;
const esc = (s: string) => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
const net = connect({ node: new URLSearchParams(location.search).get("node") ?? undefined });
// one key for both games: on the same site, you're the same person at the water and down below
const me = await writingKey("stillwater-lamplight");
const mine = me.address.toLowerCase();
const who = (a?: string) => !a ? "someone" : a.toLowerCase() === mine ? "you" : friendlyName(a);
const Who = (a?: string) => { const w = who(a); return w[0].toUpperCase() + w.slice(1); };
const cm = (n: number) => n >= 100 ? `${(n / 100).toFixed(2)} m` : `${n.toFixed(1)} cm`;
const a = (n: string) => n === "driftwood" ? n : (/^[aeiou]/.test(n) ? "an " : "a ") + n;
const cap = (s: string) => s[0].toUpperCase() + s.slice(1);
const num = (n: number) => Math.round(n).toLocaleString("en-US");
const day = (t: number) => new Date(t * 1000).toLocaleDateString([], { day: "numeric", month: "short" });
const say = (t: string) => { $("said").textContent = t; };
// writing that waits for a first-timer's free start by itself
const LOOK = { bg: "#14262e", edge: "#2b4652", ink: "#eef1ec", muted: "#a9b6b4", accent: "#e8c26a", accentInk: "#1a1408", accentEdge: "#b88a32" };
const write = makeWriter(net, me, html => { $("said").innerHTML = html; }, LOOK, INVITES);
const store = { get: (k: string) => { try { return localStorage.getItem(k); } catch { return null; } }, set: (k: string, v: string) => { try { localStorage.setItem(k, v); } catch {} } };
const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
const waterSaid = (w: number) => w === REEDS ? "Perch and roach, pike in the shadows, eels after dark." : w === LEDGE ? "Wrasse and coalfish off the rock; conger and ling for the patient." : w === SHALLOWS ? "Flatfish over the sand, bass at dawn and dusk." : "Herring and mackerel, cod in the cold months, and something very big, once in a while.";
const sizeOf = (c: Catch) => Math.min(1.3, (c.cm - c.species.size[0]) / (c.species.size[1] - c.species.size[0]));
const RANK = { junk: 0, common: 1, uncommon: 2, scarce: 3, rare: 4, legendary: 5 } as const;
const hoursSaid = (casts: number) => { const m = casts * 2, h = Math.floor(m / 60), r = m % 60; return h ? `${h} hour${h === 1 ? "" : "s"}${r ? ` ${r} minutes` : ""}` : `${m} minutes`; };

// ── reading ──
const blocks = new Map<number, Promise<R.Block>>();
const block = (h: number) => {
  let b = blocks.get(h);
  if (!b) { b = fetch(`${net.node}/block/height/${h}`).then(r => r.json()).then(j => { if (!j.hash) throw new Error("no block"); return { hash: String(j.hash), time: Number(j.header.time) }; }); b.catch(() => blocks.delete(h)); blocks.set(h, b); }
  return b;
};

let W: World | null = null;
let tip = 0, sitRecs: R.Rec[] = [], chopRecs: R.Rec[] = [], keepRecs: R.Rec[] = [], sayRecs: R.Rec[] = [], C: R.Coast | null = null;
let picked: { x: number; y: number } | null = null, sitting = false, inspecting: string | null = null; // sitting: a sit on its way out
const scene = createScene($("scene") as HTMLCanvasElement, R.world);

const OFFLINE = "Couldn't reach the network just now. It tries again by itself.";
let misses = 0;
async function refresh() {
  try {
    W = await loadWorld(net as any, block, "stillwater");
    tip = W.tip; sitRecs = W.sits; chopRecs = W.chops; keepRecs = W.keeps; sayRecs = W.says.filter(r => r.author && R.parseSay(r.text));
    C = W.coast;
    banner($("news"), W.messages, tip, a => who(a));
    $("shoal").hidden = W.eventNow !== "shoal";
    await update(); drawTab(); drawTalk(); celebrate();
    keepSafe($("keepsafe"), me, { who: "You", game: "Stillwater and Lamplight", file: "stillwater-lamplight.txt", show: myXp() + myWcXp() > 0 });
    misses = 0; if ($("said").textContent === OFFLINE) say("");
  } catch (e) {
    // one miss is nothing (it tries again by itself); say so only when it keeps missing
    console.error(e);
    if (++misses >= 3) say(OFFLINE);
  }
}

// ── you, and everyone by the water and in the woods ──
const myXp = () => C?.xpOf(mine, tip) ?? 0;
const myLevel = () => R.levelFor(myXp());
const myWcXp = () => C?.wcXpOf(mine, tip) ?? 0;
const myWcLevel = () => R.levelFor(myWcXp());
const myCookXp = () => C?.cookXpOf(mine, tip) ?? 0;
const myCookLevel = () => R.levelFor(myCookXp());
// cooked fish ready for Lamplight: what you've cooked, less what your descents took
const foodHave = () => Math.max(0, (C?.foodOf(mine, tip).length ?? 0) - (W?.gos ?? []).filter(g => g.author?.toLowerCase() === mine).reduce((n, g) => n + (W!.deep.food.get(g.id.toLowerCase())?.length ?? 0), 0));
const pendingSit = () => sitRecs.find(s => s.pending && s.author?.toLowerCase() === mine && R.parseSit(s.text));
const pendingChop = () => chopRecs.find(s => s.pending && s.author?.toLowerCase() === mine && R.parseChop(s.text));
const pending = () => pendingSit() ?? pendingChop();
const mySitting = () => C?.sittings.filter(s => s.by === mine && s.valid).sort((x, y) => y.height - x.height)[0];
const myChopping = () => C?.choppings.filter(s => s.by === mine && s.valid).sort((x, y) => y.height - x.height)[0];
const active = (s?: { height: number; end: number }) => !!s && s.end > s.height && s.end >= tip;
// torches you have for Lamplight: what your logs make, less what your descents took
const torchesHave = () => Math.max(0, Math.floor((C?.logsOf(mine, tip) ?? 0) / TORCH_LOGS) - (W?.gos ?? []).filter(g => g.author?.toLowerCase() === mine).reduce((n, g) => n + (W!.deep.torches.get(g.id.toLowerCase()) ?? 0), 0));
const RED = [216, 72, 58] as any;
// everyone in their own colours, wearing what they've earned (the same look as in Lamplight)
const dressed = (p: Person): Person => { const look = W?.look(p.key!); return look ? { ...p, look, color: look.coat } : { ...p, color: tintRGB(p.key!) }; };
function people(): Person[] {
  const out: Person[] = [];
  const latestOf = (by: string) => [...(C?.sittings ?? []), ...(C?.choppings ?? [])].filter(x => x.by === by && x.valid).sort((x, y) => y.height - x.height)[0];
  for (const s of [...(C?.sittings ?? []), ...(C?.choppings ?? [])]) if (s.valid && s.end >= tip && s.height < tip && latestOf(s.by) === s)
    out.push(dressed({ key: s.by, spot: s.spot, self: s.by === mine, color: RED, chop: "tree" in s }));
  const p = pending();
  if (p) {
    const sp = (R.parseSit(p.text) ?? R.parseChop(p.text))!;
    out.splice(0, out.length, ...out.filter(x => !x.self));
    out.push(dressed({ key: mine, spot: { x: sp.x, y: sp.y }, self: true, color: RED, chop: !!R.parseChop(p.text) }));
  }
  return out;
}

// the levels in the corner of the scene
function hud() {
  $("hudcook").hidden = !myCookXp();
  for (const [xp, badge, track, row] of [[myXp(), "hudlevel", "hudbar", "hudfish"], [myWcXp(), "wclevel", "wcbar", "hudwood"], [myCookXp(), "cklevel", "ckbar", "hudcook"]] as const) {
    const l = R.levelFor(xp), lo = R.xpForLevel(l), hi = R.xpForLevel(l + 1);
    $(badge).textContent = String(l);
    ($(track) as HTMLElement).style.width = l >= 99 ? "100%" : `${((xp - lo) / (hi - lo)) * 100}%`;
    $(row).title = l >= 99 ? `${num(xp)} experience` : `${num(xp)} experience. ${num(hi - xp)} to level ${l + 1}`;
  }
}

// ── what's happening: one line inside the game, and what you caught under it ──
const decided = new Set<string>(JSON.parse(store.get("coast.decided") ?? "[]"));
const decide = (k: string) => { decided.add(k); store.set("coast.decided", JSON.stringify([...decided].slice(-2000))); };
const isKept = (sit: string, h: number) => keepRecs.some(k => k.author?.toLowerCase() === mine && (() => { const p = R.parseKeep(k.text); return p && p.sit === sit.toLowerCase() && p.heights.includes(h); })());
const seenOf = (s: { id: string; height: number }) => Math.max(s.height, +(store.get(`coast.seen.${s.id}`) ?? 0));
const setSeen = (s: { id: string; height: number }, h: number) => store.set(`coast.seen.${s.id}`, String(Math.max(h, seenOf(s))));
let lastBlockSeen = 0, lastWoodSeen = 0, barKey = "", haulOpen = false;
const bar = (key: string, html: string) => {
  const el = $("bar");
  if (key !== barKey) { el.classList.remove("got"); void el.offsetWidth; if (key.startsWith("catch")) el.classList.add("got"); }
  barKey = key; el.innerHTML = html;
};
async function castsOf(s: R.Sitting, from: number, to: number) {
  const out: { h: number; c: Catch | null }[] = [];
  const hs: number[] = []; for (let h = to; h > from; h--) hs.push(h);
  for (let i = 0; i < hs.length; i += 24) out.push(...await Promise.all(hs.slice(i, i + 24).map(async h => ({ h, c: await R.castWith(s, h, block).catch(() => null) }))));
  return out;
}
const treeSaid = (k: TreeKind) => k.name === "birch" ? "Quick to fell, and good for a start." : k.name === "oak" ? "Slow and steady, and worth the work." : k.name === "willow" ? "By the water. Soft wood, and plenty of it." : "Old and dark and very slow. The best wood there is.";
const torchSaid = (n: number) => n ? `That's ${n} torch${n === 1 ? "" : "es"} for Lamplight.` : `Every ${TORCH_LOGS} logs make a torch for Lamplight.`;

let shownLevel = 0, shownWc = 0, shownCook = 0;
async function update() {
  scene.setPeople(people()); hud();
  const lvl = myLevel(), wl = myWcLevel();
  if (shownLevel && lvl > shownLevel && !haulOpen) { floatUp([[`Fishing level ${lvl}`, "lvl"]]); sound.level(); }
  if (shownWc && wl > shownWc && !haulOpen) { floatUp([[`Woodcutting level ${wl}`, "lvl"]]); sound.level(); }
  const kl = myCookLevel();
  if (shownCook && kl > shownCook && !haulOpen) { floatUp([[`Cooking level ${kl}`, "lvl"]]); sound.level(); }
  shownLevel = lvl; shownWc = wl; shownCook = kl;
  // fish you put on the fire, once the post is in: cooked or burnt, over your head
  const mineCooked = (C?.cooked ?? []).filter(c => c.by === mine), upto = +(store.get("coast.cookedupto") ?? -1);
  const fresh = upto < 0 ? [] : mineCooked.filter(c => c.landed > upto);
  if (mineCooked.length) store.set("coast.cookedupto", String(Math.max(upto, ...mineCooked.map(c => c.landed))));
  else if (upto < 0) store.set("coast.cookedupto", "0");
  if (fresh.length && !haulOpen) {
    scene.cook(); sound.sizzle();
    const ok = fresh.filter(c => !c.burnt), burnt = fresh.length - ok.length;
    const xp = ok.reduce((n, c) => n + R.XP_COOK[rarity(c.catch.species)], 0);
    floatUp([[ok.length ? `${ok.length} fish cooked` : "Burnt", ok.length ? "fish uncommon" : "fish junk"], ...(burnt && ok.length ? [[`${burnt} burnt`, "fish junk"] as [string, string]] : []), ...(xp ? [[`+${num(xp)} xp`, "xp"] as [string, string]] : [])]);
  }
  const s = mySitting(), c = myChopping(), p = pending();
  // a haul waiting: casts you haven't seen, from a sitting you can still keep from
  if (s && !haulOpen && tip > seenOf(s) + 3 && tip <= s.end + R.KEEP_WITHIN && seenOf(s) < s.end) {
    const last = Math.min(tip, s.end);
    shownLevel = 0; // the haul shows its own level-ups
    return openHaul(s, seenOf(s), last, await castsOf(s, seenOf(s), last));
  }
  // and logs you haven't seen come in
  if (c && !haulOpen && tip > seenOf(c) + 3 && tip <= c.end + R.KEEP_WITHIN && seenOf(c) < c.end && R.logsBy(c, Math.min(tip, c.end)) > R.logsBy(c, seenOf(c))) {
    shownWc = 0;
    return openWoodHaul(c, seenOf(c), Math.min(tip, c.end));
  }
  if (inspecting) {
    const k = inspecting, l = W?.look(k), total = [C?.xpOf(k, tip) ?? 0, C?.wcXpOf(k, tip) ?? 0, C?.cookXpOf(k, tip) ?? 0].reduce((n, x) => n + R.levelFor(x), 0);
    const many = (W?.deep.ages.length ?? 1) > 1;
    const pieces = Object.values(l?.wear ?? {}).map(p => p!.cape ? `the ${p!.name}` : (() => { const c = copiesOf(p!.name); return `${c === 1 ? "the" : a(p!.name).split(" ")[0]} ${p!.name}${c === 1 ? ", the only one" : `, one of ${c}`}${many ? `, from the ${ordinalWord(ageOfId(p!.id))} deep` : ""}`; })());
    const wearing = pieces.length ? ` Wearing ${pieces.length > 1 ? `${pieces.slice(0, -1).join("; ")} and ${pieces[pieces.length - 1]}` : pieces[0]}.` : "";
    bar(`look${k}`, `<div class="text"><b>${esc(Who(k))}.</b> <span>Total level ${total}.${esc(wearing)}</span></div><button class="quiet" id="lookdone">Close</button>`);
    $("lookdone").onclick = () => { inspecting = null; update(); };
    return;
  }
  if (sitting) { bar("sitting", `<div class="text"><b class="working">On your way</b> <span>Getting ready.</span></div>`); return; }
  if (p) {
    const chop = R.parseChop(p.text), sp = (R.parseSit(p.text) ?? chop)!;
    scene.focus(sp.x, sp.y); scene.pick(null);
    bar("pending", chop
      ? `<div class="text"><b class="working">Getting to work</b> <span>Usually a minute or two. Then every few minutes is a log, even with this page closed.</span></div>`
      : `<div class="text"><b class="working">Settling in</b> <span>Usually a minute or two. Then every couple of minutes is a cast, even with this page closed.</span></div>`);
    drawLog(null); return;
  }
  const busy = active(s) ? "fishing" : active(c) ? "chopping" : "";
  // somewhere picked: water to fish, or a tree to chop (moving on from where you are, if you're busy)
  if (picked || !busy) {
    lastBlockSeen = 0; lastWoodSeen = 0;
    scene.pick(picked);
    const stay = busy ? `<button class="quiet" id="stay">Stay ${busy === "fishing" ? "fishing" : "chopping"}</button>` : "";
    const moving = busy ? ` You'll stop ${busy} where you are.` : "";
    const tree = picked && R.world.tree(picked.x, picked.y);
    if (picked && tree) {
      scene.focus(picked.x, picked.y);
      if (myWcLevel() < tree.level) bar("locked", `<div class="text"><b>${esc(cap(a(tree.name)))}.</b> <span>Chopping it needs woodcutting level ${tree.level}. You're level ${myWcLevel()}. Birches are open to everyone.</span></div>${stay}`);
      else {
        bar("pickedtree", `<div class="text"><b>${esc(cap(a(tree.name)))}.</b> <span>${esc(treeSaid(tree))}${moving}</span></div>${stay}<button class="quiet" id="sithour">An hour</button><button id="sitnight">Chop for the night</button>`);
        const spot = picked;
        $("sithour").onclick = () => chopDown(spot, 1);
        $("sitnight").onclick = () => chopDown(spot, R.MAX_HOURS);
      }
    } else if (picked) {
      scene.focus(picked.x, picked.y);
      const w = waterOf(R.world, picked.x, picked.y), need = R.levelNeeded(picked.x, picked.y);
      if (myLevel() < need) bar("locked", `<div class="text"><b>${esc(cap(WATER_NAME[w]))}.</b> <span>Fishing here needs level ${need}. You're level ${myLevel()}. The shallows are open to everyone.</span></div>${stay}`);
      else {
        bar("picked", `<div class="text"><b>${esc(cap(WATER_NAME[w]))}.</b> <span>${esc(waterSaid(w))}${moving}</span></div>${stay}<button class="quiet" id="sithour">An hour</button><button id="sitnight">Sit for the night</button>`);
        const spot = picked;
        $("sithour").onclick = () => sitDown(spot, 1);
        $("sitnight").onclick = () => sitDown(spot, R.MAX_HOURS);
      }
    } else bar("find", `<div class="text">Tap the water near the shore to fish, or a tree to chop. <span>Either way it carries on while you're away.</span></div>`);
    if ($("stay")) $("stay").onclick = () => { picked = null; update(); };
    if (!busy) showPack([], 0);
    drawLog(null);
    return;
  }
  if (busy === "chopping") return chopping(c!);
  scene.focus(s!.spot.x, s!.spot.y); scene.pick(null);
  const last = Math.min(tip, s!.end);
  const casts = await castsOf(s!, Math.max(s!.height, last - 30), last);
  setSeen(s!, last); // you're watching
  if (lastBlockSeen && last > lastBlockSeen) {
    // each new cast over your head: the experience, and whatever bit
    casts.filter(x => x.h > lastBlockSeen).reverse().slice(-4).forEach((x, i) => setTimeout(() => {
      const c = x.c;
      floatUp(c ? [[c.species.junk ? cap(a(c.species.name)) : `${cap(c.species.name)} ${cm(c.cm)}`, `fish ${rarity(c.species)}`], [`+${R.XP_CAST} xp`, "xp"]] : [[`+${R.XP_CAST} xp`, "xp"]]);
    }, i * 1100));
    if (casts[0]?.c) { scene.bite(); sound.bite(); }
  }
  lastBlockSeen = last;
  const open = casts.filter(x => x.c && !x.c.species.junk && !isKept(s!.id, x.h) && !decided.has(`${s!.id}:${x.h}`));
  const now = open[0];
  if (now) {
    const c = now.c!, same = C!.kept.filter(x => x.catch.species.name === c.species.name);
    const best = same.reduce((m, x) => Math.max(m, x.catch.cm), 0);
    const note = c.specimen ? "A specimen." : !same.length ? "Nobody has kept one yet." : best && c.cm > best ? "Bigger than any kept so far." : `${cap(rarity(c.species))}.`;
    bar(`catch${now.h}`, `<img class="fishpic" src="${fishImage(c.species.name, sizeOf(c))}" alt=""><div class="text"><b>${esc(cap(a(c.species.name)))}, ${cm(c.cm)}.</b> <span>${note}</span></div><button class="quiet" id="letgo">Let it go</button><button class="quiet" id="cookit">Cook it</button><button id="keep">Keep it, the ${R.ordinal(same.length + 1)} ever</button>`);
    $("letgo").onclick = () => { decide(`${s!.id}:${now.h}`); update(); };
    $("cookit").onclick = () => keep(s!, [], true, [now.h]);
    $("keep").onclick = () => keep(s!, [now.h]);
  } else {
    bar(`wait`, `<div class="text"><b>Fishing ${esc(WATER_NAME[waterOf(R.world, s!.spot.x, s!.spot.y)])}.</b></div>`);
  }
  // the pack: what bit this time, and the time left
  const bites = casts.filter(x => x.c && !x.c.species.junk).length;
  const best = casts.find(x => x.c && !x.c.species.junk)?.c;
  showPack([slot(best ? `<img src="${fishImage(best.species.name, 0.6)}" alt="">` : FISH_ICON, bites, "Fish in the last hour"), slot(FOOD_ICON, foodHave(), "Cooked fish for Lamplight")], s!.end, s!.height);
  drawLog({ sit: s!.id, casts: casts.filter(x => x !== now) });
}
// ── the pack, in the corner: what you've got this time, and a clock for the time left ──
const px = (rows: string[], pal: Record<string, string>) => `<svg viewBox="0 0 ${rows[0].length} ${rows.length}" shape-rendering="crispEdges" aria-hidden="true">${rows.flatMap((r, y) => [...r].map((c, x) => c === "." ? "" : `<rect x="${x}" y="${y}" width="1" height="1" fill="${pal[c]}"/>`)).join("")}</svg>`;
const LOG_ICON = px(["..........", "..........", ".bbbbbbbo.", "bBBBBBBBoy", "bBbBBbBBoy", "bBBBBBBBoy", ".bbbbbbbo.", ".........."], { b: "#5b3e2b", B: "#7a5232", o: "#c9a36a", y: "#e6c98f" });
const TORCH_ICON = px(["...r...", "..ryr..", "..ryyr.", "..ryr..", "...b...", "...b...", "...b...", "...b...", "...b..."], { r: "#f08436", y: "#f8d35e", b: "#6b4a30" });
const FOOD_ICON = px(["..........", "...ddd....", "..dbbbd.d.", ".dbbwbbdd.", ".dbbbbbdd.", "..dbbbd.d.", "...ddd....", "pppppppppp", ".pppppppp."], { d: "#6b3a1c", b: "#b0652e", w: "#f3e2b8", p: "#c9d0d4" });
const FISH_ICON = px([".........", "..sss..s.", ".sssss.ss", "sesssssss", ".sssss.ss", "..sss..s.", "........."], { s: "#9fb0b0", e: "#14232a" });
const slot = (icon: string, n: number, title: string) => ({ icon, n, title });
let packEnd = 0, packEndAt = 0, packWas = "", packTotal = 1;
function showPack(items: { icon: string; n: number; title: string }[], end: number, from = end - R.MAX_HOURS * R.SIT_BLOCKS) {
  packTotal = Math.max(1, (end - from) * 2);
  const el = $("pack");
  if (!items.length) { el.hidden = true; packEnd = 0; return; }
  el.hidden = false;
  if (end !== packEnd || Math.abs(Date.now() + (end - tip) * 120_000 - packEndAt) > 5 * 60_000) packEndAt = Date.now() + Math.max(0, end - tip) * 120_000;
  packEnd = end;
  const key = items.map(i => i.n).join(",");
  el.innerHTML = `<div class="slot clock" title="Time left"><i></i><span id="packclock"></span></div>${items.map((i, k) => `<div class="slot${packWas && packWas.split(",")[k] !== String(i.n) ? " got" : ""}" title="${esc(i.title)}">${i.icon}<b>${num(i.n)}</b></div>`).join("")}`;
  packWas = key;
  tickClock();
}
// the time left, ticking down between blocks (a block is about two minutes)
function tickClock() {
  const el = document.getElementById("packclock"); if (!el) return;
  const ms = Math.max(0, packEndAt - Date.now()), m = Math.ceil(ms / 60_000), total = packTotal;
  el.textContent = m ? `${Math.floor(m / 60)}:${String(m % 60).padStart(2, "0")}` : "Done";
  (el.previousElementSibling as HTMLElement).style.setProperty("--left", `${Math.min(100, (m / total) * 100)}%`);
}
setInterval(tickClock, 15_000);
// chopping, while you watch: a log every few blocks, rising over your head
function chopping(c: R.Chopping) {
  scene.focus(c.spot.x, c.spot.y); scene.pick(null);
  const last = Math.min(tip, c.end);
  setSeen(c, last);
  if (lastWoodSeen && last > lastWoodSeen) {
    const got: number[] = []; for (let h = lastWoodSeen + 1; h <= last; h++) if (R.logAt(c, h)) got.push(h);
    got.slice(-4).forEach((_, i) => setTimeout(() => floatUp([[`${cap(c.tree.name)} log`, "fish uncommon"], [`+${num(c.tree.xp)} xp`, "xp"]]), i * 1100));
    if (got.length) { scene.bite(); sound.chop(); }
  }
  lastWoodSeen = last;
  bar("chop", `<div class="text"><b>Chopping ${esc(a(c.tree.name))}.</b></div>`);
  showPack([slot(LOG_ICON, R.logsBy(c, last), "Logs this time"), slot(TORCH_ICON, torchesHave(), "Torches for Lamplight")], c.end, c.height);
  $("log").innerHTML = "";
}
function drawLog(h: { sit: string; casts: { h: number; c: Catch | null }[] } | null) {
  const got = h ? h.casts.filter(x => x.c) : [];
  $("log").innerHTML = got.slice(0, 8).map(x => {
    const c = x.c!, k = isKept(h!.sit, x.h);
    const fate = c.species.junk ? "" : k ? " <em>kept</em>" : decided.has(`${h!.sit}:${x.h}`) ? ", let go" : "";
    return `<li class="r-${rarity(c.species)}"><b>${esc(cap(a(c.species.name)))}</b>, ${cm(c.cm)}${fate}</li>`;
  }).join("");
}

// ── what rises over your head: experience, a catch, a level ──
function floatUp(lines: [string, string][]) {
  const h = scene.heads().find(x => x.self);
  if (!h || document.hidden) return;
  const el = document.createElement("div");
  el.className = "float";
  for (const [text, kind] of lines) { const l = document.createElement("span"); l.className = kind; l.textContent = text; el.appendChild(l); }
  // over whatever you said, not on top of it
  const over = labels.get(mine)?.offsetHeight ?? 0;
  el.style.left = `${h.x * 100}%`; el.style.top = `calc(${h.y * 100}% - ${over + 4}px)`;
  $("labels").appendChild(el);
  setTimeout(() => el.remove(), 2600);
}

// ── names and words: over each fisher, and the talk under the water ──
const SAY_SHOWN = 15; // blocks a thing said stays over whoever said it (about half an hour)
const lastSaid = (who: string) => sayRecs.filter(r => r.author!.toLowerCase() === who && (r.pending || r.height > tip - SAY_SHOWN)).sort((a, b) => (b.pending ? 1e12 : b.height) - (a.pending ? 1e12 : a.height))[0];
const labels = new Map<string, HTMLElement>();
function drawLabels() {
  const over = $("labels"), seen = new Set<string>();
  for (const h of scene.heads()) {
    if (h.x < -0.05 || h.x > 1.05 || h.y < -0.1 || h.y > 1.1) continue;
    seen.add(h.key);
    let el = labels.get(h.key);
    if (!el) { el = document.createElement("div"); el.className = "label"; over.appendChild(el); labels.set(h.key, el); }
    const said = lastSaid(h.key), html = `${said ? `<span class="bubble">${esc(R.parseSay(said.text)!)}</span>` : ""}${h.self ? "" : `<span class="who">${esc(who(h.key))}</span>`}`;
    if (el.dataset.html !== html) { el.innerHTML = html; el.dataset.html = html; }
    el.style.left = `${h.x * 100}%`; el.style.top = `${h.y * 100}%`;
  }
  for (const [k, el] of labels) if (!seen.has(k)) { el.remove(); labels.delete(k); }
  requestAnimationFrame(drawLabels);
}
requestAnimationFrame(drawLabels);
function drawTalk() {
  const lines = [...sayRecs].sort((a, b) => (a.pending ? 1e12 : a.height) - (b.pending ? 1e12 : b.height)).slice(-30);
  const box = $("talklog"), atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 20;
  box.innerHTML = lines.length ? lines.map(r => `<li${r.pending ? ` class="pending"` : ""}><b style="color:rgb(${(r.author!.toLowerCase() === mine ? [216, 72, 58] : tintRGB(r.author!)).join(",")})">${esc(who(r.author))}</b> ${esc(R.parseSay(r.text)!)}</li>`).join("") : `<li class="quiet">Nobody has said anything yet. Anything you say here stays, and shows over you while you sit.</li>`;
  if (atEnd) box.scrollTop = box.scrollHeight;
}
($("talkform") as HTMLFormElement).addEventListener("submit", async e => {
  e.preventDefault();
  const input = $("talkin") as HTMLInputElement, text = R.parseSay(input.value);
  if (!text) return;
  input.disabled = true;
  try { await write(R.SAY, text); input.value = ""; sound.said(); await refresh(); }
  catch (err: any) { await trouble(err); }
  finally { input.disabled = false; input.focus(); }
});

// ── 99: once, a celebration; and a gold cape on your fisher for everyone to see, for good ──
function celebrate() {
  if (myLevel() < 99 || store.get(`coast.99.${mine}`) || haulOpen) return;
  store.set(`coast.99.${mine}`, "1");
  const el = $("mastery");
  el.innerHTML = `<div class="mastercard"><canvas id="confetti"></canvas><p class="kicker">Mastery</p><div class="ninetynine">99</div><h2>You've mastered fishing</h2><p>The most anyone can be. Your fisher wears the gold cape now, and everyone at the water can see it. It was earned one cast at a time, and nobody can take it away.</p><button id="masterok">Back to the water</button></div>`;
  el.hidden = false; requestAnimationFrame(() => el.classList.add("on"));
  sound.level(); setTimeout(() => sound.best(), 700); setTimeout(() => sound.level(), 1300);
  const cv = $("confetti") as HTMLCanvasElement, g = cv.getContext("2d")!; cv.width = 160; cv.height = 120;
  const bits = Array.from({ length: 70 }, () => ({ x: Math.random() * 160, y: -Math.random() * 120, v: 0.4 + Math.random() * 0.9, c: ["#e8c26a", "#fff3c9", "#d8483a", "#73c3cf", "#7ccf8e"][Math.floor(Math.random() * 5)] }));
  const fall = () => { g.clearRect(0, 0, 160, 120); for (const b of bits) { b.y += b.v; if (b.y > 120) b.y = -4; g.fillStyle = b.c; g.fillRect(Math.round(b.x), Math.round(b.y), 2, 2); } if (!el.hidden) requestAnimationFrame(fall); };
  if (!still) fall();
  $("masterok").onclick = () => { el.classList.remove("on"); setTimeout(() => { el.hidden = true; }, 250); };
}

// ── the haul: what came in while you were away, as an event ──
async function openHaul(s: R.Sitting, from: number, to: number, casts: { h: number; c: Catch | null }[]) {
  haulOpen = true;
  const fish = casts.filter(x => x.c && !x.c.species.junk && !isKept(s.id, x.h)), junk = casts.filter(x => x.c?.species.junk).length;
  const kept = C!.kept;
  // only the biggest of each kind in this haul can be a first or a biggest ever
  const top = new Map<string, number>(); for (const x of fish) top.set(x.c!.species.name, Math.max(top.get(x.c!.species.name) ?? 0, x.c!.cm));
  const note = (c: Catch) => {
    const same = kept.filter(k => k.catch.species.name === c.species.name), best = same.reduce((m, k) => Math.max(m, k.catch.cm), 0);
    if (c.specimen) return "Specimen";
    if (c.cm < top.get(c.species.name)!) return "";
    return !same.length ? "First ever" : c.cm > best ? "Biggest ever" : "";
  };
  const score = (c: Catch) => RANK[rarity(c.species)] * 1000 + (note(c) ? 500 : 0) + sizeOf(c) * 100;
  // the best fifteen, revealed worst first so the best comes last
  const shown = [...fish].sort((x, y) => score(y.c!) - score(x.c!)).slice(0, 15).reverse();
  const rest = fish.filter(x => !shown.includes(x));
  const pick = new Set(shown.filter(x => RANK[rarity(x.c!.species)] >= 3 || note(x.c!)).map(x => x.h));
  const before = C!.xpOf(mine, from), after = C!.xpOf(mine, tip);
  const water = cap(WATER_NAME[waterOf(R.world, s.spot.x, s.spot.y)]);
  const restSaid = (() => { const n = new Map<string, number>(); for (const x of rest) n.set(x.c!.species.name, (n.get(x.c!.species.name) ?? 0) + 1); return [...n].sort((p, q) => q[1] - p[1]).map(([k, v]) => `${v} ${k}`).join(", "); })();
  $("haul").innerHTML = `<div class="haulcard">
    <p class="kicker">${to >= s.end ? "Your time by the water is up" : "While you were away"}</p>
    <h2>${esc(water)}, ${hoursSaid(to - from)}</h2>
    <div class="tally"><div><b id="tcasts">0</b><span>casts</span></div><div><b id="tbites">0</b><span>fish</span></div><div><b id="txp">0</b><span>experience</span></div></div>
    <div class="lvl"><div class="lvlrow"><span>Fishing</span><b id="hlevel">${R.levelFor(before)}</b></div><div class="lvlbar"><i id="hbar"></i></div><p id="levelup" class="levelup" aria-live="polite"></p></div>
    <div class="catches" id="catches"></div>
    ${rest.length || junk ? `<p class="more">${rest.length ? `And ${rest.length} more: ${esc(restSaid)}.` : ""}${junk ? ` And ${junk} bit${junk === 1 ? "" : "s"} of junk.` : ""}</p>` : ""}
    ${fish.length ? `<p class="more">Pick the ones to keep. The rest go on the fire, food for Lamplight.</p>` : ""}
    <div class="haulfoot" id="haulfoot"><button class="quiet" id="letrest">${fish.length ? "Let them all go" : "Back to the water"}</button>${fish.length ? `<button id="keepsel"></button>` : ""}</div>
  </div>`;
  $("haul").hidden = false;
  requestAnimationFrame(() => $("haul").classList.add("on"));
  const keepBtn = $("keepsel") as HTMLButtonElement | null;
  // what goes on the fire: everything not picked, the biggest first (as many as one post holds)
  const toCook = () => fish.filter(x => !pick.has(x.h)).sort((p, q) => q.c!.cm - p.c!.cm).slice(0, R.MAX_KEEP - pick.size).map(x => x.h);
  const label = () => { if (keepBtn) { const k = pick.size, c = toCook().length; keepBtn.textContent = k && c ? `Keep ${k}, cook ${c}` : k ? `Keep ${k}` : `Cook all ${c}`; keepBtn.disabled = !k && !c; } };
  label();
  // the numbers count up, the bar fills, a level at a time
  const fishN = fish.length, castsN = to - from, wait = still ? 0 : 450, dur = still ? 1 : 1700;
  const t0 = performance.now() + wait;
  let lv = R.levelFor(before);
  const tick = (now: number) => {
    const k = Math.max(0, Math.min(1, (now - t0) / dur)), e = 1 - Math.pow(1 - k, 3);
    $("tcasts").textContent = num(castsN * e); $("tbites").textContent = num(fishN * e); $("txp").textContent = `+${num((after - before) * e)}`;
    const xp = before + (after - before) * e, l = R.levelFor(xp), lo = R.xpForLevel(l), hi = R.xpForLevel(l + 1);
    ($("hbar") as HTMLElement).style.width = l >= 99 ? "100%" : `${((xp - lo) / (hi - lo)) * 100}%`;
    $("hlevel").textContent = String(l);
    if (l > lv) { lv = l; sound.level(); const el = $("levelup"); el.textContent = `Level ${l}!${unlock(l)}`; el.classList.remove("pop"); void el.offsetWidth; el.classList.add("pop"); $("hlevel").classList.remove("pop"); void $("hlevel").offsetWidth; $("hlevel").classList.add("pop"); }
    if (k < 1 && $("haul").classList.contains("on")) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
  // then the fish, one at a time
  const box = $("catches");
  shown.forEach((x, i) => {
    const c = x.c!, r = rarity(c.species), n = note(c), last = i === shown.length - 1 && RANK[r] >= 3;
    const el = document.createElement("button");
    el.className = `catch ${r}${pick.has(x.h) ? " picked" : ""}${last ? " best" : ""}`;
    el.setAttribute("aria-pressed", String(pick.has(x.h)));
    el.innerHTML = `<img src="${fishImage(c.species.name, sizeOf(c))}" alt=""><b>${esc(cap(c.species.name))}</b><span>${cm(c.cm)}</span>${n ? `<em>${n}</em>` : `<i>${cap(r)}</i>`}<s></s>`;
    const delay = still ? 0 : wait + dur * 0.6 + i * 110;
    el.style.animationDelay = `${delay}ms`;
    setTimeout(() => { if ($("haul").classList.contains("on")) last ? sound.best() : sound.card(i); }, delay);
    el.onclick = () => { if (pick.has(x.h)) pick.delete(x.h); else if (pick.size < R.MAX_KEEP) pick.add(x.h); el.classList.toggle("picked", pick.has(x.h)); el.setAttribute("aria-pressed", String(pick.has(x.h))); label(); };
    box.appendChild(el);
  });
  $("haulfoot").style.animationDelay = still ? "0ms" : `${wait + dur * 0.6 + shown.length * 110 + 200}ms`;
  const done = () => { setSeen(s, to); for (const x of fish) decide(`${s.id}:${x.h}`); closeHaul(); };
  $("letrest").onclick = done;
  if (keepBtn) keepBtn.onclick = async () => { keepBtn.disabled = true; keepBtn.textContent = "One moment…"; if (await keep(s, [...pick], false, toCook())) done(); else label(); };
}
const unlock = (l: number) => l === 99 ? " You've mastered fishing." : l === R.WATER_LEVEL[REEDS] ? " The reed bed is open to you." : l === R.WATER_LEVEL[LEDGE] ? " The rock ledge is open to you." : l === R.WATER_LEVEL[OPEN] ? " Open water is yours to fish." : l === 99 ? " The most anyone can be." : "";
// logs that came in while you were away: counted up, a level at a time, and what they make below
function openWoodHaul(c: R.Chopping, from: number, to: number) {
  haulOpen = true;
  const logs = R.logsBy(c, to) - R.logsBy(c, from), before = C!.wcXpOf(mine, from), after = C!.wcXpOf(mine, to);
  $("haul").innerHTML = `<div class="haulcard">
    <p class="kicker">${to >= c.end ? "Your time in the woods is up" : "While you were away"}</p>
    <h2>${esc(cap(a(c.tree.name)))}, ${hoursSaid(to - from)}</h2>
    <div class="tally"><div><b id="tcasts">0</b><span>logs</span></div><div><b id="tbites">${torchesHave()}</b><span>torches' worth</span></div><div><b id="txp">0</b><span>experience</span></div></div>
    <div class="lvl"><div class="lvlrow"><span>Woodcutting</span><b id="hlevel">${R.levelFor(before)}</b></div><div class="lvlbar"><i id="hbar"></i></div><p id="levelup" class="levelup" aria-live="polite"></p></div>
    <p class="more">${esc(torchSaid(torchesHave()))}</p>
    <div class="haulfoot" id="haulfoot" style="animation-delay:${still ? 0 : 1900}ms"><button id="letrest">Back to the woods</button></div>
  </div>`;
  $("haul").hidden = false;
  requestAnimationFrame(() => $("haul").classList.add("on"));
  const wait = still ? 0 : 450, dur = still ? 1 : 1700, t0 = performance.now() + wait;
  let lv = R.levelFor(before);
  const tick = (now: number) => {
    const k = Math.max(0, Math.min(1, (now - t0) / dur)), e = 1 - Math.pow(1 - k, 3);
    $("tcasts").textContent = num(logs * e); $("txp").textContent = `+${num((after - before) * e)}`;
    const xp = before + (after - before) * e, l = R.levelFor(xp), lo = R.xpForLevel(l), hi = R.xpForLevel(l + 1);
    ($("hbar") as HTMLElement).style.width = l >= 99 ? "100%" : `${((xp - lo) / (hi - lo)) * 100}%`;
    $("hlevel").textContent = String(l);
    if (l > lv) { lv = l; sound.level(); const el = $("levelup"); const t = R.world.trees.find(x => x.kind.level === l)?.kind; el.textContent = `Level ${l}!${l === 99 ? " You've mastered woodcutting." : t ? ` You can chop ${t.name === "oak" ? "oaks" : t.name === "yew" ? "yews" : "willows"} now.` : ""}`; el.classList.remove("pop"); void el.offsetWidth; el.classList.add("pop"); }
    if (k < 1 && $("haul").classList.contains("on")) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
  sound.chop();
  $("letrest").onclick = () => { setSeen(c, to); closeHaul(); };
}
function closeHaul() { $("haul").classList.remove("on"); setTimeout(() => { $("haul").hidden = true; haulOpen = false; update(); celebrate(); }, still ? 0 : 250); }

// ── choosing a spot ──
($("scene") as HTMLCanvasElement).addEventListener("click", e => {
  const t = scene.at(e.clientX, e.clientY);
  // someone there: a closer look at them
  const at = people().find(q => { const st = standOf(R.world, q); return st.x === t.x && st.y === t.y; });
  if (at) { inspecting = at.key!; return update(); }
  inspecting = null;
  if (sitting || pending()) return;
  picked = castable(R.world, t.x, t.y) || R.world.tree(t.x, t.y) ? t : null;
  update();
});
const mapDlg = $("mapdlg") as HTMLDialogElement;
$("openmap").onclick = () => { drawMap($("map") as HTMLCanvasElement, R.world, people(), picked, myLevel()); mapDlg.showModal(); };
$("closemap").onclick = () => mapDlg.close();
($("map") as HTMLCanvasElement).addEventListener("click", e => {
  const c = $("map") as HTMLCanvasElement, b = c.getBoundingClientRect();
  const x = Math.floor((e.clientX - b.left) / b.width * (c.width / 6)), y = Math.floor((e.clientY - b.top) / b.height * (c.height / 6));
  if (sitting || !(castable(R.world, x, y) || R.world.tree(x, y)) || pending()) { scene.focus(x, y); mapDlg.close(); return; }
  picked = { x, y }; mapDlg.close(); update();
});

// ── writing ──
const sitDown = (spot: { x: number; y: number }, hours: number) => goTo(R.SIT, R.sitText(spot.x, spot.y, hours));
const chopDown = (spot: { x: number; y: number }, hours: number) => goTo(R.CHOP, R.chopText(spot.x, spot.y, hours));
async function goTo(topic: string, text: string) {
  if (sitting) return;
  sitting = true; update();
  try { await write(topic, text); picked = null; }
  catch (e: any) { await trouble(e); }
  finally { sitting = false; }
  await refresh();
}
async function keep(s: R.Sitting, heights: number[], refreshAfter = true, cook: number[] = []): Promise<boolean> {
  try {
    await write(R.KEEP, R.cookText(s.id, heights.slice(0, R.MAX_KEEP), cook.slice(0, R.MAX_KEEP - heights.length)));
    for (const h of [...heights, ...cook]) decide(`${s.id}:${h}`);
    sound.kept();
    if (refreshAfter && heights.length) { const c = await R.castWith(s, heights[0], block).catch(() => null); if (c) floatUp([[`+${num(R.XP_KEEP[rarity(c.species)])} xp`, "xp big"]]); }
    if (cook.length) scene.cook();
    say("");
    if (refreshAfter) await refresh();
    return true;
  } catch (e: any) { await trouble(e); return false; }
}
// anything the writer didn't already say: in plain words, never the raw error
async function trouble(e: any) {
  if (e?.handled) return;
  console.error(e);
  say("That didn't go through. Nothing was spent. Try again in a minute.");
}

// ── the hiscores, on their own page (#records) ──
let tab = "overall";
const route = () => { const rec = location.hash === "#records"; $("game").hidden = rec; $("recordsview").hidden = !rec; document.body.classList.toggle("records", rec); if (rec) drawTab(); scrollTo(0, 0); };
addEventListener("hashchange", route);
document.querySelectorAll<HTMLButtonElement>("[data-tab]").forEach(b => b.onclick = () => { tab = b.dataset.tab!; drawTab(); });
function drawTab() {
  if ($("recordsview").hidden) return;
  document.querySelectorAll<HTMLButtonElement>("[data-tab]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.tab === tab)));
  const kept = C?.kept ?? [], b = R.boards(kept), fishers = (C?.fishers ?? []).map(f => ({ f, xp: C!.xpOf(f, tip) })).sort((x, y) => y.xp - x.xp);
  // overall: every skill's level added up (the experience breaks a tie)
  const everyone = [...new Set([...(C?.fishers ?? []), ...(C?.choppers ?? []), ...(C?.cooks ?? [])])].map(f => {
    const xs = [C!.xpOf(f, tip), C!.wcXpOf(f, tip), C!.cookXpOf(f, tip)];
    return { f, xs, total: xs.reduce((n, x) => n + R.levelFor(x), 0), xp: xs.reduce((n, x) => n + x, 0) };
  }).sort((x, y) => y.total - x.total || y.xp - x.xp);
  const top = b.overall[0];
  const rank = (i: number) => `<td class="rank r${i + 1}">${i + 1}</td>`;
  const pic = (name: string, size = 0.5) => `<img class="tpic" src="${fishImage(name, size)}" alt="">`;
  if (tab === "overall") {
    $("tabview").innerHTML = everyone.length ? `<table><thead><tr><th>#</th><th class="l">Name</th><th>Total</th><th>Fishing</th><th>Woodcutting</th><th>Cooking</th><th>Experience</th></tr></thead><tbody>${everyone.map((x, i) =>
      `<tr${x.f === mine ? ` class="me"` : ""}>${rank(i)}<td class="l name">${esc(Who(x.f))}</td><td class="lvlcell">${x.total}</td>${x.xs.map(v => `<td>${R.levelFor(v)}</td>`).join("")}<td>${num(x.xp)}</td></tr>`).join("")}</tbody></table>` : `<p class="empty">Nobody is on the board yet. The first name here is still free.</p>`;
  } else if (tab === "fishing") {
    $("tabview").innerHTML = fishers.length ? `<table><thead><tr><th>#</th><th class="l">Name</th><th>Level</th><th>Experience</th><th>Kept</th></tr></thead><tbody>${fishers.map((x, i) =>
      `<tr${x.f === mine ? ` class="me"` : ""}>${rank(i)}<td class="l name">${esc(Who(x.f))}</td><td class="lvlcell">${R.levelFor(x.xp)}</td><td>${num(x.xp)}</td><td>${kept.filter(k => k.by === x.f).length}</td></tr>`).join("")}</tbody></table>` : `<p class="empty">Nobody has fished here yet. The first name on this board is still free.</p>`;
  } else if (tab === "woodcutting") {
    const cutters = (C?.choppers ?? []).map(f => ({ f, xp: C!.wcXpOf(f, tip), logs: C!.logsOf(f, tip) })).sort((x, y) => y.xp - x.xp);
    $("tabview").innerHTML = cutters.length ? `<table><thead><tr><th>#</th><th class="l">Name</th><th>Level</th><th>Experience</th><th>Logs</th></tr></thead><tbody>${cutters.map((x, i) =>
      `<tr${x.f === mine ? ` class="me"` : ""}>${rank(i)}<td class="l name">${esc(Who(x.f))}</td><td class="lvlcell">${R.levelFor(x.xp)}</td><td>${num(x.xp)}</td><td>${num(x.logs)}</td></tr>`).join("")}</tbody></table>` : `<p class="empty">Nobody has chopped a tree yet. The birches by the fire are a good place to start.</p>`;
  } else if (tab === "cooking") {
    const cooks = (C?.cooks ?? []).map(f => ({ f, xp: C!.cookXpOf(f, tip), n: C!.cooked.filter(c => c.by === f && !c.burnt).length, burnt: C!.cooked.filter(c => c.by === f && c.burnt).length })).sort((x, y) => y.xp - x.xp);
    $("tabview").innerHTML = cooks.length ? `<table><thead><tr><th>#</th><th class="l">Name</th><th>Level</th><th>Experience</th><th>Cooked</th><th>Burnt</th></tr></thead><tbody>${cooks.map((x, i) =>
      `<tr${x.f === mine ? ` class="me"` : ""}>${rank(i)}<td class="l name">${esc(Who(x.f))}</td><td class="lvlcell">${R.levelFor(x.xp)}</td><td>${num(x.xp)}</td><td>${num(x.n)}</td><td>${num(x.burnt)}</td></tr>`).join("")}</tbody></table>` : `<p class="empty">Nobody has cooked a fish yet. Whatever you don't keep can go on the fire.</p>`;
  } else if (tab === "biggest") {
    $("tabview").innerHTML = b.overall.length ? `<table><thead><tr><th>#</th><th class="l">Fish</th><th>Size</th><th class="l">Caught by</th><th>When</th></tr></thead><tbody>${b.overall.map((k, i) =>
      `<tr${k.by === mine ? ` class="me"` : ""}>${rank(i)}<td class="l name">${pic(k.catch.species.name, sizeOf(k.catch))}${esc(cap(k.catch.species.name))}${k.catch.specimen ? ` <span class="tag">specimen</span>` : ""}</td><td>${cm(k.catch.cm)}</td><td class="l name">${esc(Who(k.by))}</td><td>${day(k.at)}</td></tr>`).join("")}</tbody></table>` : `<p class="empty">Nothing kept yet. The biggest of everything is still out there.</p>`;
  } else {
    $("tabview").innerHTML = `<table><thead><tr><th class="l">Fish</th><th>Kept</th><th>Biggest</th><th class="l">By</th><th class="l">First by</th></tr></thead><tbody>${b.species.map(s =>
      `<tr class="${s.count ? "" : "unclaimed"}"><td class="l name">${pic(s.species.name)}${esc(cap(s.species.name))} <span class="dot ${rarity(s.species)}"></span></td><td>${s.count || ""}</td><td>${s.biggest ? cm(s.biggest.catch.cm) : ""}</td><td class="l name">${s.biggest ? esc(Who(s.biggest.by)) : `<span class="muted">Never kept</span>`}</td><td class="l name">${s.first ? esc(Who(s.first.by)) : ""}</td></tr>`).join("")}</tbody></table>`;
  }
}
void FISH;

if (me.kept && !me.doorway) welcome(net as any, me, INVITES).catch(() => {});
sound.sea(); sound.button($("sound") as HTMLButtonElement);
// the first time here: what this is, and a spot to start from
const HELLO = {
  key: "stillwater", kicker: "Welcome to", title: "Stillwater", button: "Find a spot",
  lead: "A coast everyone fishes together. Nobody runs it, and what you catch is yours for good.",
  steps: [
    ["Pick a spot", "Tap the water near the shore to fish, or a tree to chop. The shallows and the birches are open to everyone; the rest opens as your levels grow."],
    ["Stay for an hour, or the night", "Every couple of minutes you cast, or every few a log comes free, even with this page closed. Getting started takes a minute or two."],
    ["Come back to your haul", "Keep the best, and cook the rest on the fire: food to take down into Lamplight. What you keep is numbered and yours for good, and your levels only ever go up."],
  ] as [string, string][],
  note: "Starting is free.",
  colors: LOOK,
};
// a spot in the shallows near the fire, ready to sit at
const firstSpot = () => {
  let best: { x: number; y: number } | null = null, bd = 1e9;
  for (let y = 0; y < 40; y++) for (let x = 0; x < 60; x++) if (castable(R.world, x, y) && waterOf(R.world, x, y) === SHALLOWS) { const d = Math.hypot(x - R.world.fire.x, y - R.world.fire.y); if (d < bd) { bd = d; best = { x, y }; } }
  return best;
};
const startHere = () => { if (!active(mySitting()) && !active(myChopping()) && !pending() && !picked) { picked = firstSpot(); update(); } };
hello(HELLO, startHere);
$("howto").onclick = e => { e.preventDefault(); hello(HELLO, startHere, true); };
route(); update();
await refresh();
setInterval(refresh, 20_000);
