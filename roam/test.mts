// Roam's checks: the sim plays the same every time, inputs survive being written down, and a save
// checks out (or doesn't) by playing it again
import * as S from "./src/sim";
import { encode, decode, saveText, toRecords, fromRecords, tidyNote } from "./src/log";
import { groupsBy, walk, seedOf, hashText, GRACE, type Row } from "./src/chain";
import { masteryOf } from "./src/capes";
let f = 0; const ok = (c: boolean, m: string) => { console.log(`${c ? "ok  " : "FAIL"} ${m}`); if (!c) f++; };
const w = S.theWorld();
ok(w.camps.length === 5 && w.trees.length > 300 && w.herbs.length > 10, `the world: ${w.camps.length} campfires, ${w.trees.length} trees, ${w.herbs.length} herbs`);
// a wandering player: a direction now and then, acting on what's around
function wander(seed: string, ticks: number) {
  const s = S.start(S.NEW_PLAYER, seed), r = S.rngOf("1234abcd"), evs: S.Ev[] = [];
  while (s.tick < ticks) {
    const now: S.Ev[] = [];
    if (s.tick % 17 === 0 && S.roll(r, 3) === 0) now.push({ t: s.tick, k: "dir", d: S.roll(r, 9) });
    if (s.tick % 23 === 0 && S.roll(r, 4) === 0) now.push({ t: s.tick, k: "act" });
    evs.push(...now); S.step(s, now);
  }
  return { s, evs };
}
const seed = "ab".repeat(32);
const a = wander(seed, 6000);
const b = S.replay(S.NEW_PLAYER, seed, a.evs, 6000);
ok(JSON.stringify(a.s.you) === JSON.stringify(b.you) && a.s.x === b.x && a.s.y === b.y, "played again from its inputs, five minutes come out exactly the same");
ok(JSON.stringify(decode(encode(a.evs))) === JSON.stringify(a.evs), `inputs survive being written down (${a.evs.length} inputs in ${encode(a.evs).length} characters)`);
const c = S.replay(S.NEW_PLAYER, "cd".repeat(32), a.evs, 6000);
ok(JSON.stringify(c.you) !== JSON.stringify(a.s.you), "the same inputs in another session's world come out differently");
const recs = toRecords("x1", saveText(77, "abc123", a.s.you, a.evs)), back = fromRecords(recs.reverse());
ok(!!back && back.block === 77 && back.before === "abc123" && JSON.stringify(back.evs) === JSON.stringify(a.evs) && JSON.stringify(back.you) === JSON.stringify(a.s.you), `a save as ${recs.length} records reads back, in any order`);
ok(fromRecords(recs.slice(1)) === null, "a save with a record missing doesn't read");
const lie = { ...a.s.you, logs: a.s.you.logs + 50 };
ok(JSON.stringify(S.replay(S.NEW_PLAYER, seed, a.evs, 6000).you) !== JSON.stringify(lie), "claiming more than you got doesn't check out");
ok(S.levelOf(0) === 1 && S.levelOf(S.xpFor(50)) === 50 && S.levelOf(S.xpFor(99)) === 99, "levels follow Fathom's curve");

// tapping something: you find your way round whatever's between, and get on with it
{
  const s0 = S.start(S.NEW_PLAYER, seed), px = s0.x / S.U, py = s0.y / S.U;
  const nearest = w.trees.map((t, i) => ({ i, d: (t.x - px) ** 2 + (t.y - py) ** 2 })).sort((a, b) => a.d - b.d).slice(0, 40);
  let got = 0, held = 0;
  for (const { i } of nearest) {
    const s = S.start(S.NEW_PLAYER, seed);
    let done = false;
    S.step(s, [{ t: 0, k: "on", id: S.idOf.tree(s, i) }]);
    for (let k = 0; k < 1500 && !done; k++) { S.step(s, []); if (s.fx.some(f => f.kind === "chop") || s.task?.kind === "fight") done = true; s.fx.length = 0; }
    if (done) got++; else if (!s.task) held++;
  }
  ok(got === nearest.length, `tap any of the ${nearest.length} nearest trees and you get there and chop it (${got} reached, ${held} given up on)`);
  // something there's no way to: you stop trying
  const s = S.start(S.NEW_PLAYER, seed);
  const lost = w.trees.findIndex(t => S.pathTo(s, t.x, t.y).length === 0 && Math.abs(t.x - px) + Math.abs(t.y - py) > 6);
  if (lost >= 0) {
    S.step(s, [{ t: 0, k: "on", id: S.idOf.tree(s, lost) }]);
    for (let k = 0; k < 3000 && s.task?.kind === "chop"; k++) S.step(s, []);
    ok(s.task?.kind !== "chop", "tap something there's no way to, and you stop trying after a moment");
  }
  // bitten while standing about: you fight back by yourself
  const f = S.start(S.NEW_PLAYER, seed), foe = f.foes.slice().sort((a, b) => ((a.x - f.x) ** 2 + (a.y - f.y) ** 2) - ((b.x - f.x) ** 2 + (b.y - f.y) ** 2))[0];
  S.step(f, [{ t: 0, k: "to", x: Math.floor(foe.x / S.U), y: Math.floor(foe.y / S.U) }]);
  let back = false;
  for (let k = 0; k < 2400 && !back; k++) { S.step(f, []); if (f.fx.some(e => e.kind === "hurt" || e.kind === "dodge") && f.task?.kind === "fight") back = true; f.fx.length = 0; }
  ok(back, "a creature goes for you while you stand about, and you fight back without being told");
}

// a felled tree is a stump you can stand on, and it doesn't grow back around you
{
  const s = S.start(S.NEW_PLAYER, seed), px = s.x / S.U, py = s.y / S.U, c = w.camps[0];
  const i = w.trees.map((t, i) => ({ i, d: (t.x - px) ** 2 + (t.y - py) ** 2 })).sort((a, b) => a.d - b.d)[0].i, t = w.trees[i], id = S.idOf.tree(s, i);
  for (let k = 0; k < 60000 && s.treeBack[i] <= s.tick; k++) { S.step(s, s.task ? [] : [{ t: s.tick, k: "on", id }]); s.fx.length = 0; }
  const felled = s.treeBack[i] > s.tick;
  // step onto it: a path there stops beside it, so walk the last of the way by hand
  const onIt = () => Math.floor(s.x / S.U) === t.x && Math.floor(s.y / S.U) === t.y, cx = t.x * S.U + S.U / 2, cy = t.y * S.U + S.U / 2;
  for (let k = 0; k < 200 && (Math.abs(s.x - cx) > 30 || Math.abs(s.y - cy) > 30); k++) {
    const dx = Math.sign(Math.abs(cx - s.x) > 30 ? cx - s.x : 0), dy = Math.sign(Math.abs(cy - s.y) > 30 ? cy - s.y : 0), d = [[0, 0], [0, -1], [1, -1], [1, 0], [1, 1], [0, 1], [-1, 1], [-1, 0], [-1, -1]].findIndex(v => v[0] === dx && v[1] === dy);
    S.step(s, [{ t: s.tick, k: "dir", d }]);
  }
  S.step(s, [{ t: s.tick, k: "dir", d: 0 }]);
  const on = onIt();
  for (let k = 0; k < S.TPS * 150; k++) { S.step(s, []); s.fx.length = 0; }
  const held = s.treeBack[i] > s.tick && onIt();
  S.step(s, [{ t: s.tick, k: "to", x: c.x, y: c.y + 1 }]);
  for (let k = 0; k < 600; k++) S.step(s, []);
  const home = S.atCamp(s) >= 0;
  for (let k = 0; k < S.TPS * 4; k++) S.step(s, []);
  ok(felled && on && held && home && s.treeBack[i] <= s.tick, "stand on a stump as long as you like: it grows back once you've walked off, never around you");
}

// the rest of the loop: ore from the rock, things made at a fire, tonics, and giving to a camp
{
  const s = S.start({ ...S.NEW_PLAYER, xp: [0, 0, 0, 0, 0, 0], gear: [0, 0, 0], gave: [0, 0, 0, 0, 0] }, seed), c = w.camps[0], px = s.x / S.U, py = s.y / S.U;
  const vi = w.veins.map((v, i) => ({ i, d: (v.x - px) ** 2 + (v.y - py) ** 2 })).filter(v => v.d > 30).sort((a, b) => a.d - b.d)[0].i, id = S.idOf.vein(s, vi);
  for (let k = 0; k < 40000 && s.you.ore < 8; k++) { S.step(s, s.task || s.veinBack[vi] > s.tick ? [] : [{ t: s.tick, k: "on", id }]); s.fx.length = 0; }
  ok(w.veins.length > 30 && s.you.ore >= 8 && S.levelOf(s.you.xp[2]) > 1, `tap a vein and you walk to the rock and mine it (${w.veins.length} veins on the island; 8 ore in ${(s.tick / S.TPS / 60).toFixed(1)} minutes)`);
  // nothing's made away from a fire, or without what it takes
  s.you.logs = 4;
  S.step(s, [{ t: s.tick, k: "make", what: 0 }]);
  const away = s.you.gear[0] === 0 && S.atCamp(s) < 0;
  S.step(s, [{ t: s.tick, k: "to", x: c.x, y: c.y + 1 }]);
  for (let k = 0; k < 3000 && (s.path.length || S.atCamp(s) < 0); k++) S.step(s, []);
  S.step(s, [{ t: s.tick, k: "make", what: 1 }]);   // tools want 6 logs: there are 4
  const short = s.you.gear[1] === 0;
  S.step(s, [{ t: s.tick, k: "make", what: 0 }]);
  ok(away && short && s.you.gear[0] === 1 && s.you.ore === 0 && s.you.logs === 0, "a blade is made at a fire from what you carry, and only there, and only if you carry enough");
  // herbs into a tonic; drunk by itself when a fight's going badly
  s.you.herbs = 5; S.step(s, [{ t: s.tick, k: "make", what: 3 }, { t: s.tick, k: "make", what: 3 }, { t: s.tick, k: "make", what: 3 }]);
  ok(s.you.tonics === 2 && s.you.herbs === 1, "two herbs make a tonic");
  // giving: what you carry, to the camp you're at, counted by what it's worth
  s.you.logs = 30; s.you.hides = 2;
  S.step(s, [{ t: s.tick, k: "give", what: 0, n: 20 }, { t: s.tick, k: "give", what: 3, n: 50 }]);
  ok(s.you.logs === 10 && s.you.hides === 0 && s.you.gave[0] === 26 && S.campStage(59) === 0 && S.campStage(60) === 1 && S.campStage(1e6) === 4, "what's given to a camp leaves your pack and is counted to that camp (no more than you carry)");
  const far = S.start({ ...structuredClone(s.you), hp: 3 }, seed); far.x = far.px = 20 * S.U; far.y = far.py = 20 * S.U;
  S.step(far, []);
  ok(far.you.tonics === 1 && far.you.hp > 3, "hurt and away from a fire, you drink a tonic without being told");
  const evs: S.Ev[] = [{ t: 3, k: "make", what: 2 }, { t: 9, k: "give", what: 1, n: 1234 }, { t: 9, k: "on", id: S.idOf.vein(s, w.veins.length - 1) }];
  ok(JSON.stringify(decode(encode(evs))) === JSON.stringify(evs) && JSON.stringify(S.unpackPlayer(S.packPlayer(s.you))) === JSON.stringify(s.you), "making, giving and all you carry survive being written down");
  // a better blade and armour tell in a fight: a wolf that sees off a newcomer falls to someone kitted out
  const duel = (gear: [number, number, number], sd: string) => { const d = S.start({ ...S.NEW_PLAYER, gear, xp: [0, 0, 0, 0, 0, 0], gave: [0, 0, 0, 0, 0] }, sd), wolf = d.foes.find(f => f.kind === "wolf" && !d.foes.some(g => g !== f && Math.abs(g.x - f.x) + Math.abs(g.y - f.y) < 10 * S.U))!; d.you.hp = S.maxHp(d.you); d.x = d.px = wolf.x + 300; d.y = d.py = wolf.y; S.step(d, [{ t: 0, k: "on", id: wolf.id }]); for (let k = 0; k < 1500 && !wolf.dead && !d.deaths; k++) S.step(d, []); return !!wolf.dead && !d.deaths ? 1 : 0; };
  const seeds = ["11", "22", "33", "44", "55", "66", "77", "88"].map(x => x.repeat(32)), bare = seeds.reduce((n, sd) => n + duel([0, 0, 0], sd), 0), kitted = seeds.reduce((n, sd) => n + duel([2, 0, 2], sd), 0);
  ok(bare <= 3 && kitted === seeds.length, `a wolf mostly sees off a newcomer (${bare} of ${seeds.length} won); with an iron blade and a hide coat it loses every time`);
}

// fishing from the sand, where nothing hunts you; the catch cooked at a fire; a meal eaten as you go
{
  const s = S.start({ ...S.NEW_PLAYER, xp: [0, 0, 0, 0, 0, 0], gear: [0, 0, 0], gave: [0, 0, 0, 0, 0] }, seed), c = w.camps[1], near = w.spots.map((v, i) => ({ i, d: (v.x - c.x) ** 2 + (v.y - c.y) ** 2 })).sort((a, b) => a.d - b.d)[0].i, v = w.spots[near];
  s.x = s.px = (v.x + v.fx) * S.U + S.U / 2; s.y = s.py = (v.y + v.fy) * S.U + S.U / 2;
  const hp = s.you.hp;
  for (let k = 0; k < 30000 && s.you.fish < 5; k++) { S.step(s, s.task || s.spotBack[near] > s.tick ? [] : [{ t: s.tick, k: "on", id: S.idOf.spot(s, near) }]); s.fx.length = 0; }
  ok(w.spots.length > 30 && s.you.fish >= 5 && S.levelOf(s.you.xp[4]) > 1 && s.you.hp === hp && !s.deaths, `tap the ripples and you fish from the sand, where nothing comes for you (${w.spots.length} places on the island; 5 fish in ${(s.tick / S.TPS / 60).toFixed(1)} minutes)`);
  // cooked at a fire: all of the catch at once, some of it burnt
  S.step(s, [{ t: s.tick, k: "make", what: 4 }]);
  const raw = s.you.fish; s.x = s.px = w.camps[1].x * S.U + S.U / 2; s.y = s.py = (w.camps[1].y + 1) * S.U + S.U / 2;
  S.step(s, [{ t: s.tick, k: "make", what: 4 }]);
  ok(raw >= 5 && s.you.fish === 0 && s.you.meals > 0 && s.you.meals <= raw && s.you.xp[5] > 0, `the catch is cooked at a fire and only there (${s.you.meals} of ${raw} came out right)`);
  // out and hurt: a meal goes down by itself and mends a little at a time
  const meals = s.you.meals; s.you.hp = 6; s.x = s.px = 20 * S.U; s.y = s.py = 20 * S.U; s.you.tonics = 0;
  S.step(s, []); const ate = s.you.meals === meals - 1 && s.fx.some(f => f.kind === "eat"); for (let k = 0; k < S.TPS * 5; k++) { S.step(s, []); s.fx.length = 0; }
  ok(ate && s.you.hp >= 9, "hurt and away from a fire, you eat a meal as you go, and it mends you a little at a time");
  const evs: S.Ev[] = [{ t: 2, k: "make", what: 4 }, { t: 5, k: "give", what: 4, n: 9 }, { t: 9, k: "on", id: S.idOf.spot(s, w.spots.length - 1) }];
  ok(JSON.stringify(decode(encode(evs))) === JSON.stringify(evs) && JSON.stringify(S.unpackPlayer(S.packPlayer(s.you))) === JSON.stringify(s.you), "fishing, cooking and the catch survive being written down");
}

// winter: a stretch played in winter can turn up a hat, once in a long while; out of winter, never
{
  const fishFor = (winter: number, sd: string) => { const s = S.start(S.NEW_PLAYER, sd, winter), v = w.spots[3]; s.x = s.px = (v.x + v.fx) * S.U + S.U / 2; s.y = s.py = (v.y + v.fy) * S.U + S.U / 2; for (let k = 0; k < 400000 && !s.you.hat; k++) { S.step(s, s.task || s.spotBack[3] > s.tick ? [] : [{ t: s.tick, k: "on", id: S.idOf.spot(s, 3) }]); s.fx.length = 0; } return s.you; };
  let hat = 0, none = 0, tries = 0;
  for (const sd of ["a1", "b2", "c3", "d4", "e5", "f6", "17", "28"].map(x => x.repeat(32))) { tries++; const y = fishFor(2026, sd); if (y.hat) { hat = y.hat; none = fishFor(0, sd).hat; break; } }
  ok(hat === 2026 && none === 0, `fishing through a winter turns up that winter's hat in the end (after ${tries} long sit${tries === 1 ? "" : "s"}); the same sit out of winter, never`);
}

// a traveller's saves make a chain anyone can walk; notes ride along in them
{
  // blocks two minutes apart
  const hashAt = async (h: number) => (h * 2654435761 % 4294967296).toString(16).padStart(64, "a"), blockAt = async (h: number) => ({ hash: await hashAt(h), time: h * 120 });
  // a short outing: chop the nearest tree for a while, walk back to the fire, save
  const outing = (from: S.Player, sd: string, ticks: number) => {
    const s = S.start(from, sd), evs: S.Ev[] = [], say = (e: S.Ev) => { evs.push(e); return [e]; };
    const px = s.x / S.U, py = s.y / S.U, tree = w.trees.map((t, i) => ({ i, d: (t.x - px) ** 2 + (t.y - py) ** 2 })).sort((a, b) => a.d - b.d)[0].i, c = w.camps[from.camp];
    S.step(s, say({ t: 0, k: "on", id: S.idOf.tree(s, tree) }));
    while (s.tick < ticks) S.step(s, []);
    S.step(s, say({ t: s.tick, k: "to", x: c.x, y: c.y + 1 }));
    while (s.path.length || S.atCamp(s) < 0) S.step(s, []);
    S.step(s, say({ t: s.tick, k: "save" }));
    return { evs, you: structuredClone(s.you) };
  };
  // a save: an outing with dice from `block`, following the save before, landing in the block `land`
  type At = { you: S.Player; before: string; block: number };
  const put = async (rows: Row[], who: string, at: At, ticks: number, land: number, note = "", block = Math.max(at.block, land - 40), o: Partial<Row> = {}): Promise<At> => {
    const sd = await seedOf(await hashAt(block), who, at.before), out = outing(at.you, sd, ticks), text = saveText(block, at.before, out.you, out.evs, note), tag = (await hashText(`${sd}|${text}`)).slice(0, 12);
    toRecords(tag, text).forEach((t, i) => rows.push({ id: `${tag}${i}`, text: t, height: land, time: land * 120, author: who, ...o }));
    return { you: out.you, before: tag, block };
  };
  const NEW: At = { you: S.NEW_PLAYER, before: "", block: 0 };
  const who = "0x" + "7a".repeat(20), rows: Row[] = [];
  let at = NEW, h = 1000;
  for (const [k, note] of [[0, ""], [1, "  The pond east of here\nis worth the walk.  "], [2, ""]] as const) { at = await put(rows, who, at, 500 + k * 300, h, note); h += 50; }
  const groups = groupsBy(rows).get(who)!;
  const all = await walk(who, groups, 5000, blockAt);
  ok(all.journeys.length === 3 && all.journeys.every(j => j.good) && JSON.stringify(all.you) === JSON.stringify(at.you) && all.you.logs > 0 && all.before === at.before, `a traveller's three saves check out in order (${all.you.logs} logs by the end, checked in ${all.ms.toFixed(0)} ms)`);
  ok(all.journeys[1].note === "The pond east of here is worth the walk." && all.journeys[0].note === "", "a note pinned up with a save comes through, tidied to one line");
  ok(tidyNote("x".repeat(500)).length === 120 && tidyNote(" \u0007 ") === "", "notes are kept short, and nothing but text");
  // carry on from the second save: only the third is played again, and the answer is the same
  const part = await walk(who, groups, 5000, blockAt, { tag: all.journeys[1].tag, you: all.journeys[1].you, block: all.journeys[1].block, began: all.began!, spent: all.journeys[0].ticks + all.journeys[1].ticks });
  ok(part.journeys.length === 1 && JSON.stringify(part.you) === JSON.stringify(all.you) && part.before === all.before, "walked again from a point already checked, only what's new is played, to the same end");
  // a save that claims more than was done is passed over, and the traveller stays where the last good one left them
  const lied = rows.map(r => ({ ...r })); const bad = fromRecords(groups[2].rows.map(r => r.text))!;
  const text = saveText(bad.block, bad.before, { ...bad.you, logs: bad.you.logs + 99 }, bad.evs);
  lied.filter(r => r.text.startsWith(`roam ${groups[2].tag} `)).forEach(r => { r.text = toRecords(groups[2].tag, text)[0]; });
  const caught = await walk(who, groupsBy(lied).get(who)!, 5000, blockAt);
  ok(!caught.journeys[2].good && JSON.stringify(caught.you) === JSON.stringify(all.journeys[1].you), "a save claiming more than was done is passed over");
  // one that hasn't landed yet waits, and nothing is built on it
  const early = await walk(who, groupsBy(rows.map((r, i) => i === rows.length - 1 ? { ...r, pending: true } : r)).get(who)!, 5000, blockAt);
  ok(early.journeys.length === 2 && early.waiting?.tag === groups[2].tag, "a save still on its way waits its turn");
  // whether a stretch was played in winter is the dice's block's say: late December by its clock, and it was
  const dec = Date.UTC(2026, 11, 24) / 1000, snowy = "0x" + "2a".repeat(20), sr: Row[] = [];
  await put(sr, snowy, NEW, 300, 6000);
  const cold = await walk(snowy, groupsBy(sr).get(snowy)!, 9000, async h => ({ hash: await hashAt(h), time: dec + h * 120 }));
  ok(all.journeys.every(j => j.winter === 0) && cold.journeys[0].winter === 2026 && cold.journeys[0].good, "a stretch whose dice came from a block in late December was played in winter, and everyone checking knows it");
  // nobody waits for a save to land: the next can be written straight after, and even land in the same block.
  // Each says which it follows, so they're read in the right order whatever the block says
  const quick = "0x" + "3b".repeat(20), qr: Row[] = [];
  let q = await put(qr, quick, NEW, 300, 3000); q = await put(qr, quick, q, 300, 3000, "", 2990); q = await put(qr, quick, q, 300, 3000, "", 2990);
  const fast = await walk(quick, groupsBy(qr).get(quick)!, 5000, blockAt);
  ok(fast.journeys.length === 3 && fast.journeys.every(j => j.good) && JSON.stringify(fast.you) === JSON.stringify(q.you), "three saves written one straight after another, landing in the same block, all count, in the order they were made");
  // the block a stretch's dice came from: there before the save landed, and no older than the last one's
  const odd = async (block: number) => { const a = "0x" + "4c".repeat(20), r: Row[] = []; let x = await put(r, a, NEW, 300, 4000, "", 3990); x = await put(r, a, x, 300, 4050, "", block); return (await walk(a, groupsBy(r).get(a)!, 5000, blockAt)).journeys.map(j => j.good).join(); };
  ok(await odd(4040) === "true,true" && await odd(4051) === "true,false" && await odd(3980) === "true,false", "dice from a block that came after the save landed, or from one older than the last stretch's, don't count");
  // a save can't hold more play than there's been time for: three hours and a bit as someone's first
  // save is passed over; the same length of play after a short first save, landing that long after it, counts
  const long = GRACE * S.TPS + 400, one = async (addr: string, first: boolean) => {
    const rs: Row[] = []; let x = NEW, land = 2000;
    if (!first) { x = await put(rs, addr, x, 400, land); land += Math.ceil(long / S.TPS / 120); }
    await put(rs, addr, x, long, land);
    return walk(addr, groupsBy(rs).get(addr)!, 9000, blockAt);
  };
  const tooSoon = await one("0x" + "5c".repeat(20), true), inTime = await one("0x" + "6d".repeat(20), false);
  ok(tooSoon.journeys.length === 1 && !tooSoon.journeys[0].good && tooSoon.spent === 0, "three hours and more of play as a first save is passed over: there hasn't been the time for it");
  ok(inTime.journeys.length === 2 && inTime.journeys.every(j => j.good), "the same play, after a first save and with the time gone by, counts");
}
// The rules can be added to without a save already made reading differently: a save names its rules,
// is played again under those, and each set may only be named in its own time.
{
  const w2 = S.theWorld(), c0 = w2.camps[0], fierceNear = (rules: number) => ["11", "22", "33", "44", "55", "66"].reduce((n, sd) => n + S.start(S.NEW_PLAYER, sd.repeat(32), 0, rules).foes.filter(f => f.kind !== "slime" && Math.abs(f.home[0] - c0.x) + Math.abs(f.home[1] - c0.y) < 24).length, 0);
  ok(fierceNear(1) > 0 && fierceNear(2) === 0, `under the second rules nothing fiercer than a slime lives near Heartfire (under the first, ${fierceNear(1)} did over six journeys)`);
  // the longest run of strokes at a tree without a log, over a long sit
  const driest = (rules: number, sd: string) => { const s = S.start(S.NEW_PLAYER, sd, 0, rules), i = w2.trees.map((t, i) => ({ i, d: Math.abs(t.x - c0.x) + Math.abs(t.y - c0.y) })).sort((a, b) => a.d - b.d)[0].i; let dry = 0, worst = 0;
    for (let k = 0; k < 24000; k++) { S.step(s, s.task || s.path.length || s.treeBack[i] > s.tick ? [] : [{ t: s.tick, k: "on", id: S.idOf.tree(s, i) }]); for (const f of s.fx) { if (f.kind === "chop") worst = Math.max(worst, ++dry); if (f.kind === "log") dry = 0; } s.fx.length = 0; s.you.hp = 10; }
    return worst; };
  const seeds = ["a1", "b2", "c3", "d4"].map(x => x.repeat(32)), v1 = Math.max(...seeds.map(sd => driest(1, sd))), v2 = Math.max(...seeds.map(sd => driest(2, sd)));
  ok(v2 <= 6 && v1 > 6, `under the second rules a log comes at the latest on the sixth stroke (the longest wait under the first: ${v1} strokes)`);
  const you = { ...S.NEW_PLAYER, logs: 3 }, plain = saveText(77, "ab12", you, [], "", 1), second = saveText(77, "ab12", you, [], "", 2);
  ok(plain.startsWith("25.ab12~") && second.startsWith("25.ab12.2~") && fromRecords(toRecords("t1", plain))!.rules === 1 && fromRecords(toRecords("t2", second))!.rules === 2 && fromRecords(toRecords("t3", saveText(77, "", you, [], "", 2)))!.rules === 2,
    "a save names the rules it was played under; the first rules go unnamed, as every save made under them was");
  // one short stretch, played under each rules and saved saying so (or saying otherwise), with dice from a block before or after the first rules' time ran out
  const hashAt = async (h: number) => (h * 2654435761 % 4294967296).toString(16).padStart(64, "b"), LATE = Date.UTC(2026, 11, 3) / 1000;
  const one = async (played: number, named: number, time0: number) => {
    const addr = "0x" + "5d".repeat(20), block = 500, sd = await seedOf(await hashAt(block), addr, ""), s = S.start(S.NEW_PLAYER, sd, 0, played), i = w2.trees.map((t, i) => ({ i, d: Math.abs(t.x - c0.x) + Math.abs(t.y - c0.y) })).sort((a, b) => a.d - b.d)[0].i, evs: S.Ev[] = [];
    for (let k = 0; k < 1500; k++) { const now: S.Ev[] = k === 5 ? [{ t: s.tick, k: "on", id: S.idOf.tree(s, i) }] : k === 1499 ? [{ t: s.tick, k: "save" }] : []; evs.push(...now); S.step(s, now); s.fx.length = 0; }
    const text = saveText(block, "", s.you, evs, "", named), tag = (await hashText(`${sd}|${text}`)).slice(0, 12);
    const rows = toRecords(tag, text).map((t, k) => ({ id: `${tag}${k}`, text: t, height: 520, time: time0 + 520 * 120, author: addr }));
    return (await walk(addr, groupsBy(rows).get(addr)!, 9000, async h => ({ hash: await hashAt(h), time: time0 + h * 120 }))).journeys[0];
  };
  const early = LATE - 30 * 86400, late = LATE + 86400;
  const a = await one(1, 1, early), b = await one(1, 1, late), c = await one(2, 2, early), d = await one(2, 2, late), e = await one(2, 1, early), f3 = await one(2, 3, late);
  ok(a.good && !b.good, "a stretch under the first rules counts while their time lasts, and not once it's up");
  ok(c.good && d.good, "a stretch under the second rules counts, then and after");
  ok(!e.good && !f3.good, "a stretch played under one set of rules and saved as another doesn't count; nor does one naming rules there aren't");
}

// mastery capes are read off the levels: one skill at 99, its cape; several, the mastery cape; all six, the Fathom cape
{
  const top = S.xpFor(99), xp = (which: number[]) => [0, 1, 2, 3, 4, 5].map(i => which.includes(i) ? top : top - 1);
  ok(masteryOf(xp([])) === null && masteryOf(xp([4]))!.name === "Fishing cape" && masteryOf(xp([1, 4]))!.name === "Mastery cape" && masteryOf(xp([1, 4]))!.hem.length === 2 && masteryOf(xp([0, 1, 2, 3, 4, 5]))!.name === "Fathom cape",
    "a skill at 99 gives its cape; more than one, the mastery cape; all six, the Fathom cape; one short of 99, nothing");
}

// Saves from before there were hats. These three were written by the build that first went live (a bot's:
// woodcutting, then fishing and cooking, then a walk and a gift to the fire), and are kept here as they
// were: whatever changes after, what people have already saved has to go on counting.
{
  const plain = S.packPlayer({ ...S.NEW_PLAYER, logs: 7 }), hatted = S.packPlayer({ ...S.NEW_PLAYER, logs: 7, hat: 2026 });
  ok(plain.split(".").length === 24 && hatted.split(".").length === 25 && JSON.stringify(S.unpackPlayer(plain)) === JSON.stringify({ ...S.NEW_PLAYER, logs: 7 }) && S.unpackPlayer(hatted)!.hat === 2026, "a traveller with no hat is written down as before there were hats; a hat is one number more");
  const addr = "0xe07f53b12f888d10c35e7d8c87049202098c7520", then: [number, string][] = [[39752, "roam 711f3b1dfb83 1/1 ui4.~0.a.0.j0.0.0.0.0.e.0.0.0.0.0.0.0.0.0.g.0.0.0.0.0~AOIt9SOI5h0BOJL6XOJK-POIt5zBOI5wxBOJKhNMA0AvkBG0AQAS"], [40820, "roam 0bf03cf96b98 1/1 uo6.711f3b1dfb83~2.b.5k.j0.0.0.sw.gu.7.0.0.0.0.0.o.0.0.0.g.0.0.0.0.4~AOSBwVMBHBH7DOSBmGMBHBHmDOSBiGOSB8ZOR_cOR9iBOR6wmBOR6slBOR5s3BOR2lGOR2nkBOR16vBORz_JMBGAd8FC4AS"], [41900, "roam 2ee23c871a43 1/1 vhu.0bf03cf96b98~0.c.88.1t6.0.0.sw.gu.e.0.0.0.0.0.o.0.0.0.1u.0.0.0.0.6~AOGWgSOA12BOGx9bOHXjYOHY6gBOGxmhBOHX_oBOHYlPOHYwWOGxuaOHX4TMA0AvrDG0AyAS~SGVsbG8gZnJvbSB0aGUgbWlkZGxlIGZpcmUu"]];
  const rows = then.map(([height, text], i) => ({ id: `old${i}`, text, author: addr, height, time: 1_700_000_000 + height * 120 }));
  const old = await walk(addr, groupsBy(rows as any).get(addr)!, 60000, async h => ({ hash: (h * 2654435761 % 4294967296).toString(16).padStart(64, "a"), time: 1_700_000_000 + h * 120 }));
  ok(old.journeys.length === 3 && old.journeys.every(j => j.good) && then.every(([, t]) => / 1\/1 /.test(t) && t.split(" ")[3].split("~")[1].split(".").length === 24) && S.levelOf(old.you.xp[4]) > 1 && S.levelOf(old.you.xp[5]) > 1,
    "three saves written before there were hats still count, played again by today's rules (fishing and cooking among them)");
}
if (f) { console.log(`${f} failed`); process.exit(1); }
console.log("all roam checks passed");
