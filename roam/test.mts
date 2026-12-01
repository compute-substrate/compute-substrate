// Roam's checks: the sim plays the same every time, inputs survive being written down, and a save
// checks out (or doesn't) by playing it again
import * as S from "./src/sim";
import { SITE, LONG, HALF, GROUND, LODGE, wallAt, onGround, insideAt } from "./src/precinct";
import { encode, decode, saveText, saveDense, toRecords, fromRecords, tidyNote } from "./src/log";
import * as D from "./src/dense";
import * as H from "../games/history";
import { groupsBy, walk, seedOf, hashText, GRACE, deedsOf, memoryOf, type Row } from "./src/chain";
import { masteryOf } from "./src/capes";
let f = 0; const ok = (c: boolean, m: string) => { console.log(`${c ? "ok  " : "FAIL"} ${m}`); if (!c) f++; };
// (the clock of the made-up network these checks run on, where nothing else is said: the first of December 2026, when the rules as they are now may be played under)
const EPOCH = Date.UTC(2026, 11, 1) / 1000;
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
  // (not the ones that stood where the cathedral's ground is now: those are gone)
  const nearest = w.trees.map((t, i) => ({ i, d: (t.x - px) ** 2 + (t.y - py) ** 2 })).filter(({ i }) => !onGround(w.trees[i].x, w.trees[i].y)).sort((a, b) => a.d - b.d).slice(0, 40);
  let got = 0, held = 0;
  for (const { i } of nearest) {
    // (someone who can chop anything: old trees ask for some skill)
    const s = S.start({ ...S.NEW_PLAYER, xp: [0, S.xpFor(S.NEEDS), 0, 0, 0, 0] }, seed);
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
  // (a wolf: slimes only fight back)
  const f = S.start(S.NEW_PLAYER, seed), foe = f.foes.filter(x => x.kind === "wolf").sort((a, b) => ((a.x - f.x) ** 2 + (a.y - f.y) ** 2) - ((b.x - f.x) ** 2 + (b.y - f.y) ** 2))[0];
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
  // (over enough islands that the dice even out: eight were too few to tell a third from a half)
  const seeds = Array.from({ length: 40 }, (_, i) => (i * 7919 + 13).toString(16).padStart(4, "0").repeat(16)).filter(sd => S.start(S.NEW_PLAYER, sd).foes.some((f, _i, all) => f.kind === "wolf" && !all.some(g => g !== f && Math.abs(g.x - f.x) + Math.abs(g.y - f.y) < 10 * S.U)));
  const bare = seeds.reduce((n, sd) => n + duel([0, 0, 0], sd), 0), kitted = seeds.reduce((n, sd) => n + duel([2, 0, 2], sd), 0);
  ok(seeds.length > 30 && bare * 5 < seeds.length * 2 && kitted === seeds.length, `a wolf mostly sees off a newcomer (${bare} of ${seeds.length} won); with an iron blade and a hide coat it loses every time`);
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
  const fishFor = (winter: number, sd: string) => { const s = S.start(S.NEW_PLAYER, sd, winter, 3), v = w.spots[3]; s.x = s.px = (v.x + v.fx) * S.U + S.U / 2; s.y = s.py = (v.y + v.fy) * S.U + S.U / 2; for (let k = 0; k < 400000 && !s.you.hat; k++) { S.step(s, s.task || s.spotBack[3] > s.tick ? [] : [{ t: s.tick, k: "on", id: S.idOf.spot(s, 3) }]); s.fx.length = 0; } return s.you; };
  let hat = 0, none = 0, tries = 0;
  for (const sd of ["a1", "b2", "c3", "d4", "e5", "f6", "17", "28"].map(x => x.repeat(32))) { tries++; const y = fishFor(2026, sd); if (y.hat) { hat = y.hat; none = fishFor(0, sd).hat; break; } }
  ok(hat === 2026 && none === 0, `fishing through a winter turns up that winter's hat in the end (after ${tries} long sit${tries === 1 ? "" : "s"}); the same sit out of winter, never`);
}

// a traveller's saves make a chain anyone can walk; notes ride along in them
{
  // blocks two minutes apart
  const hashAt = async (h: number) => (h * 2654435761 % 4294967296).toString(16).padStart(64, "a"), blockAt = async (h: number) => ({ hash: await hashAt(h), time: EPOCH + h * 120 });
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
    toRecords(tag, text).forEach((t, i) => rows.push({ id: `${tag}${i}`, text: t, height: land, time: EPOCH + land * 120, author: who, ...o }));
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
  // (what the rules are told of when a stretch begins is its winter, or from the fourth rules the time itself: either way, this is what they make of it)
  const winterIn = (j: { winter: number; rules: number }) => S.start(S.NEW_PLAYER, "ab".repeat(32), j.winter, j.rules).winter;
  ok(all.journeys.every(j => winterIn(j) === 0) && winterIn(cold.journeys[0]) === 2026 && cold.journeys[0].good, "a stretch whose dice came from a block in late December was played in winter, and everyone checking knows it");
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
  const one = async (played: number, named: number, time0: number, landed?: number) => {
    const addr = "0x" + "5d".repeat(20), block = 500, sd = await seedOf(await hashAt(block), addr, ""), s = S.start(S.NEW_PLAYER, sd, 0, played), i = w2.trees.map((t, i) => ({ i, d: Math.abs(t.x - c0.x) + Math.abs(t.y - c0.y) })).sort((a, b) => a.d - b.d)[0].i, evs: S.Ev[] = [];
    for (let k = 0; k < 1500; k++) { const now: S.Ev[] = k === 5 ? [{ t: s.tick, k: "on", id: S.idOf.tree(s, i) }] : k === 1499 ? [{ t: s.tick, k: "save" }] : []; evs.push(...now); S.step(s, now); s.fx.length = 0; }
    const text = saveText(block, "", s.you, evs, "", named), tag = (await hashText(`${sd}|${text}`)).slice(0, 12);
    const rows = toRecords(tag, text).map((t, k) => ({ id: `${tag}${k}`, text: t, height: 520, time: time0 + 520 * 120, author: addr }));
    // (`landed`: the clock of the block the save landed in, when that's not simply a little after the dice's)
    return (await walk(addr, groupsBy(rows).get(addr)!, 9000, async h => ({ hash: await hashAt(h), time: landed !== undefined && h >= 520 ? landed : time0 + h * 120 }))).journeys[0];
  };
  const early = LATE - 30 * 86400, late = LATE + 86400, NEW = S.RULES, DEC = (d: number) => Date.UTC(2026, 11, d) / 1000;
  const a = await one(1, 1, early), b = await one(1, 1, late), c = await one(2, 2, early), d = await one(2, 2, late), e = await one(2, 1, early), f3 = await one(3, 9, late), g = await one(3, 3, early), h = await one(3, 3, late), g4 = await one(4, 4, DEC(1)), h4 = await one(4, 4, late);
  ok(a.good && !b.good && c.good && !d.good && g.good && !h.good && g4.good && !h4.good, "a stretch under rules that have closed (the first four) counts while their time lasts, and not once it's up");
  const n0 = await one(NEW, NEW, early), n1 = await one(NEW, NEW, DEC(1)), n2 = await one(NEW, NEW, late), n3 = await one(NEW, NEW, late + 400 * 86400);
  ok(NEW === 6 && !n0.good && n1.good && n2.good && n3.good, "a stretch under the newest rules counts from the day they came, and for good");
  // (the sixth changed nothing anyone could gain by, so the fifth wasn't closed for it)
  const f5 = await one(5, 5, DEC(1)), l5 = await one(5, 5, late + 400 * 86400);
  ok(f5.good && l5.good, "and one under the fifth goes on counting beside it: a page opened before the cathedral came loses nothing");
  ok(!e.good && !f3.good, "a stretch played under one set of rules and saved as another doesn't count; nor does one naming rules there aren't");
  // closed rules can't be played on under by going on naming a block from before they closed: the save has to have landed within a few days of it
  const soon = await one(3, 3, DEC(1), DEC(6)), never = await one(3, 3, DEC(1), DEC(8)), old4 = await one(4, 4, DEC(1), DEC(40)), new5 = await one(NEW, NEW, DEC(1), DEC(40));
  ok(soon.good && !never.good && !old4.good && new5.good, "and a save under closed rules counts only if it landed within a few days of their closing, whatever block it says its dice came from");
}

// the third rules: old trees and rich veins ask for some skill; what's caught, picked and dug gets better
// as you do; and now and then, something rare
{
  const old = w.trees.findIndex(t => t.big), young = w.trees.findIndex(t => !t.big), rich = w.veins.findIndex(v => v.rich);
  const tap = (xp: number[], id: (s: S.Session) => number, rules = 3) => { const s = S.start({ ...S.NEW_PLAYER, xp: xp as any }, seed, 0, rules); S.step(s, [{ t: 0, k: "on", id: id(s) }]); return { task: !!s.task, said: s.fx.find(f => f.kind === "needs") }; };
  const none = [0, 0, 0, 0, 0, 0], able = [0, S.xpFor(15), S.xpFor(15), 0, 0, 0];
  const a = tap(none, s => S.idOf.tree(s, old)), b = tap(able, s => S.idOf.tree(s, old)), c = tap(none, s => S.idOf.tree(s, young)), d = tap(none, s => S.idOf.vein(s, rich)), e = tap(able, s => S.idOf.vein(s, rich)), f2 = tap(none, s => S.idOf.tree(s, old), 2);
  ok(!a.task && a.said?.n === 15 && a.said.text === "Woodcutting" && b.task && c.task && !d.task && d.said?.text === "Mining" && e.task && f2.task, "an old tree wants Woodcutting 15 and a rich vein Mining 15 (and says so); a young tree, anyone; and under earlier rules, as it was");
  // what a long sit at the water teaches, new to it and practised
  const sit = (level: number, rules: number) => { const s = S.start({ ...S.NEW_PLAYER, xp: [0, 0, 0, 0, S.xpFor(level), 0] as any }, "c3".repeat(32), 0, rules), v = w.spots[3], x0 = s.you.xp[4]; s.x = s.px = (v.x + v.fx) * S.U + S.U / 2; s.y = s.py = (v.y + v.fy) * S.U + S.U / 2; const kinds = new Set<number>(); let n = 0;
    for (let k = 0; k < 60000; k++) { S.step(s, s.task || s.spotBack[3] > s.tick ? [] : [{ t: s.tick, k: "on", id: S.idOf.spot(s, 3) }]); for (const f of s.fx) if (f.kind === "fish") { n++; kinds.add(f.n ?? 0); } s.fx.length = 0; }
    return { each: (s.you.xp[4] - x0) / n, kinds: kinds.size }; };
  const novice = sit(1, 3), master = sit(85, 3), before = sit(85, 2);
  ok(novice.kinds === 1 && novice.each === 30 && master.kinds === 5 && master.each > 150 && before.each === 26, `a novice brings up minnows (30 each); a master, five kinds of fish (${master.each.toFixed(0)} each on average); under the rules before, 26 whoever you were`);
  // set on while at work: you see it off, and go back to the work (under earlier rules you were left standing)
  const setOn = (rules: number) => { const s = S.start(S.NEW_PLAYER, "7c".repeat(32), 0, rules), i = w.trees.map((t, i) => ({ i, t, d: Math.abs(t.x * S.U - s.x) + Math.abs(t.y * S.U - s.y) })).filter(x => !x.t.big).sort((a, b) => a.d - b.d)[0].i;
    S.step(s, [{ t: 0, k: "on", id: S.idOf.tree(s, i) }]); for (let k = 0; k < 4000 && !(s.task?.kind === "chop" && !s.path.length && s.work > 0); k++) { S.step(s, []); s.fx.length = 0; }
    const f = s.foes.find(f => f.kind === "wolf")!; f.x = s.x + 120; f.y = s.y; f.hp = 1; f.dead = 0; f.cool = 0; let fought = false;
    for (let k = 0; k < 600 && !f.dead; k++) { S.step(s, []); if (s.task?.kind === "fight") fought = true; s.fx.length = 0; s.you.hp = 10; }
    return { fought, dead: !!f.dead, after: s.task?.kind ?? "nothing" }; };
  const now3 = setOn(3), then2 = setOn(2);
  ok(now3.fought && now3.dead && now3.after === "chop" && then2.fought && then2.dead && then2.after === "nothing", "a wolf sets on you while you chop: you see it off and go back to the tree (under earlier rules, you were left standing)");
  // a slime never starts it (third rules): stand beside one as long as you like
  const beside = (rules: number) => { const s = S.start(S.NEW_PLAYER, "3b".repeat(32), 0, rules), f = s.foes.find(f => f.kind === "slime")!; f.x = s.x + 150; f.y = s.y + 400; f.home = [Math.floor(f.x / S.U), Math.floor(f.y / S.U)]; s.x = s.px = f.x - 150; s.y = s.py = f.y; let hurt = 0; for (let k = 0; k < 1200; k++) { S.step(s, []); hurt += s.fx.filter(e => e.kind === "hurt" || e.kind === "dodge").length; s.fx.length = 0; } return hurt; };
  ok(beside(3) === 0 && beside(2) > 0, "a slime never starts a fight, however near you stand (under earlier rules it did)");
  // the way from Heartfire to its sea is a quiet one: a newcomer taps the water from the fire, walks down, fishes, and comes to no harm
  const [seaX, seaY] = S.seaOf(0), spot = w.spots.findIndex(v => v.x + v.fx === seaX && v.y + v.fy === seaY);
  const goFish = (rules: number, sd: string) => { const s = S.start(S.NEW_PLAYER, sd, 0, rules); S.step(s, [{ t: 0, k: "on", id: S.idOf.spot(s, spot) }]); for (let k = 0; k < 2400 && !s.deaths; k++) { S.step(s, []); s.fx.length = 0; } return { died: s.deaths > 0, fish: s.you.fish }; };
  const seedsW = ["11", "22", "33", "44", "55", "66", "77", "88", "99", "aa", "bb", "cc"].map(x => x.repeat(32)), safe = seedsW.map(sd => goFish(3, sd)), prior = seedsW.map(sd => goFish(2, sd));
  ok(safe.every(r => !r.died && r.fish > 0) && prior.some(r => r.died), `a newcomer goes from Heartfire down to the sea and fishes, unharmed, every time in twelve (under the rules before, ${prior.filter(r => r.died).length} of the twelve were struck down)`);
  // rare things: kept in the save, one number more
  const plain = S.packPlayer({ ...S.NEW_PLAYER, logs: 2 }), found = S.packPlayer({ ...S.NEW_PLAYER, logs: 2, rare: 0b10010 }), both = S.packPlayer({ ...S.NEW_PLAYER, hat: 2026, rare: 1 });
  ok(plain.split(".").length === 24 && found.split(".").length === 26 && S.unpackPlayer(found)!.rare === 0b10010 && S.unpackPlayer(found)!.hat === 0 && S.unpackPlayer(both)!.hat === 2026 && S.unpackPlayer(both)!.rare === 1 && S.unpackPlayer(plain + ".0." + (1 << S.RARES.length).toString(36)) === null,
    "something rare found is one more number in the save (and nothing changes for anyone who hasn't); a rare thing there isn't doesn't read");
  // a feather comes of woodcutting, sooner or later, and only under the third rules
  const chopFor = (rules: number, sd: string) => { const s = S.start({ ...S.NEW_PLAYER, xp: [0, S.xpFor(60), 0, 0, 0, 0] as any, gear: [0, 4, 0] }, sd, 0, rules); let logs = 0;
    for (let k = 0; k < 1500000 && !s.you.rare; k++) { if (!s.task && !s.path.length && k % 10 === 0) { let best = -1, bd = 1e18; w.trees.forEach((t, i) => { if (s.treeBack[i] > s.tick) return; const d = (t.x * S.U - s.x) ** 2 + (t.y * S.U - s.y) ** 2; if (d < bd) { bd = d; best = i; } }); S.step(s, [{ t: s.tick, k: "on", id: S.idOf.tree(s, best) }]); } else S.step(s, []); for (const f of s.fx) if (f.kind === "log") logs++; s.fx.length = 0; s.you.hp = 30; }
    return { rare: s.you.rare, logs }; };
  const lucky = chopFor(3, "9f".repeat(32)), never = chopFor(2, "9f".repeat(32));
  ok(lucky.rare === 1 && never.rare === 0, `a golden feather comes of woodcutting in the end (here after ${lucky.logs.toLocaleString("en")} logs); under earlier rules, never`);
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
// And three written under the second rules (the same bot, by the build that brought them in), kept the same way.
{
  const addr = "0xe07f53b12f888d10c35e7d8c87049202098c7520", then: [number, string][] = [[39752, "roam 4ec0968af161 1/1 ui4..2~0.a.1c.z0.0.0.0.0.e.0.0.0.0.0.0.0.0.0.16.0.0.0.0.1~AOItlMOI59gBOJLqTOJK6FOItlKOJf0TOJtqcOJLzEMA0AvjDOIsmWOItqKOI5zeOJK5KOJLlBOI4sIOJJ0FMA0AvoBG0AqAS"], [40820, "roam c2db4f456f59 1/1 uo6.4ec0968af161.2~2.c.7y.z0.0.0.18s.tg.e.0.0.1.0.0.17.0.0.0.16.0.0.0.0.4~AOSBlSOSBqbOR_uGOR_pJOR9yfOR6_eOR55mBOR97COR9unBOR6knBOR5_WOR_mTOR9-NMBGAd3FC4AS"], [41900, "roam 4c732437d10e 1/1 vhu.c2db4f456f59.2~0.d.ew.2ii.0.0.18s.tg.e.0.0.2.0.0.15.0.0.0.35.0.0.0.0.7~AOGW2OOGWgJOAI1BOHYqHOHY8ZOHXmWOHNhUOHAiROGxlQOHYrUOHX-hBOHNxPOHAmJOGxhYOHYwZMA0AvyDG0BHAS~SGVsbG8gZnJvbSB0aGUgbWlkZGxlIGZpcmUu"]];
  const rows = then.map(([height, text], i) => ({ id: `two${i}`, text, author: addr, height, time: 1_700_000_000 + height * 120 }));
  const old = await walk(addr, groupsBy(rows as any).get(addr)!, 60000, async h => ({ hash: (h * 2654435761 % 4294967296).toString(16).padStart(64, "a"), time: 1_700_000_000 + h * 120 }));
  ok(old.journeys.length === 3 && old.journeys.every(j => j.good && j.rules === 2) && S.levelOf(old.you.xp[4]) > 1 && S.levelOf(old.you.xp[5]) > 1, "three saves written under the second rules still count, played again under those rules");
}
// The standing stones keep what the island remembers: who first rested at each camp, who first brought
// down a bear, who first mastered a skill. None of it is written into a save; it's counted by whoever
// plays the saves again, so it can't be claimed, only done.
{
  // a bear, met by someone kitted out for it: the stretch counts one bear, and played again from its inputs, the same
  const strong = { ...S.NEW_PLAYER, gear: [4, 0, 4] as [number, number, number], xp: [S.xpFor(70), 0, 0, 0, 0, 0] as any };
  const a = S.start(strong, seed), bear = a.foes.find(x => x.kind === "bear")!, evs: S.Ev[] = [{ t: 0, k: "on", id: bear.id }];
  S.step(a, evs); for (let k = 0; k < 40000 && !bear.dead && !a.deaths; k++) { a.fx.length = 0; S.step(a, []); }
  const again = S.replay(strong, seed, evs, a.tick);
  ok(!!bear.dead && a.slain.join() === "0,0,1" && again.slain.join() === a.slain.join(), `a stretch keeps count of what was seen off in it, and played again the count is the same (a bear, in ${(a.tick / S.TPS / 60).toFixed(1)} minutes)`);
  // a newcomer's first save, a slime seen off on the way: the count comes through the walk with the save
  const hashAt = async (h: number) => (h * 2654435761 % 4294967296).toString(16).padStart(64, "c");
  const addr = "0x" + "9e".repeat(20), block = 700, sd = await seedOf(await hashAt(block), addr, ""), s = S.start(S.NEW_PLAYER, sd), did: S.Ev[] = [], say = (e: S.Ev) => { did.push(e); return [e]; }, c0 = w.camps[0];
  const slime = s.foes.filter(x => x.kind === "slime").sort((x, y) => ((x.x - s.x) ** 2 + (x.y - s.y) ** 2) - ((y.x - s.x) ** 2 + (y.y - s.y) ** 2))[0];
  S.step(s, say({ t: 0, k: "on", id: slime.id })); for (let k = 0; k < 20000 && !slime.dead && !s.deaths; k++) S.step(s, []);
  S.step(s, say({ t: s.tick, k: "to", x: c0.x, y: c0.y + 1 })); for (let k = 0; k < 20000 && (s.path.length || S.atCamp(s) < 0); k++) S.step(s, []);
  S.step(s, say({ t: s.tick, k: "save" }));
  const text = saveText(block, "", s.you, did), tag = (await hashText(`${sd}|${text}`)).slice(0, 12), land = block + Math.ceil(s.tick / S.TPS / 120) + 2;
  const rows: Row[] = toRecords(tag, text).map((t, k) => ({ id: `${tag}${k}`, text: t, height: land, time: EPOCH + land * 120, author: addr }));
  const went = await walk(addr, groupsBy(rows).get(addr)!, land + 100, async h => ({ hash: await hashAt(h), time: EPOCH + h * 120 })), j = went.journeys[0];
  ok(!!slime.dead && !s.deaths && j.good && j.slain.join() === "1,0,0", "a save that counts comes with what was seen off in it (a newcomer's slime)");
  const mine = deedsOf(undefined, went.journeys);
  ok(mine.camps[0]?.[0] === land && mine.camps.slice(1).every(x => x === null) && mine.bear === null && mine.master === null, "from it: a first rest at Heartfire, and nothing else yet");
  // what's known of someone carries on; a later rest at the same camp doesn't move the first; a save that doesn't count adds nothing
  const jn = (o: Partial<typeof j>) => ({ ...j, ...o }), top = S.xpFor(99);
  const later = deedsOf(mine, [jn({ height: land + 50, time: 1 }), jn({ height: land + 60, time: 2, you: { ...j.you, camp: 3 }, slain: [0, 0, 2] }), jn({ height: land + 70, time: 3, good: false, you: { ...j.you, camp: 4 } }), jn({ height: land + 80, time: 4, you: { ...j.you, camp: 3, xp: [0, 0, 0, 0, top, 0] as any } })]);
  ok(later.camps[0]![0] === land && later.camps[3]![0] === land + 60 && later.camps[4] === null && later.bear![0] === land + 60 && later.master!.join() === `${land + 80},4,4`, "firsts are kept as they were; a bear, a new camp and a skill at 99 are each marked by the save they came in; a save that doesn't count marks nothing");
  // the island's memory: for each, whoever's save landed first; two in one block, the lower address
  const A = "0x" + "aa".repeat(20), B = "0x" + "bb".repeat(20), C = "0x" + "cc".repeat(20), none = [null, null, null, null, null];
  const m = memoryOf([
    { addr: B, deeds: { camps: [[100, 11], null, [300, 33], null, null], bear: [400, 44], master: null } },
    { addr: A, deeds: { camps: [[100, 12], null, [200, 22], null, null], bear: [500, 55], master: [900, 99, 1] } },
    { addr: C, deeds: { camps: [[150, 15], null, null, null, null], bear: null, master: [950, 95, 4] } },
  ]);
  ok(m.camps[0]!.addr === A && m.camps[0]!.since === 2 && m.camps[1] === null && m.camps[2]!.addr === A && m.camps[2]!.time === 22 && m.camps[2]!.since === 1 && m.bear!.addr === B && m.bear!.time === 44 && m.master!.addr === A && m.master!.skill === 1,
    "the island remembers, for each camp, who rested there first and how many have since; and the first bear, and the first mastery");
  const empty = memoryOf([{ addr: A, deeds: { camps: none, bear: null, master: null } }]);
  ok(empty.camps.every(x => x === null) && empty.bear === null && empty.master === null, "and where nobody has yet, it says nothing");
}
// The second way a save is written (dense.ts): each input against the game as it stood, read back by
// playing it. Whatever is written that way has to come back exactly, whatever the inputs were; what
// can't be read mustn't break (or stall) whoever tries; and saves written either way sit in one chain.
{
  const free = (s: S.Session) => !s.task && !s.path.length, things = (s: S.Session) => s.foes.length + w.trees.length + w.herbs.length + w.veins.length + w.spots.length;
  // someone tapping about: mostly at what's near, sometimes anywhere at all; mostly just after finishing
  // something, sometimes at once, sometimes after a long while; and now and then two things in one tick
  const tapper = (you: S.Player, sd: string, winter: number, rules: number, r: S.Rng, n: number) => {
    const s = S.start(you, sd, winter, rules), evs: S.Ev[] = []; let now: S.Ev[] = [];
    const step = () => { S.step(s, now); now = []; s.fx.length = 0; };
    for (let k = 0; k < n; k++) {
      const m = S.roll(r, 10);
      if (m >= 4 && m < 8) { step(); for (let g = 0; g < 3000 && !free(s); g++) step(); for (let i = S.roll(r, 70); i > 0; i--) step(); }
      else if (m) for (let i = m < 4 ? 1 + S.roll(r, 20) : 1 + S.roll(r, 1500); i > 0; i--) step();
      const what = S.roll(r, 20), t = s.tick, tx = Math.floor(s.x / S.U), ty = Math.floor(s.y / S.U), clamp = (v: number, top: number) => Math.max(0, Math.min(top - 1, v)); let e: S.Ev;
      if (what < 9) {
        // one of the six nearest of some kind (by this test's own reckoning: straight distance, nothing more)
        const kind = S.roll(r, 5), at = kind === 0 ? s.foes.map(f => [f.x, f.y]) : (kind === 1 ? w.trees : kind === 2 ? w.herbs : kind === 3 ? w.veins : w.spots).map(v => [v.x * S.U + S.U / 2, v.y * S.U + S.U / 2]);
        const near = at.map((p, i) => ({ i, d: (p[0] - s.x) ** 2 + (p[1] - s.y) ** 2 })).sort((x, y) => x.d - y.d)[S.roll(r, 6)].i;
        e = { t, k: "on", id: [S.idOf.foe(near), S.idOf.tree(s, near), S.idOf.herb(s, near), S.idOf.vein(s, near), S.idOf.spot(s, near)][kind] };
      } else if (what < 12) e = { t, k: "on", id: S.roll(r, things(s)) };
      else if (what < 16) e = { t, k: "to", x: clamp(tx + S.roll(r, 41) - 20, S.W), y: clamp(ty + S.roll(r, 41) - 20, S.H) };
      else if (what < 17) e = { t, k: "to", x: S.roll(r, S.W), y: S.roll(r, S.H) };
      else if (what < 18) e = { t, k: "make", what: S.roll(r, 5) };
      else if (what < 19) e = { t, k: "give", what: S.roll(r, 5), n: S.roll(r, 3) ? S.roll(r, 40) : S.roll(r, 4096) };
      else e = { t, k: "save" };
      evs.push(e); now.push(e);
    }
    if (n) step();
    return { s, evs };
  };
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const kitted = { ...S.NEW_PLAYER, gear: [3, 2, 3] as [number, number, number], xp: [S.xpFor(45), S.xpFor(30), S.xpFor(30), S.xpFor(20), S.xpFor(25), S.xpFor(10)] as any, tonics: 3, logs: 60, ore: 40, herbs: 20, hides: 12 };
  let runs = 0, wrote = 0, came = 0, ended = 0, inputs = 0, first = 0, second = 0, spoiled = 0, threw = 0;
  for (let k = 0; k < 48; k++) {
    const r = S.rngOf(`tapper ${k}`), you = k % 3 ? kitted : S.NEW_PLAYER, rules = 1 + k % 3, winter = k % 4 === 3 ? 2026 : 0, sd = (k * 7919 + 17).toString(16).padStart(4, "0").repeat(16);
    const t = tapper(you, sd, winter, rules, r, 20 + S.roll(r, 60)), end = t.evs[t.evs.length - 1].t + 1, text = D.write(you, sd, winter, rules, t.evs);
    runs++; inputs += t.evs.length; first += encode(t.evs).length;
    if (text === null) continue;
    wrote++; second += text.length;
    const back = D.read(you, sd, winter, rules, text, end), plain = S.replay(you, sd, t.evs, undefined, winter, rules);
    if (back && D.same(back.evs, t.evs)) came++;
    if (back && back.s.tick === plain.tick && S.packPlayer(back.s.you) === S.packPlayer(plain.you) && S.packPlayer(plain.you) === S.packPlayer(t.s.you) && back.s.slain.join() === plain.slain.join() && back.s.x === plain.x && back.s.y === plain.y) ended++;
    if (D.writeChecked(you, sd, winter, rules, t.evs, S.packPlayer(t.s.you)) !== text) ended--;
    // spoiled: a character changed, one dropped, one added, cut short. Each either doesn't read, or reads as some other inputs; none may throw or run on
    for (let j = 0; j < 12; j++) {
      const at = S.roll(r, text.length), c = B64[S.roll(r, 64)], bad = j % 4 === 0 ? text.slice(0, at) + c + text.slice(at + 1) : j % 4 === 1 ? text.slice(0, at) + text.slice(at + 1) : j % 4 === 2 ? text.slice(0, at) + c + text.slice(at) : text.slice(0, at);
      if (bad === text) continue;
      try { const got = D.read(you, sd, winter, rules, bad, end + 4000); spoiled++; if (got && D.same(got.evs, t.evs)) threw++; } catch { threw++; }
    }
  }
  ok(wrote === runs && came === runs && ended === runs, `inputs written the second way come back exactly, and the game ends where it did (${runs} stretches of tapping about, ${inputs} inputs, under each of the rules, in and out of winter)`);
  ok(threw === 0 && spoiled > 400, `spoiled, they either don't read or read as something else, and nothing breaks (${spoiled} tried)`);
  ok(second < first * 0.75, `tapping about like that (anywhere, at any moment) they still take a good deal less room (${(first / inputs).toFixed(2)} characters an input the first way, ${(second / inputs).toFixed(2)} the second)`);
  // someone playing as people do: the nearest of what they're after, a moment after the last is done
  const working = (you: S.Player, sd: string, kind: number, n: number) => {
    const s = S.start(you, sd, 0, 3), evs: S.Ev[] = [], r = S.rngOf(`working ${kind} ${sd}`); let now: S.Ev[] = [];
    const step = () => { S.step(s, now); now = []; s.fx.length = 0; s.you.hp = S.maxHp(s.you); };
    for (let k = 0; k < n; k++) {
      step(); for (let g = 0; g < 6000 && !free(s); g++) step(); for (let i = 4 + S.roll(r, 36); i > 0; i--) step();
      const at = kind === 0 ? s.foes.map(f => [f.x, f.y, f.dead || f.kind === "bear" ? 1 : 0]) : kind === 1 ? w.trees.map((v, i) => [v.x * S.U + S.U / 2, v.y * S.U + S.U / 2, s.treeBack[i] > s.tick || v.big ? 1 : 0]) : kind === 3 ? w.veins.map((v, i) => [v.x * S.U + S.U / 2, v.y * S.U + S.U / 2, s.veinBack[i] > s.tick ? 1 : 0]) : w.spots.map((v, i) => [v.x * S.U + S.U / 2, v.y * S.U + S.U / 2, s.spotBack[i] > s.tick ? 1 : 0]);
      const near = at.map((p, i) => ({ i, d: p[2] * 1e12 + (p[0] - s.x) ** 2 + (p[1] - s.y) ** 2 })).sort((x, y) => x.d - y.d)[0].i;
      const e: S.Ev = { t: s.tick, k: "on", id: kind === 0 ? S.idOf.foe(near) : kind === 1 ? S.idOf.tree(s, near) : kind === 3 ? S.idOf.vein(s, near) : S.idOf.spot(s, near) };
      evs.push(e); now.push(e);
    }
    step();
    return { s, evs };
  };
  // (the healing in `working` is the test's own: it keeps the fighter on their feet, and so isn't played again here; only the sizes are looked at)
  const room = [0, 1, 3, 4].map(kind => { const t = working(kitted, "5a".repeat(32), kind, 60), a = encode(t.evs).length, b = D.write(kitted, "5a".repeat(32), 0, 3, t.evs)!.length; return [a / 60, b / 60]; });
  ok(room.every(([a, b]) => b * 2 < a), `played the way people play (the nearest of what they're after, a moment after the last is done) they take less than half: fighting ${room[0][1].toFixed(2)} characters an input where it was ${room[0][0].toFixed(2)}, woodcutting ${room[1][1].toFixed(2)} for ${room[1][0].toFixed(2)}, mining ${room[2][1].toFixed(2)} for ${room[2][0].toFixed(2)}, fishing ${room[3][1].toFixed(2)} for ${room[3][0].toFixed(2)}`);
  // what can't be said the second way isn't: the first way is still there for it
  const off = (e: S.Ev) => D.write(S.NEW_PLAYER, seed, 0, 3, [e]);
  ok(off({ t: 5, k: "on", id: 99999 }) === null && off({ t: 5, k: "to", x: 200, y: 3 }) === null && off({ t: 5, k: "make", what: 7 }) === null && off({ t: 5.5, k: "save" } as any) === null && D.write(S.NEW_PLAYER, seed, 0, 3, [{ t: 9, k: "save" }, { t: 4, k: "save" }]) === null && off({ t: 5, k: "to", x: 95, y: 0 }) !== null,
    "inputs the second way has no words for (a thing there isn't, a tile off the map, out of order) aren't written that way at all");
  ok(D.write(S.NEW_PLAYER, seed, 0, 3, []) === "A" && D.read(S.NEW_PLAYER, seed, 0, 3, "A")!.s.tick === 0 && D.read(S.NEW_PLAYER, seed, 0, 3, "") === null && D.read(S.NEW_PLAYER, seed, 0, 3, "AA") === null, "no inputs at all is one character; nothing, or anything more, doesn't read");
  // inputs that would run on for ever (a wait for a moment that's a year off) stop at the limit they're given
  const longWait = D.write(S.NEW_PLAYER, seed, 0, 3, [{ t: 40_000_000, k: "save" }])!, t0 = performance.now();
  ok(D.read(S.NEW_PLAYER, seed, 0, 3, longWait, 20000) === null && performance.now() - t0 < 3000, "inputs that say they run longer than there's been time for are put down at that point, not played out");
  // the traveller, the second way
  const all = { ...S.NEW_PLAYER, camp: 3, xp: [1, 2, 3, 4, 5, 6].map(i => S.xpFor(90 + i)) as any, gear: [4, 3, 2] as [number, number, number], logs: 812, ore: 90, herbs: 7, hides: 33, fish: 12, tonics: 4, meals: 9, kills: 51234, gave: [4000, 0, 77, 1, 12000] };
  const who = [S.NEW_PLAYER, kitted, all, { ...all, hat: 2026 }, { ...all, rare: 21 }, { ...all, hat: 2027, rare: 31 }];
  ok(who.every(p => { const d = D.packDense(p); return d !== null && /^[A-Za-z0-9_-]+$/.test(d) && S.packPlayer(D.unpackDense(d)!) === S.packPlayer(p) && d.length < S.packPlayer(p).length; }) && D.packDense({ ...all, kills: 2 ** 31 }) === null && D.unpackDense("") === null && D.unpackDense(D.packDense(all)! + "A") === null,
    `a traveller written the second way reads back the same, in less room (a newcomer in ${D.packDense(S.NEW_PLAYER)!.length} characters, not ${S.packPlayer(S.NEW_PLAYER).length}; one with everything in ${D.packDense({ ...all, hat: 2027, rare: 31 })!.length}, not ${S.packPlayer({ ...all, hat: 2027, rare: 31 }).length})`);
  // a record never runs past what the network holds, however long the save or its name; and a save half
  // written by a build that put less in each record is finished as it was begun
  const long = "x".repeat(60000), sizes = [["abcdef123456", 400], ["abcdef123456", 489], ["abcdef123456", 48000], ["abcdef123456", 60000], ["a".repeat(16), 3000], ["t", 5000]] as const;
  ok(sizes.every(([tag, n]) => { const rs = toRecords(tag, long.slice(0, n)); return rs.every(x => x.length <= 512) && rs.map(x => x.split(" ")[3]).join("") === long.slice(0, n); }) && toRecords("abcdef123456", long.slice(0, 976)).length === 2 && toRecords("abcdef123456", long.slice(0, 977)).length === 3,
    "a record is filled to what the network holds (488 characters of a save in each, where it was 440), and never past it");
  ok(toRecords("abcdef123456", long.slice(0, 1000), 440).map(x => x.split(" ")[3].length).join() === "440,440,120", "a save kept from before that is still cut the way it was");
  // one traveller's chain, written the first way, then the second, then the first again; each counts
  // (these stretches are played under the third rules: on a clock from while they could be)
  const EPOCH3 = Date.UTC(2026, 10, 20) / 1000;
  const hashAt = async (h: number) => (h * 2654435761 % 4294967296).toString(16).padStart(64, "d"), blockAt = async (h: number) => ({ hash: await hashAt(h), time: EPOCH3 + h * 120 });
  const addr = "0x" + "2f".repeat(20), rows: Row[] = []; let you = S.NEW_PLAYER, before = "", land = 3000, kept = "", lens: number[] = [];
  const stretch = async (way: 1 | 2, spoil?: (text: string, inputs: string, ends: S.Player) => string) => {
    const block = land - 30, sd = await seedOf(await hashAt(block), addr, before), r = S.rngOf(`chain ${land}`), t = tapper(you, sd, 0, 3, r, 40);
    const inputs = D.writeChecked(you, sd, 0, 3, t.evs, S.packPlayer(t.s.you))!;
    let text = way === 1 ? saveText(block, before, t.s.you, t.evs, "", 3) : saveDense(block, before, D.packDense(t.s.you)!, inputs, way === 2 && !spoil ? "Written small." : "", 3);
    if (spoil) text = spoil(text, inputs, t.s.you);
    const tag = (await hashText(`${sd}|${text}`)).slice(0, 12); land += Math.ceil(t.s.tick / S.TPS / 120) + 5;
    toRecords(tag, text).forEach((x, i) => rows.push({ id: `${tag}${i}`, text: x, height: land, time: EPOCH3 + land * 120, author: addr }));
    lens.push(text.length); land += 40;
    return { tag, text, ends: t.s.you, evs: t.evs, sd };
  };
  const s1 = await stretch(1); you = s1.ends; before = s1.tag;
  const s2 = await stretch(2); you = s2.ends; before = s2.tag; kept = s2.text;
  const s3 = await stretch(1); you = s3.ends; before = s3.tag;
  const s4 = await stretch(2); you = s4.ends; before = s4.tag;
  const went = await walk(addr, groupsBy(rows).get(addr)!, land + 100, blockAt), read2 = fromRecords(toRecords(s2.tag, s2.text))!;
  ok(went.journeys.length === 4 && went.journeys.every(j => j.good) && S.packPlayer(went.you) === S.packPlayer(you) && D.same(went.journeys[1].evs, s2.evs) && D.same(went.journeys[2].evs, s3.evs) && went.journeys[1].note === "Written small.",
    "a traveller's saves written the first way and the second, turn about, make one chain and all count; the inputs come out of either as the same kind of list");
  ok(/^[0-9a-z]+\.[0-9a-f]{12}\.3\.2~[A-Za-z0-9_-]+~[A-Za-z0-9_-]+~[A-Za-z0-9_-]+$/.test(s2.text) && read2.evs === null && read2.dense !== null && read2.rules === 3 && read2.before === s1.tag && S.packPlayer(read2.you) === S.packPlayer(s2.ends), "a save says which way it's written, after the rules it names; read from its records, one written the second way keeps its inputs as written until they're played");
  // from where the chain had got to, only what's new is played, either way
  const j2 = went.journeys[1], part = await walk(addr, groupsBy(rows).get(addr)!, land + 100, blockAt, { tag: j2.tag, you: j2.you, block: j2.block, began: went.began!, spent: went.journeys[0].ticks + j2.ticks });
  ok(part.journeys.length === 2 && part.journeys.every(j => j.good) && S.packPlayer(part.you) === S.packPlayer(you), "carried on from a save already checked, the ones after it count the same");
  // a save written the second way that claims more than it earned, or whose inputs have been meddled with, or that names a way there isn't: none counts
  const wrong = async (spoil: (text: string, inputs: string, ends: S.Player) => string) => { const keep = { rows: rows.length, land, lens: lens.length }; const x = await stretch(2, spoil); const got = await walk(addr, groupsBy(rows).get(addr)!, land + 100, blockAt); rows.length = keep.rows; land = keep.land; lens.length = keep.lens; return got.journeys.find(j => j.tag === x.tag)?.good ?? null; };
  const lied = await wrong((text, _i, ends) => text.replace(/~[A-Za-z0-9_-]+~/, `~${D.packDense({ ...ends, logs: ends.logs + 50 })}~`));
  const meddled = await wrong((text, inputs) => text.replace(`~${inputs}`, `~${inputs.slice(0, -3)}${inputs.slice(-3).split("").map(c => B64[(B64.indexOf(c) + 9) % 64]).join("")}`));
  const unknown = await wrong(text => text.replace(".3.2~", ".3.3~")), honest = await wrong(text => text);
  ok(lied === false && meddled === false && unknown === null && honest === true, "one that claims more than it earned doesn't count; nor one whose inputs have been meddled with; one written some third way isn't read at all");
  // these two are kept as they were written, for good: whatever changes after, they have to go on reading the same
  ok(kept.length < lens[0] && kept.length > 20, `(the second way's save here: ${kept.length} characters, for ${s2.evs.length} inputs and a note)`);
}
// And a traveller's six saves from the build that brought in the second way of writing: the first two
// written the first way, the four after written the second (a bot's again: mining, woodcutting, fishing,
// a gift to the fire, two notes). Kept exactly as written. The second way reads against the game as it
// stood, so these also hold the game to standing the same way: if they stop counting, something moved.
{
  const addr = "0x20590024de549a1c7df11f7dd1acc4d3921aeb85", then: [number, string][] = [[44243, "roam 575c5dce5725 1/1 xyv..3~0.a.0.yi.0.m.0.0.k.0.1.0.0.0.0.0.0.0.1d.0.0.0.0.0~AOItxPOI5cOJLwJOJK9VOJfiJOJtNOJs2NOJ98POKO7OOKNTOKdlROKybOQlQOLGhCOLGaOLFgXOLUjUOLgcOL51SOMDnbOMC5OOMLlSOL5oUOMB3WOMV0KMBHBHlFG0AxAS"], [45527, "roam c34b5108c970 1/1 y4x.575c5dce5725.3~0.a.0.2a0.0.1k.0.0.p.0.0.0.0.1.0.0.0.0.3v.0.0.0.0.0~AOItsLOI5JOJLwSOJKlPOJfyWOJtYOJs-POJ9wMOKOvLOKNbOKdlROKyQOQlVOLGJOLFwbOLUrNOLgMOL5hNOMDrTOMChIOML5OOMBnJOMViSOL50WOMDoLOMA7OOML4POMB4POMVgJOMCwNOMD0UMBHBH8EC3AG0BaAS"], [46712, "roam 90c96f65e06e 1/1 z4l.c34b5108c970.3.2~ArhbUuIqwlG8ASs-nKDgxRCdAAK~a1gCgHAOAdeHAhxzgFAKAcA4BQC04oBQCgFHKAUAoBQCgFAOAcA4BwCgHAOAcA4CsvEZHl6tOvluMDo4AHAB4AfAD4AfQBTdAI-AA~R29vZCBvYWtzIGVhc3Qgb2YgaGVyZSwgcGFzdCB0aGUgY2xlYXJpbmcu"], [47474, "roam 58d878f1720b 1/1 101i.90c96f65e06e.3.2~jK4W1LiKsJRvKRHUZSSs-nKDteYohOgAFCg~XwAkBICQEgJASAkBICQEgJAVU0Y7xg6mAA"], [48417, "roam 962f8eba5419 1/1 10mo.58d878f1720b.3.2~grhbVNcqwlH-pEdRlJllacoO15jCHIAAUKA~Z4gBvDAKAMIoAwCgDGGAMAYAwBjjAGAMAYAwBgDAGAMAYAwFYX9ccRA9ABwegEfAA"], [49370, "roam 6cea527bdaab 1/1 11cv.962f8eba5419.3.2~grhbVwaqwlIUpEdRlJmVacoO15jCKEAAUKA~ZkgBgDAGAMAYAwBgDAGAMAYAwBgDAGAMAYAwCgDUVmKtH1gFDudAIuAA~RmVkIHRoZSBmaXJlIGFsbCBJIGhhZC4gU29tZWJvZHkgaGVscCBtZSBidWlsZCB0aGUgc2hlbHRlcj8"]];
  const rows = then.map(([height, text], i) => ({ id: `dense${i}`, text, author: addr, height, time: 1_750_000_000 + height * 120 }));
  const old = await walk(addr, groupsBy(rows as any).get(addr)!, 60000, async h => ({ hash: (h * 2654435761 % 4294967296).toString(16).padStart(64, "a"), time: 1_750_000_000 + h * 120 }));
  ok(old.journeys.length === 6 && old.journeys.every(j => j.good && j.rules === 3) && then.slice(0, 2).every(([, t]) => /^roam \w+ 1\/1 [0-9a-z]+\.[0-9a-f]*\.3~/.test(t)) && then.slice(2).every(([, t]) => /^roam \w+ 1\/1 [0-9a-z]+\.[0-9a-f]+\.3\.2~/.test(t))
    && old.journeys.map(j => j.ticks).join() === "9766,12157,10990,12219,9649,8566" && old.journeys.map(j => j.evs.length).join() === "28,35,45,15,30,25" && S.packPlayer(old.you) === "0.b.52.5ju.4cy.es.1ou.18y.p.b.7.1.0.3.1b.2.2.0.8y.0.0.0.0.1.0.8",
    "six saves kept from the build that brought in the second way of writing (two written the first way, four the second) still count, and end where they did");
}
// A topic's history is read as a book that fills in from the newest page back (games/history.ts): up
// to date at the top in a page or two, further back for as long as it's asked, kept as it goes, and
// carried on by the next visit. Here a node with a long history, a page of 500 at a time.
{
  type Rec = { id: string; uri: string; height: number; time: number };
  const all: Rec[] = []; let asked = 0, checked = 0;
  // 1,730 records over 900 blocks: mostly one or two a block, one block with 40, one with 700 (more than a page)
  for (let h = 1, n = 0; h <= 900; h++) { const k = h === 300 ? 40 : h === 520 ? 700 : h % 3 === 0 ? 2 : 1; for (let j = 0; j < k && n < 1730 + 600; j++, n++) all.push({ id: `0x${(h * 1000 + j).toString(16).padStart(8, "0")}`, uri: `r${h}.${j}`, height: h, time: EPOCH + h * 120 }); }
  const lies = new Set([all[77].id, all[250].id]);
  const net = { node: "https://node.test", read: async (_t: string, o: any) => [...all].reverse().slice(0, o.limit).map(r => ({ id: r.id, text: r.uri, height: r.height, time: r.time })), check: async (id: string) => { checked++; return lies.has(id) ? { ok: false } : { ok: true, author: "0x" + id.slice(-4).padStart(40, "a") }; } };
  const realFetch = globalThis.fetch;
  (globalThis as any).fetch = async (url: string) => { asked++; const m = /\/proposals\/[^/]+\/(\d+)\?before=(\d+)$/.exec(url)!, rows = [...all].reverse().filter(r => r.height < +m[2]).slice(0, +m[1]); return { ok: true, json: async () => ({ proposals: rows.map(r => ({ proposal_id: r.id, uri: r.uri, height: r.height, time: r.time })) }) } as any; };
  try {
    let b = H.book(net, "t.long");
    await b.top(950);
    const first = b.rows(), lowest = Math.min(...first.map(r => r.height));
    ok(first.length > 0 && first.length <= 500 && !b.complete() && b.floor() === lowest && asked === 0 && first.every(r => r.author) && new Set(first.map(r => r.id)).size === first.length && all.filter(r => r.height >= lowest && !lies.has(r.id)).length === first.length,
      `a first look reads the newest page and no more (${first.length} records, back to block ${lowest}); every block it shows is whole, and every author proven`);
    await b.back(0, 1);
    const second = b.rows();
    ok(second.length > first.length && b.floor() < lowest && !b.complete() && asked === 1 && all.filter(r => r.height >= b.floor() && !lies.has(r.id)).length === second.length, `asked for a page more, it reads one page further back (to block ${b.floor()}) and stops`);
    // a new visit carries on where the last one stopped, without reading again what's kept
    H.newVisit(); b = H.book(net, "t.long"); const before = checked;
    await b.top(950);
    ok(b.rows().length === second.length && checked === before && b.floor() < lowest, "a later visit has what the last one read, proves none of it again, and carries on from there");
    await b.back(0);
    const whole = b.rows(), want = all.filter(r => !lies.has(r.id));
    // (the block of 700: a node lists 500 of a block at most, so 200 of that one can't be had; everything else is there, once each)
    const missing = want.filter(r => !whole.some(x => x.id === r.id));
    ok(b.complete() && new Set(whole.map(r => r.id)).size === whole.length && missing.every(r => r.height === 520) && missing.length === 200 && !whole.some(r => lies.has(r.id)) && whole[0].height === 900 && whole[whole.length - 1].height === 1,
      `read to the beginning it has everything, once each, newest first (${whole.length} records; a record that doesn't prove is left out; of a block holding more than a page, what a node will list)`);
    // new records at the top: a page, and what's newer than what's kept
    const n0 = asked; for (let j = 0; j < 12; j++) all.push({ id: `0xnew${j.toString().padStart(4, "0")}`, uri: `n${j}`, height: 960 + j, time: (960 + j) * 120 });
    await b.top(1010);
    ok(b.rows().length === whole.length + 12 && asked === n0 && b.complete(), "what's new since comes with the next look at the top, at no more cost than the look");
    // a long time away: the top is read down until it meets what's kept
    for (let h = 1011, j = 0; h < 2300; h++, j++) all.push({ id: `0xgap${j.toString().padStart(5, "0")}`, uri: `g${j}`, height: h, time: EPOCH + h * 120 });
    H.newVisit(); b = H.book(net, "t.long"); await b.top(2400);
    ok(b.complete() && b.rows().length === whole.length + 12 + 1289 && new Set(b.rows().map(r => r.id)).size === b.rows().length, "after a long while away, the top is read down until it meets what was kept, and nothing is missed or doubled");
    // a node too old to page (it lists the newest 500 whatever it's asked): no going round in circles
    const paging = globalThis.fetch;
    (globalThis as any).fetch = async (url: string) => { asked++; const m = /\/proposals\/[^/]+\/(\d+)\?before=(\d+)$/.exec(url)!, rows = [...all].reverse().slice(0, +m[1]); return { ok: true, json: async () => ({ proposals: rows.map(r => ({ proposal_id: r.id, uri: r.uri, height: r.height, time: r.time })) }) } as any; };
    H.newVisit(); const old = H.book({ ...net, node: "https://old.test" }, "t.long"), a0 = asked; await old.top(2400); await old.back(0);
    ok(old.complete() && old.rows().length > 0 && old.rows().length <= 500 && asked - a0 <= 2, "a node that can only list the newest page is asked once more and left at that");
    globalThis.fetch = paging;
    // whoever needs it all at once still can
    H.newVisit(); const everything = await H.readAll(net, "t.other", 2400);
    ok(everything.length === whole.length + 12 + 1289, "and read all at once, as before, it's the same history");
  } finally { globalThis.fetch = realFetch; }
}
// ── how a traveller looks: a number in the save's head, for whoever draws them, and no part of what's checked ──
{
  const L = await import("./src/look");
  let round = true, n = 0;
  for (let build = 0; build < L.BUILDS.length; build++) for (let hair = 0; hair < L.HAIRS.length; hair++) for (let tone = 0; tone < L.TONES.length; tone++) for (let skin = 0; skin < L.SKINS.length; skin++) for (let beard = 0; beard < L.BEARDS.length; beard++) {
    const l = { build, hair, tone, skin, beard }, back = L.unpackLook(L.packLook(l)); n++; if (!back || JSON.stringify(back) !== JSON.stringify(l)) round = false;
  }
  ok(round && n === 2 * 5 * 8 * 6 * 3, "every look there is to choose goes into its number and comes back out the same");
  ok(L.unpackLook(3) === null && L.unpackLook(-1) === null && L.unpackLook(1 << 13) === null && L.unpackLook(5 << 2) === null && L.unpackLook(1.5) === null, "a number that isn't a look isn't read as one");
  const key = "0x" + "7a".repeat(20), born = L.lookOfKey(key);
  ok(born.build === 0 && born.hair === 0 && born.beard === 0 && born.tone < 6 && born.skin < 4 && L.lookToKeep(key, born) === undefined && JSON.stringify(L.lookOf(key)) === JSON.stringify(born) && JSON.stringify(L.lookOf(key, 8191)) === JSON.stringify(born),
    "with nothing chosen (or nonsense), a traveller is drawn as they always were, and nothing's written for it");
  const chosen = L.packLook({ build: 1, hair: 2, tone: 6, skin: 4, beard: 2 }), c36 = chosen.toString(36);
  const you = { ...S.NEW_PLAYER, logs: 3 }, who = D.packDense(you)!;
  const plain = saveText(77, "ab12", you, [], "", 3), first = saveText(77, "ab12", you, [], "", 3, chosen), dense = saveDense(77, "ab12", who, "AA", "", 3), second = saveDense(77, "ab12", who, "AA", "", 3, chosen);
  const r0 = fromRecords(toRecords("t0", plain))!, r1 = fromRecords(toRecords("t1", first))!, r2 = fromRecords(toRecords("t2", second))!, r3 = fromRecords(toRecords("t3", dense))!;
  ok(plain.startsWith("25.ab12.3~") && dense.startsWith("25.ab12.3.2~") && r0.look === undefined && r3.look === undefined && !("look" in r0), "a save that says nothing of looks is written and read exactly as before");
  ok(first.startsWith(`25.ab12.3.1.${c36}~`) && second.startsWith(`25.ab12.3.2.${c36}~`) && r1.look === chosen && r2.look === chosen && r1.evs !== null && r1.dense === null && r2.dense === "AA" && r1.rules === 3 && S.packPlayer(r1.you) === S.packPlayer(you),
    "a look rides after the rules and the way of writing, whichever way the save is written");
  ok(fromRecords(toRecords("t4", first.replace(`.1.${c36}~`, ".1.zzzz~")))!.look === undefined && fromRecords(toRecords("t5", second.replace(`.2.${c36}~`, ".2.3~")))!.look === undefined && fromRecords(toRecords("t6", second.replace(`.2.${c36}~`, ".2.3~")))!.dense === "AA",
    "a look that makes no sense is left out, and the save still reads");
  // a journey to the fire and a rest, saved once with a look and once without: both count, and count the same
  const hashAt = async (h: number) => (h * 2654435761 % 4294967296).toString(16).padStart(64, "d");
  const addr = "0x" + "5b".repeat(20), block = 900, sd = await seedOf(await hashAt(block), addr, ""), s = S.start(S.NEW_PLAYER, sd), did: S.Ev[] = [], say = (e: S.Ev) => { did.push(e); return [e]; }, c0 = S.theWorld().camps[0];
  S.step(s, say({ t: 0, k: "to", x: c0.x + 3, y: c0.y + 4 })); for (let k = 0; k < 4000 && s.path.length; k++) S.step(s, []);
  S.step(s, say({ t: s.tick, k: "to", x: c0.x, y: c0.y + 1 })); for (let k = 0; k < 4000 && (s.path.length || S.atCamp(s) < 0); k++) S.step(s, []);
  S.step(s, say({ t: s.tick, k: "save" }));
  const inputs = D.writeChecked(S.NEW_PLAYER, sd, 0, S.RULES, did, S.packPlayer(s.you))!, land = block + 6;
  const went = async (look?: number) => {
    const text = saveDense(block, "", D.packDense(s.you)!, inputs, "", S.RULES, look), tag = (await hashText(`${sd}|${text}`)).slice(0, 12);
    const rows: Row[] = toRecords(tag, text).map((t, k) => ({ id: `${tag}${k}`, text: t, height: land, time: EPOCH + land * 120, author: addr }));
    return { tag, j: (await walk(addr, groupsBy(rows).get(addr)!, land + 100, async h => ({ hash: await hashAt(h), time: EPOCH + h * 120 }))).journeys[0], look: fromRecords(rows.map(r => r.text))!.look };
  };
  const bare = await went(), dressed = await went(chosen);
  ok(bare.j.good && dressed.j.good && bare.j.ticks === dressed.j.ticks && S.packPlayer(bare.j.you) === S.packPlayer(dressed.j.you) && bare.tag !== dressed.tag && bare.look === undefined && dressed.look === chosen,
    "a save counts just the same with a look in it as without; only its name differs");
}

// ── who's here now (here.ts): what a traveller says of themselves, written down and read back ──
{
  const Hr = await import("./src/here"), w = S.theWorld(), c = w.camps[0], x = c.x + 0.5 - S.W / 2, z = c.y + 1.5 - S.H / 2;
  const me: import("./src/here").Here = { x, z, h: -2.5, st: "w", gear: [2, 0, 4], hat: 2026, rare: 5, mast: 0b100001, look: 3053 };
  const text = Hr.tellHere(me), back = Hr.readHere(text);
  ok(!!back && back.x === +x.toFixed(2) && back.z === +z.toFixed(2) && back.h === -2.5 && back.st === "w" && back.gear.join() === "2,0,4" && back.hat === 2026 && back.rare === 5 && back.mast === 33 && back.look === 3053 && new TextEncoder().encode(text).length < 64,
    `where someone is, what they're doing and what they're wearing goes into a few dozen characters and comes back (${text})`);
  ok(Hr.readHere(Hr.tellHere({ ...me, look: undefined }))!.look === undefined && Hr.readHere(Hr.tellHere({ ...me, st: "s", h: 3.14 }))!.st === "s", "with no look chosen, and sat by a fire, the same");
  const sea = w.tiles.findIndex(t => t === S.T.Water), rock = w.tiles.findIndex(t => t === S.T.Rock), at = (i: number) => ({ x: i % S.W + 0.5 - S.W / 2, z: Math.floor(i / S.W) + 0.5 - S.H / 2 });
  const bad = [text.replace("f1", "f2"), text + ",1", text.replace(",w,", ",q,"), text.replace(",204,", ",205,"), text.replace(",3053", ",8191"), text.replace(",5,33,", `,${1 << S.RARES.length},33,`), text.replace(",5,33,", ",5,64,"), Hr.tellHere({ ...me, x: 60 }), Hr.tellHere({ ...me, ...at(sea) }), Hr.tellHere({ ...me, ...at(rock) }), Hr.tellHere({ ...me, x: NaN }), Hr.tellHere({ ...me, h: 12.3 }), "", "f1,,,,,,,,,", text.replace(/^f1,[^,]+/, "f1,1e2")];
  ok(bad.every(t => Hr.readHere(t) === null), "what doesn't make sense isn't read: another version, a stance or a look there isn't, more than can be carried, out at sea, up in the rock, off the map");
  const xp = S.SKILLS.map((_, i) => i === 0 || i === 5 ? S.xpFor(99) : S.xpFor(40));
  ok(Hr.mastered(xp) === 0b100001 && Hr.mastered(Hr.xpOf(0b100001)) === 0b100001 && Hr.mastered(S.NEW_PLAYER.xp) === 0 && masteryOf(Hr.xpOf(0b100001))?.id === masteryOf(xp)?.id, "the skills someone has mastered are said as a bit each, and the cape drawn from that is the one they wear");
}

// ── said aloud (here.ts): a line to whoever's near, and a wave ──
{
  const Hr = await import("./src/here"), bytes = (t: string) => new TextEncoder().encode(t).length;
  const a = Hr.readAloud(Hr.tellSaid("  Anyone seen the whale?\n It was off the east shore.  "));
  ok(!!a && "say" in a && a.say === "Anyone seen the whale? It was off the east shore.", "a line said aloud comes back as it was said, tidied to one line");
  const w = Hr.readAloud(Hr.WAVE);
  ok(!!w && "wave" in w, "and a wave as a wave");
  const long = Hr.tidySaid("x".repeat(300)), wide = Hr.tidySaid("\u{1F33F}".repeat(300)), told = Hr.tellSaid("\u{1F33F}".repeat(300));
  ok([...long].length === Hr.SAID_MAX && [...wide].length <= Hr.SAID_MAX && bytes(told) <= 256 && Hr.readAloud(told) !== null, `a line is ${Hr.SAID_MAX} characters at most, and never more than a door takes (${bytes(told)} bytes at its longest)`);
  ok(Hr.tidySaid("left\u202Eright\u2066 \u200B\uFEFFhere") === "leftright here" && Hr.tidySaid("a\u0301\u0301\u0301\u0301\u0301\u0301b") === "a\u0301\u0301b" && Hr.tidySaid("\u0645\u06CC\u200C\u062E\u0648\u0627\u0647\u0645") === "\u0645\u06CC\u200C\u062E\u0648\u0627\u0647\u0645",
    "what would turn the writing round, hide in it or pile up over it is taken out; what some writing needs between its letters is left");
  ok([" ", "s1,", "s1, \n ", "s2,hello", "w2", "w1 ", "hello", "f1"].every(t => Hr.readAloud(t) === null) && Hr.readHere(Hr.tellSaid("hello")) === null && Hr.readHere(Hr.WAVE) === null,
    "nothing said, or said some other way, isn't a line; and neither a line nor a wave is taken for where someone is");
}

// ── one traveller, one place (here.ts): of two pages of the same traveller, the one opened last is the one that's seen ──
{
  const Hr = await import("./src/here");
  const a = { since: 1_764_500_000_000, word: "k3f9a2" }, b = { since: 1_764_500_060_000, word: "b7q1zz" }, twin = { since: a.since, word: "z0000" };
  const back = Hr.readSince(Hr.tellSince(a.since, a.word));
  ok(!!back && back.since === a.since && back.word === a.word, "when a page was opened comes back as it was said");
  ok(Hr.isLater(a, b) && !Hr.isLater(b, a) && Hr.isLater(a, twin) !== Hr.isLater(twin, a) && !Hr.isLater(a, a), "of two pages, each works out the same one to be the later: by when they were opened, or by their words if that was the same instant");
  ok(["h1", "h1,12,abcd", "h1,1764500000000", "h1,1764500000000,AB CD", "h1,1764500000000,abc", "h2,1764500000000,abcd", "h1,-1764500000000,abcd"].every(t => Hr.readSince(t) === null)
    && Hr.readHere(Hr.tellSince(a.since, a.word)) === null && Hr.readAloud(Hr.tellSince(a.since, a.word)) === null && Hr.readSince(Hr.WAVE) === null,
    "nothing else is taken for it, and it's taken for nothing else (a page from before this was thought of just passes it over)");
}

// ── things to be seen (sights.ts): by the clock, the same for everyone, and each of them where it can be ──
{
  const G = await import("./src/sights"), { DAY, timeOfDay } = await import("./src/sky"), w = S.theWorld();
  let whales = 0, stags = 0, showers = 0, light = true, atSea = true, onGrass = true, timed = true, dark = true;
  const DAYS = 600, day0 = 1_480_000;
  for (let day = day0; day < day0 + DAYS; day++) for (const g of G.sightsOf(day)) {
    const u0 = g.t0 / DAY - day, u1 = (g.t0 + g.dur) / DAY - day;
    if (g.kind === "whale") {
      whales++; if (u0 < 0.05 || u1 > 0.5) light = false;
      // out past the edge of the map and the rocks drawn round it, on both ends of its way
      const r = G.whaleOf(day); for (const p of [r.from, r.to]) { const tx = p.x + S.W / 2, ty = p.y + S.H / 2; if (tx > -9 && tx < S.W + 9 && ty > -9 && ty < S.H + 9) atSea = false; }
    } else if (g.kind === "stag") {
      stags++; if (u0 < 0.4 || u1 > 0.76) light = false;
      const r = G.stagOf(day);
      for (const p of r.pts) { const tx = Math.floor(p.x + S.W / 2), ty = Math.floor(p.z + S.H / 2), i = ty * S.W + tx, t = w.tiles[i]; if ((t !== S.T.Grass && t !== S.T.Forest) || w.treeAt[i] >= 0 || w.plot[i] || w.camps.some(c => (c.x - tx) ** 2 + (c.y - ty) ** 2 <= 49)) onGrass = false; }
      if (Math.abs(r.stay.reduce((a, b) => a + b, 0) + r.walk.reduce((a, b) => a + b, 0) - g.dur) > 0.01 || r.stay.some(v => v < 3) || r.pts.length !== 14) timed = false;
    } else {
      showers++;
      for (const at of [g.t0, g.t0 + g.dur]) { const tod = timeOfDay(at * 1000); if (tod > 0.2 && tod < 0.8) dark = false; }
    }
  }
  ok(whales > DAYS * 0.34 && whales < DAYS * 0.5 && stags > DAYS * 0.3 && stags < DAYS * 0.46 && showers > DAYS * 0.26 && showers < DAYS * 0.42, `over ${DAYS} island days: a whale on about two in five (${whales}), a stag on a little over a third (${stags}), falling stars on a third of the nights (${showers})`);
  ok(light && dark, "the whale and the stag come by day, the stag gone before dusk; the stars fall in the dark");
  ok(atSea, "a whale keeps to open sea, out past the island's edge");
  ok(onGrass && timed, "a stag walks only open ground among the trees, well away from the camps, and its standing and walking come to its few minutes exactly");
  ok(JSON.stringify(G.sightsOf(day0 + 7)) === JSON.stringify(G.sightsOf(day0 + 7)) && G.whaleOf(day0 + 7).from.equals(G.whaleOf(day0 + 7).from) && G.sightIn(day0 * DAY, "stag", 0.5) > 0, "and it's all worked out from the clock alone, so it's the same for whoever is looking");
}

// ── a camp's things: on open, near-level ground at every camp, whatever cliff is at its elbow ──
{
  const { layoutOf } = await import("./src/camp"), { heightAt, tileCentre } = await import("./src/land"), w = S.theWorld();
  let stood = true, apart = true, usual = 0;
  w.camps.forEach((cp, ci) => {
    const l = layoutOf(ci), c = tileCentre(cp.x, cp.y), y = heightAt(c.x, c.y);
    const things: [number, number][] = [l.sign, l.board, [l.bed[0], l.bed[1]], ...l.seats.map(s => [s[0], s[1]] as [number, number])];
    for (const [x, z] of things) { const tx = Math.floor(c.x + x + S.W / 2), ty = Math.floor(c.y + z + S.H / 2), t = w.tiles[ty * S.W + tx]; if ((t !== S.T.Grass && t !== S.T.Forest) || w.plot[ty * S.W + tx] || Math.abs(heightAt(c.x + x, c.y + z) - y) >= 0.9) stood = false; }
    for (let i = 0; i < things.length; i++) for (let j = i + 1; j < things.length; j++) if (Math.hypot(things[i][0] - things[j][0], things[i][1] - things[j][1]) < 0.55) apart = false;
    if (l.board[0] === -1.95 && l.sign[0] === 2.4 && l.bed[2] === 0) usual++;
  });
  ok(stood, "at every camp the sign, the board, the bedroll and the seats stand on open ground, near the fire's level");
  ok(apart, "and none of them on top of another");
  ok(usual >= 3, "and a camp with room for everything is laid out as it always was");
}

// ── Old Mossback (from the fourth rules on): asleep six days in seven, and on the seventh as hard as he's meant to be ──
{
  const SAT = Date.UTC(2026, 11, 5) / 1000, NOON = SAT + 12 * 3600, WED = SAT - 3 * 86400, U = S.U;
  ok(S.visiting(SAT) && S.visiting(SAT + 86399) && !S.visiting(SAT - 1) && !S.visiting(SAT + 86400) && new Date(SAT * 1000).getUTCDay() === 6
    && S.visitOf(SAT) === S.visitOf(SAT + 86399) && S.visitOf(SAT + 7 * 86400) === S.visitOf(SAT) + 1 && S.visitOf(SAT - 1) === S.visitOf(SAT) - 1 && S.visitOf(SAT + 7 * 86400 - 1) === S.visitOf(SAT),
    "Old Mossback is up from midnight to midnight on a Saturday by the island's clock, and each Saturday is a visit of its own");
  const strong = (lvl: number, blade: number, armour: number, more: Partial<S.Player> = {}): S.Player => { const p: S.Player = { ...structuredClone(S.NEW_PLAYER), xp: [S.xpFor(lvl), 0, 0, 0, 0, S.xpFor(50)], gear: [blade, 0, armour], tonics: 6, meals: 8, ...more }; return { ...p, hp: S.maxHp(p) }; };
  const seedN = (i: number) => (i * 7919 + 13).toString(16).padStart(8, "0").repeat(8);
  // someone going at him: stepping back out of the way when the fists go up (or not), until it's over one way or the other
  function fight(you: S.Player, sd: string, when: number, dodge: boolean, most = 20 * 60 * 12, rules = S.RULES) {
    const s = S.start(you, sd, when, rules), m = S.mossOf(s)!, evs: S.Ev[] = [];
    let now: S.Ev[] = [{ t: 0, k: "on", id: m.id }], seen = -1, slams = 0, struck = 0, back = 0, shrugs = 0, swats = 0, got = -2;
    while (s.tick < most && s.you.mossN === you.mossN && !s.deaths) {
      evs.push(...now); S.step(s, now); now = [];
      for (const x of s.fx) { if (x.kind === "wind") seen = s.tick + 12; if (x.kind === "slam") { slams++; if (x.n) struck++; else if (dodge && s.task?.kind === "fight" && s.task.id === m.id) back++; } if (x.kind === "shrug") shrugs++; if (x.kind === "swat") swats++; if (x.kind === "bested") got = x.n ?? -1; }
      s.fx.length = 0;
      if (dodge && seen === s.tick && m.wind! > 0) { const dx = s.x - m.x, dy = s.y - m.y, d = Math.hypot(dx, dy) || 1; now = [{ t: s.tick, k: "to", x: Math.floor((m.x + dx / d * 4.6 * U) / U), y: Math.floor((m.y + dy / d * 4.6 * U) / U) }]; }
      if (!s.task && !s.path.length && !s.dodge && m.wind === 0 && !now.length && s.you.mossN === you.mossN && !s.deaths) now = [{ t: s.tick, k: "on", id: m.id }];
    }
    return { s, m, evs, slams, struck, back, shrugs, swats, got };
  }
  // off his day: a hill, and nothing to be done to it. And under the rules before him, no hill at all
  {
    const s = S.start(strong(80, 4, 4), seed, WED), m = S.mossOf(s)!, s3 = S.start(strong(80, 4, 4), seed, 0, 3);
    S.step(s, [{ t: 0, k: "on", id: m.id }]);
    const idle = !s.task && !s.path.length;
    S.step(s, [{ t: 1, k: "to", x: S.MOSS.x, y: S.MOSS.y }]); for (let i = 0; i < 20 * 40; i++) S.step(s, []);
    const tx = Math.floor(s.x / U), ty = Math.floor(s.y / U), kept = Math.abs(tx - S.MOSS.x) > 1 || Math.abs(ty - S.MOSS.y) > 1;
    S.step(s3, [{ t: 0, k: "to", x: S.MOSS.x, y: S.MOSS.y }]); for (let i = 0; i < 20 * 40; i++) S.step(s3, []);
    ok(m.kind === "troll" && m.id === s.foes.length - 1 && !S.mossUp(s) && idle && kept && m.hp === S.KINDS.troll.hp && s.you.hp === S.maxHp(s.you),
      "on any other day he's a hill: there's nothing to fight, and no walking through him");
    ok(S.mossOf(s3) === null && s3.foes.every(x => x.kind !== "troll") && s3.foes.length === s.foes.length - 1 && Math.floor(s3.x / U) === S.MOSS.x && Math.floor(s3.y / U) === S.MOSS.y,
      "under the rules before him there's no hill there: what was saved then plays as it did");
    // and the creatures are where they were, but for any that would have stood where he sleeps
    const lair = (x: S.Foe) => Math.abs(x.home[0] - S.MOSS.x) <= 1 && Math.abs(x.home[1] - S.MOSS.y) <= 1;
    ok(s.foes.slice(0, -1).every(x => !lair(x)), "and nothing else makes its home where he sleeps");
  }
  // on his day
  const kit = strong(70, 3, 3), won = fight(kit, seedN(1), NOON, true);
  ok(won.s.you.mossN === 1 && won.s.you.moss === S.visitOf(NOON) && (won.s.you.rare >> S.FOUND & 1) === 1 && won.got === S.FOUND && won.m.dead > 0 && !S.mossUp(won.s) && !won.s.task,
    `someone strong enough who steps out of the way of his fists sends him back to sleep (in ${(won.s.tick / 20).toFixed(0)} seconds), and carries his rune from then on`);
  ok(won.s.you.xp[0] === kit.xp[0] + S.KINDS.troll.xp && won.s.you.kills === 0 && won.s.you.hides === 0,
    "blows landed on him teach nothing by themselves: what's learned is learned once, on seeing him off");
  ok(JSON.stringify(fight(kit, seedN(1), NOON, true, undefined, 4).s.you) === JSON.stringify(fight(kit, seedN(1), NOON, true, undefined, 5).s.you), "and he's the same under the fourth rules, which brought him, as under the fifth");
  ok(won.slams >= 3 && won.struck === 0 && won.back === won.slams && won.swats > 10,
    `stepping back while the fists are up, they land on nobody (${won.slams} of them), and you go back at him by yourself each time`);
  const stood = fight(kit, seedN(1), NOON, false);
  ok(stood.struck >= 2 && stood.struck === stood.slams, "standing where you are, they land on you");
  ok(JSON.stringify(S.replay(kit, seedN(1), won.evs, won.s.tick, NOON).you) === JSON.stringify(won.s.you) && JSON.stringify(S.replay(kit, seedN(1), won.evs, won.s.tick, WED).you) !== JSON.stringify(won.s.you),
    "played again from its inputs and its time, the fight comes out the same; given another day, there was no fight");
  // once a visit: the same Saturday he stays a hill for you; the next, he's up again
  {
    const again = S.start(won.s.you, seedN(2), NOON + 3600), next = S.start(won.s.you, seedN(2), NOON + 7 * 86400);
    S.step(again, [{ t: 0, k: "on", id: S.mossOf(again)!.id }]);
    ok(!S.mossUp(again) && !again.task && S.mossUp(next), "once a visit: he's a hill again, for you, until his next");
    // (a stretch may take its dice from a block a little older than the one before it did: never a way to have a visit twice)
    const seenNext = { ...won.s.you, moss: S.visitOf(NOON) + 1, mossN: 2 }, back = S.start(seenNext, seedN(2), NOON), on = S.start(seenNext, seedN(2), NOON + 14 * 86400);
    ok(!S.mossUp(back) && S.mossUp(on), "and a visit earlier than the last one you saw him off on is over for you, whatever block the dice come from");
  }
  // the fifth time, a sapling; and never a second of either
  {
    const fifth = fight({ ...kit, moss: S.visitOf(NOON) - 1, mossN: 4, rare: 1 << S.FOUND }, seedN(3), NOON, true), sixth = fight({ ...kit, moss: S.visitOf(NOON) - 1, mossN: 5, rare: 3 << S.FOUND }, seedN(4), NOON, true);
    ok(fifth.s.you.mossN === 5 && fifth.got === S.FOUND + 1 && fifth.s.you.rare === (3 << S.FOUND) && sixth.s.you.mossN === 6 && sixth.got === -1 && sixth.s.you.rare === (3 << S.FOUND),
      "the fifth time, a sapling off his back; after that the count goes on and there's nothing more to carry");
  }
  // what's found by chance is still only the first five
  ok(S.RARES.length === 7 && S.FOUND === 5 && S.RARES.slice(S.FOUND).every(r => r.in === 0) && S.RARES.slice(0, S.FOUND).every(r => r.in > 0), "his two things are earned, and never turn up by chance");
  // too much for a newcomer, a near thing in iron, sure in steel
  {
    const rate = (you: S.Player, n: number) => Array.from({ length: n }, (_, i) => fight(you, seedN(100 + i), NOON, true)).filter(r => r.s.you.mossN === 1).length / n;
    const green = rate(strong(20, 1, 1), 12), iron = rate(strong(40, 2, 2), 30), steel = rate(strong(60, 3, 3), 12);
    ok(green === 0 && iron > 0.05 && iron < 0.75 && steel === 1, `he's too much for someone new (${Math.round(green * 100)}% of the time), a near thing at combat 40 in iron and hide (${Math.round(iron * 100)}%), and sure at 60 in steel (${Math.round(steel * 100)}%)`);
    const lost = fight(strong(20, 1, 1), seedN(100), NOON, true);
    ok(lost.s.deaths === 1 && lost.s.you.mossN === 0 && lost.m.hp === S.KINDS.troll.hp && lost.m.wind === 0 && lost.s.you.rare === 0, "fall to him and he shakes off whatever was done to him");
  }
  // leave him be and he shakes it off
  {
    const s = S.start(kit, seedN(5), NOON), m = S.mossOf(s)!;
    S.step(s, [{ t: 0, k: "on", id: m.id }]); let shrug = 0;
    while (m.hp > S.KINDS.troll.hp - 150 && s.tick < 20 * 120) { S.step(s, []); s.fx.length = 0; }
    const hurt = m.hp;
    // (a walk off when his fists aren't up is leaving, not stepping aside)
    while (m.wind! > 0) { S.step(s, []); s.fx.length = 0; }
    S.step(s, [{ t: s.tick, k: "to", x: S.MOSS.x - 14, y: S.MOSS.y + 3 }]);
    for (let i = 0; i < 20 * 30 && !shrug; i++) { S.step(s, []); if (s.fx.some(x => x.kind === "shrug")) shrug = s.tick; s.fx.length = 0; }
    ok(hurt < S.KINDS.troll.hp && shrug > 0 && m.hp === S.KINDS.troll.hp && !s.dodge && s.you.mossN === 0, "walk away from him and he's as he was before you began");
  }
  // his day begins and ends by the clock, in the middle of a stretch as much as between two
  {
    const eve = S.start(kit, seedN(6), SAT - 30);
    const before = S.mossUp(eve); for (let i = 0; i < 20 * 31; i++) S.step(eve, []);
    const late = S.start(kit, seedN(6), SAT + 86400 - 40), ml = S.mossOf(late)!;
    S.step(late, [{ t: 0, k: "on", id: ml.id }]); let mid = false;
    for (let i = 0; i < 20 * 39; i++) { S.step(late, []); if (ml.hp < S.KINDS.troll.hp) mid = true; }
    const fighting = late.task?.kind === "fight"; for (let i = 0; i < 20 * 3; i++) S.step(late, []);
    ok(!before && S.mossUp(eve) && S.clockOf(eve) === SAT + 1, "at midnight he gets up, whoever's there to see it");
    ok(mid && fighting && !S.mossUp(late) && !late.task && ml.hp === S.KINDS.troll.hp && late.you.mossN === 0, "and at the next he sits down, finished with or not");
  }
  // written down: a 27th number, only for those who've seen him off
  {
    const all = { ...strong(90, 4, 4), camp: 2, hat: 2026, rare: 127, moss: S.visitOf(NOON), mossN: 12 }, bare = { ...strong(50, 2, 2), moss: S.visitOf(NOON), mossN: 1, rare: 1 << S.FOUND };
    const count = (p: S.Player) => S.packPlayer(p).split(".").length;
    ok(count(S.NEW_PLAYER) === 24 && count({ ...S.NEW_PLAYER, hat: 2026 }) === 25 && count({ ...S.NEW_PLAYER, rare: 3 }) === 26 && count(bare) === 27
      && [all, bare].every(p => JSON.stringify(S.unpackPlayer(S.packPlayer(p))) === JSON.stringify(p) && S.packPlayer(D.unpackDense(D.packDense(p)!)!) === S.packPlayer(p))
      && S.unpackPlayer(S.packPlayer(S.NEW_PLAYER))!.mossN === 0 && S.unpackPlayer(`${S.packPlayer(S.NEW_PLAYER)}.0.0.${(2970).toString(36)}`)!.moss === 0 && S.unpackPlayer(S.packPlayer({ ...all, rare: 128 })) === null && S.unpackPlayer(S.packPlayer(all) + ".1") === null,
      "a traveller who's seen him off is written with one number more, either way of writing, and reads back the same; nobody else's save is a character longer");
  }
  // and a save of it checks out, by the clock of the block its dice came from
  {
    const hashAt = async (h: number) => (h * 2654435761 % 4294967296).toString(16).padStart(64, "e"), addr = "0x" + "6d".repeat(20), c = w.camps[0], BLOCK = 5000, from = kit, SEEN = "5ee5ee5ee5ee";
    // someone already checked as far as a save of theirs, who goes at him in a stretch whose dice come from block 5000, and rests
    const stretch = async (time0: number) => {
      const blockAt = async (h: number) => ({ hash: await hashAt(h), time: time0 + h * 120 }), when = time0 + BLOCK * 120;
      const sd = await seedOf(await hashAt(BLOCK), addr, SEEN), r = fight(from, sd, when, true), s = r.s, evs = r.evs;
      const say = (e: S.Ev) => { evs.push(e); S.step(s, [e]); };
      say({ t: s.tick, k: "to", x: c.x, y: c.y + 1 }); while (s.path.length || S.atCamp(s) < 0) S.step(s, []);
      say({ t: s.tick, k: "save" });
      return { sd, when, evs, you: structuredClone(s.you), blockAt };
    };
    const walked = async (m: Awaited<ReturnType<typeof stretch>>, way: 1 | 2, rules = S.RULES, blockAt = m.blockAt) => {
      const land = BLOCK + 30, text = way === 1 ? saveText(BLOCK, SEEN, m.you, m.evs, "", rules) : saveDense(BLOCK, SEEN, D.packDense(m.you)!, D.writeChecked(from, m.sd, m.when, S.RULES, m.evs, S.packPlayer(m.you))!, "", rules);
      const tag = (await hashText(`${m.sd}|${text}`)).slice(0, 12);
      const rows: Row[] = [{ id: `${SEEN}0`, text: `roam ${SEEN} 1/1 x`, height: BLOCK - 20, time: 0, author: addr }, ...toRecords(tag, text).map((x, k) => ({ id: `${tag}${k}`, text: x, height: land, time: 0, author: addr }))];
      return (await walk(addr, groupsBy(rows).get(addr)!, land + 100, blockAt, { tag: SEEN, you: from, block: BLOCK - 10, began: (await blockAt(BLOCK - 20)).time, spent: 0 })).journeys[0];
    };
    const sat = await stretch(NOON - BLOCK * 120), wed = await stretch(NOON - 3 * 86400 - BLOCK * 120), j1 = await walked(sat, 1), j2 = await walked(sat, 2);
    ok(sat.you.mossN === 1 && !!j1?.good && !!j2?.good && j1.you.mossN === 1 && j2.you.mossN === 1 && j1.rules === S.RULES && j1.winter === sat.when && D.same(j1.evs, j2.evs),
      "a save of seeing him off checks out, written either way: whoever checks it plays it by the clock of the block its dice came from");
    // the same save laid against a Wednesday's block: there was nobody to fight, and it doesn't count
    const j3 = await walked(sat, 1, 4, wed.blockAt);
    ok(wed.you.mossN === 0 && !!j3 && !j3.good, "and the same save against a block from any other day doesn't count");
    // nor under the rules before him: there, the same inputs do nothing to a hill that isn't there
    const j4 = await walked(sat, 1, 3);
    ok(!!j4 && !j4.good, "nor as a save under the rules before him");
    // nor against a Saturday from before he'd come to the island at all
    const early = await stretch(NOON - 7 * 86400 - BLOCK * 120), j5 = await walked(early, 1);
    ok(early.you.mossN === 1 && !!j5 && !j5.good, "and no stretch can be laid against a Saturday from before he came");
    // who was first, and how many since
    const other = "0x" + "1c".repeat(20), d1 = deedsOf(undefined, [{ ...j1, height: 5030, time: sat.when + 3600 }]), d2 = deedsOf(undefined, [{ ...j1, height: 5031, time: sat.when + 3720 }]), none = deedsOf(undefined, [{ ...j1, you: from, height: 5029, time: sat.when }]);
    const mem = memoryOf([{ addr: other, deeds: d2 }, { addr, deeds: d1 }, { addr: "0x" + "9e".repeat(20), deeds: none }]);
    ok(mem.moss?.addr === addr && mem.moss.time === sat.when + 3600 && mem.moss.since === 1 && none.moss === null && memoryOf([{ addr, deeds: none }]).moss === null,
      "and the island remembers who saw him off first, and how many have since");
  }
}

// ── the fifth rules: an even pace. What a fish, an herb, a piece of ore and a dish teach, and what a blow does ──
{
  // the same work under the fourth rules and the fifth: the same things come of it, and teach what each rules' table says
  const work = (rules: number, skill: number, id: (s: S.Session) => number, ticks: number, enough = 99) => {
    const xp = [S.xpFor(60), 0, 0, 0, 0, 0]; xp[skill] = S.xpFor(85);
    const s = S.start({ ...S.NEW_PLAYER, xp: xp as any, gear: [3, 4, 3], hp: 60 }, seed, EPOCH, rules), x0 = s.you.xp[skill]; let said = 0; const got: number[] = [];
    S.step(s, [{ t: 0, k: "on", id: id(s) }]);
    while (s.tick < ticks && got.length < enough) { for (const f of s.fx) if (f.kind === "ore" || f.kind === "fish") got.push(f.n ?? 0); else if (f.kind === "herb") said++; s.fx.length = 0; S.step(s, []); }
    return { gained: s.you.xp[skill] - x0, got, said, s };
  };
  // (veins there's a way to from the first fire: some are across the water, or up where nobody climbs)
  const here = S.start(S.NEW_PLAYER, seed, EPOCH), reached = (v: S.Vein) => S.pathTo(here, v.x, v.y).length > 0;
  const plain = w.veins.findIndex(v => !v.rich && reached(v)), rich = w.veins.findIndex(v => v.rich && reached(v)), sum = (ks: number[], table: number[], k = 2) => ks.reduce((a, i) => a + ((table[i] * k) >> 1), 0);
  const o4 = work(4, 2, s => S.idOf.vein(s, plain), 1500), o5 = work(5, 2, s => S.idOf.vein(s, plain), 1500), r5 = work(5, 2, s => S.idOf.vein(s, rich), 40000, 6);
  ok(o5.got.length >= 3 && o5.got.join() === o4.got.join() && o5.gained === sum(o5.got, S.TEACH.ore) && o4.gained === sum(o4.got, S.FINDS.ore.map(x => x[1])) && r5.got.length >= 5 && r5.gained === sum(r5.got, S.TEACH.ore, 3) && o4.gained > 6 * o5.gained,
    `under the fifth rules a piece of ore teaches what the new table says (${o5.got.length} pieces: ${o5.gained} where it was ${o4.gained}), a rich vein's half as much again, and the same ore comes out of the rock either way`);
  const f4 = work(4, 4, s => S.idOf.spot(s, 0), 3000), f5 = work(5, 4, s => S.idOf.spot(s, 0), 3000);
  ok(f5.got.length >= 3 && f5.got.join() === f4.got.join() && f5.gained === f5.got.reduce((a, i) => a + S.TEACH.fish[i], 0) && f4.gained === f4.got.reduce((a, i) => a + S.FINDS.fish[i][1], 0), "and a fish the same");
  ok(["fish", "herb", "ore"].every(k => (S.TEACH as any)[k].length === (S.FINDS as any)[k].length && (S.TEACH as any)[k].every((x: number, i: number, all: number[]) => !i || x > all[i - 1])) && S.TEACH.dish.length === S.DISHES.length && S.TEACH.dish.every((d, i, all) => d[0] > d[1] && (!i || d[0] > all[i - 1][0])),
    "each table has a line for every kind there is, and something better always teaches more");
  // a fight: 2 for each point of harm where it was 4, and half for the kill
  const brawl = (rules: number) => {
    const s = S.start({ ...S.NEW_PLAYER, xp: [S.xpFor(70), 0, 0, 0, 0, 0], gear: [4, 0, 4], hp: 80 }, seed, EPOCH, rules), slime = s.foes.find(f => f.kind === "slime")!; let harm = 0;
    S.step(s, [{ t: 0, k: "on", id: slime.id }]);
    while (!slime.dead && s.tick < 6000) { for (const f of s.fx) if (f.kind === "hit") harm += f.n ?? 0; s.fx.length = 0; S.step(s, []); }
    for (const f of s.fx) if (f.kind === "hit") harm += f.n ?? 0;
    return { gained: s.you.xp[0] - S.xpFor(70), harm, dead: !!slime.dead };
  };
  const b4 = brawl(4), b5 = brawl(5);
  ok(b5.dead && b5.harm === b4.harm && b4.gained === 4 * b4.harm + S.KINDS.slime.xp && b5.gained === 2 * b5.harm + (S.KINDS.slime.xp >> 1), `a blow teaches 2 for each point of harm, and a kill half what it did (a slime seen off: ${b5.gained}, where it was ${b4.gained})`);
  // The pace, with no walking at all (the most any route could ever make of it): strokes an hour, by how
  // many it takes to come away with something, by what that teaches. Chopping old trees is the measure.
  const tries = (chance: number) => (1 - (1 - chance / 100) ** 6) / (chance / 100), mean = (table: number[], lvl: number, tiers: { 0: number }[]) => { const top = S.tierOf(tiers, lvl), odds = [45, 30, 15, 7, 3]; let x = 0, left = 100; for (let k = 0; k <= top; k++) { x += odds[k] * table[top - k]; left -= odds[k]; } return (x + left * table[0]) / 100; };
  const pace = (lvl: number, tools: number, ore: number[], fish: number[], dish: number[][]) => {
    const stroke = 36 - 5 * tools, hour = 3600 * S.TPS, wood = hour / stroke / tries(18 + (lvl >> 1)) * (lvl >= S.NEEDS ? 30 : 18), caught = hour / 46 / tries(22 + (lvl >> 1)), burn = Math.max(4, 36 - 2 * lvl) / 100, d = dish[S.tierOf(S.DISHES, lvl)];
    return { ore: hour / stroke / tries(20 + (lvl >> 1)) * mean(ore, lvl, S.FINDS.ore) / wood, fish: caught * mean(fish, lvl, S.FINDS.fish) / wood, dish: caught * ((1 - burn) * d[0] + burn * d[1]) / wood };
  };
  const was = (k: "ore" | "fish") => S.FINDS[k].map(x => x[1]), wasDish = S.DISHES.map(d => [d[1], d[2]]);
  const now = [1, 20, 40, 60, 80, 99].map(l => pace(l, Math.min(4, Math.floor(l / 20)), S.TEACH.ore, S.TEACH.fish, S.TEACH.dish)), then = pace(99, 4, was("ore"), was("fish"), wasDish);
  // (ore and wood are worked alike, so ore sits a little over wood here and comes level once the walk between veins is counted;
  //  a rich vein is half as much again, and there are nine of them on the island)
  ok(now.every(p => p.ore > 0.75 && p.ore < 1.4 && p.fish > 0.75 && p.fish < 1.3 && p.dish > 0.75 && p.dish < 1.3) && now[5].ore * 1.5 < 2,
    `with no walking at all, mining, fishing and cooking keep within a quarter or so of chopping's pace at every level (at 99: ${now[5].ore.toFixed(2)}, ${now[5].fish.toFixed(2)} and ${now[5].dish.toFixed(2)} of it), and a rich vein under twice`);
  ok(then.ore > 8 && then.fish > 1.8, `where under the rules before, the same sum came to ${then.ore.toFixed(1)} times chopping for mining and ${then.fish.toFixed(1)} for fishing`);
}
// ── the cathedral (sixth rules): its walls are in the way, its ground is cleared, and nothing else changes ──
{
  const sd = "c4".repeat(32), door: [number, number] = [SITE.x + 2, SITE.y], nave: [number, number] = [SITE.x + 8, SITE.y];
  const at = (s: S.Session, tx: number, ty: number) => { s.x = s.px = tx * S.U + S.U / 2; s.y = s.py = ty * S.U + S.U / 2; };
  const walkTo = (s: S.Session, tx: number, ty: number, most = 1200) => { S.step(s, [{ t: s.tick, k: "to", x: tx, y: ty }]); for (let k = 0; k < most && s.path.length; k++) S.step(s, []); return [Math.floor(s.x / S.U), Math.floor(s.y / S.U)]; };
  // the plan, in tiles: closed where the design has wall, open at the door and down the nave
  let walls = 0, floors = 0; for (let j = -HALF; j <= HALF; j++) for (let i = 0; i < LONG; i++) { if (wallAt(SITE.x + i, SITE.y + j)) walls++; if (insideAt(SITE.x + i, SITE.y + j)) floors++; }
  ok(walls > 60 && floors > 50 && !wallAt(...door) && !wallAt(...nave) && wallAt(door[0], door[1] - 1) && wallAt(door[0], door[1] + 1) && wallAt(SITE.x + LONG - 1, SITE.y) && wallAt(SITE.x + 8, SITE.y + 3) && [-1, 0, 1].every(j => insideAt(nave[0], nave[1] + j)) && !insideAt(SITE.x - 1, SITE.y),
    `the cathedral's plan on the island: ${walls} tiles of wall and pier, ${floors} of floor, a door one tile wide in the west front and a nave three wide behind it`);
  const w6 = S.start(S.NEW_PLAYER, sd, EPOCH, 6), w5 = S.start(S.NEW_PLAYER, sd, EPOCH, 5);
  const gone = w.trees.map((t, i) => i).filter(i => onGround(w.trees[i].x, w.trees[i].y)), herbsGone = w.herbs.map((h, i) => i).filter(i => onGround(w.herbs[i].x, w.herbs[i].y));
  // every open tile within the walls can be walked to from outside, bar the insides of the two towers (which have no door)
  at(w6, SITE.x - 2, SITE.y);
  let reached = 0, shut = 0; for (let j = -HALF; j <= HALF; j++) for (let i = 0; i < LONG; i++) if (insideAt(SITE.x + i, SITE.y + j)) { if (S.pathTo(w6, SITE.x + i, SITE.y + j).length) reached++; else shut++; }
  const way = S.pathTo(w6, ...nave);
  ok(shut === 2 && reached === floors - 2 && way.some(([x, y]) => x === door[0] && y === door[1]) && way.every(([x, y]) => !wallAt(x, y)), `from outside, the way to the middle of the nave is in at the door, and every floor but the towers' own can be reached (${reached} tiles)`);
  // walking at a wall from outside: you don't come through it
  at(w6, SITE.x + 8, SITE.y + HALF + 1);
  for (let k = 0; k < 200; k++) S.step(w6, [{ t: w6.tick, k: "dir", d: 1 }]);
  S.step(w6, [{ t: w6.tick, k: "dir", d: 0 }]);
  ok(Math.floor(w6.y / S.U) >= SITE.y + 4 && !wallAt(Math.floor(w6.x / S.U), Math.floor(w6.y / S.U)), "walked straight at, a wall stops you as a tree does");
  // tapped, a wall is walked up to
  at(w6, SITE.x + 8, SITE.y + HALF + 2);
  const by = walkTo(w6, SITE.x + 8, SITE.y + 3);
  ok(Math.abs(by[0] - (SITE.x + 8)) <= 1 && by[1] === SITE.y + 4, "and tapped, it's walked up to");
  // ground that was cleared for it is ground like any other: tapped, it's walked onto, not up to
  const cleared = gone.map(i => w.trees[i]).find(t => !wallAt(t.x, t.y) && !insideAt(t.x, t.y))!;
  at(w6, cleared.x + 2, cleared.y); const onto = walkTo(w6, cleared.x, cleared.y);
  ok(onto[0] === cleared.x && onto[1] === cleared.y, "where a tree was felled to clear its ground, you can walk");
  // in at the door and down the nave to the round end
  at(w6, SITE.x - 2, SITE.y);
  const end = walkTo(w6, SITE.x + 15, SITE.y, 2000);
  ok(end[0] === SITE.x + 15 && end[1] === SITE.y, "you can walk in at the west door and the length of the nave to the round end");
  // the lodge is in the way too
  ok(wallAt(...LODGE.bench) && wallAt(...LODGE.stack) && !insideAt(...LODGE.bench) && onGround(...LODGE.bench), "the masons' lodge stands on the cathedral's ground, south of the west front");
  // its ground is cleared: nothing grows there, and what stood there can't be had
  const tryTree = (rules: number) => { const s = S.start({ ...S.NEW_PLAYER, xp: [0, S.xpFor(S.NEEDS), 0, 0, 0, 0] }, sd, EPOCH, rules); S.step(s, [{ t: 0, k: "on", id: S.idOf.tree(s, gone[0]) }]); let chopped = false; for (let k = 0; k < 1500 && !chopped; k++) { S.step(s, []); if (s.fx.some(f => f.kind === "chop")) chopped = true; s.fx.length = 0; } return chopped; };
  ok(gone.length > 5 && herbsGone.length > 0 && !tryTree(6) && tryTree(5) && gone.every(i => !wallAt(w.trees[i].x, w.trees[i].y) ? S.pathTo((at(w6, w.trees[i].x - 0, w.trees[i].y), w6), w.trees[i].x, w.trees[i].y).length === 0 : true),
    `no tree or herb grows on its ground (${gone.length} trees and ${herbsGone.length} herbs that did are gone), and none of them is in the way`);
  ok(w6.treeBack.filter(v => v > 1e9).length === gone.length && w5.treeBack.every(v => v === 0) && w6.herbBack.filter(v => v > 1e9).length === herbsGone.length, "under the rules before, they're all still standing");
  // nothing wild is at home on its ground, on any island
  let onIt = 0, onIt5 = 0;
  for (let n = 0; n < 60; n++) { const k = (n * 7919 + 5).toString(16).padStart(8, "0").repeat(8); for (const f of S.start(S.NEW_PLAYER, k, EPOCH, 6).foes) if (f.kind !== "troll" && onGround(f.home[0], f.home[1])) onIt++; for (const f of S.start(S.NEW_PLAYER, k, EPOCH, 5).foes) if (onGround(f.home[0], f.home[1])) onIt5++; }
  ok(onIt === 0 && onIt5 > 20, `nothing wild is at home on its ground (over sixty islands; under the rules before, ${onIt5} creatures were)`);
  // it stands clear of the fires, the lair and the map's edge
  const gap = (px: number, py: number) => Math.max(GROUND.x0 - px, px - GROUND.x1, GROUND.y0 - py, py - GROUND.y1);
  ok(w.camps.every(c => gap(c.x, c.y) >= 5 && (!c.tent || gap(c.tent[0], c.tent[1]) >= 2) && (!c.cabin || gap(c.cabin[0], c.cabin[1]) >= 2)) && gap(S.MOSS.x, S.MOSS.y) >= 4 && GROUND.x0 > 2 && GROUND.y0 > 2,
    "its ground is clear of every fire and what's built at one, and of Old Mossback's hillock");
  let wet = 0; for (let y = GROUND.y0; y <= GROUND.y1; y++) for (let x = GROUND.x0; x <= GROUND.x1; x++) { const t = w.tiles[y * S.W + x]; if ((t !== S.T.Grass && t !== S.T.Forest) || w.plot[y * S.W + x] || w.veinAt[y * S.W + x] >= 0) wet++; }
  ok(wet === 0, "and is all open ground: no water, sand or rock under it");
  // the quiet way from Heartfire to its sea is where it always was, whoever asks first
  const [sx, sy] = S.seaOf(0); at(w5, w.camps[0].x, w.camps[0].y + 1); at(w6, w.camps[0].x, w.camps[0].y + 1);
  const sea5 = S.pathTo(w5, sx, sy), sea6 = S.pathTo(w6, sx, sy);
  ok(sea6.length > 0 && sea6.length <= sea5.length && sea6.every(([x, y]) => !wallAt(x, y) && !insideAt(x, y)), "the walk down to the sea from Heartfire goes by it, not through it, and is no longer than it was");
}
if (f) { console.log(`${f} failed`); process.exit(1); }
console.log("all roam checks passed");
