// Roam's checks: the sim plays the same every time, inputs survive being written down, and a save
// checks out (or doesn't) by playing it again
import * as S from "./src/sim";
import { encode, decode, saveText, toRecords, fromRecords } from "./src/log";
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
const recs = toRecords("x1", saveText(a.s.you, a.evs)), back = fromRecords(recs.reverse());
ok(!!back && JSON.stringify(back.evs) === JSON.stringify(a.evs) && JSON.stringify(back.you) === JSON.stringify(a.s.you), `a save as ${recs.length} records reads back, in any order`);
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
    for (let k = 0; k < 400; k++) S.step(s, []);
    ok(s.task === null, "tap something there's no way to, and you stop trying after a moment");
  }
  // bitten while standing about: you fight back by yourself
  const f = S.start(S.NEW_PLAYER, seed), foe = f.foes.slice().sort((a, b) => ((a.x - f.x) ** 2 + (a.y - f.y) ** 2) - ((b.x - f.x) ** 2 + (b.y - f.y) ** 2))[0];
  S.step(f, [{ t: 0, k: "to", x: Math.floor(foe.x / S.U), y: Math.floor(foe.y / S.U) }]);
  let back = false;
  for (let k = 0; k < 2400 && !back; k++) { S.step(f, []); if (f.fx.some(e => e.kind === "hurt" || e.kind === "dodge") && f.task?.kind === "fight") back = true; f.fx.length = 0; }
  ok(back, "a creature goes for you while you stand about, and you fight back without being told");
}
if (f) { console.log(`${f} failed`); process.exit(1); }
console.log("all roam checks passed");
