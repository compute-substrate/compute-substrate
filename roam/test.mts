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
if (f) { console.log(`${f} failed`); process.exit(1); }
console.log("all roam checks passed");
