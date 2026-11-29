// How big is an hour of free play, written down, and how long does it take to check?
// Bots play an hour each, the way a person would, saving at a campfire every `--every` minutes:
//   keys: steers with the keyboard (WASD), changing direction as it closes in, acting when near
//   taps: taps what it wants (a creature, a tree, an herb) and lets the game walk there
// Then every save is played again from its inputs, as anyone checking would.
//   npx tsx bench.mts [--every 10] [--minutes 60]
import * as S from "./src/sim";
import { saveText, toRecords, PER_RECORD } from "./src/log";
import { createHash } from "node:crypto";

const arg = (k: string, d: number) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? +process.argv[i + 1] : d; };
const EVERY = arg("every", 10), MINUTES = arg("minutes", 60);
const seedOf = (s: string) => createHash("sha256").update(s).digest("hex");
const w = S.theWorld();
const U = S.U;

type Want = { kind: "foe" | "tree" | "herb"; i: number; x: number; y: number };
// what a person would go for next: the nearest thing worth doing (and, when hurt, nothing but home)
function want(s: S.Session, focus: number, skip: Set<string>): Want | null {
  let best: Want | null = null, bd = 1e18;
  const lvl = S.levelOf(s.you.xp[0]);
  const consider = (wt: Want) => { if (skip.has(wt.kind + wt.i)) return; const d = (wt.x - s.x) ** 2 + (wt.y - s.y) ** 2; if (d < bd) { bd = d; best = wt; } };
  // a save's worth of play has a focus, like a person's evening: fighting, chopping, or roaming for herbs
  if (focus !== 1) s.foes.forEach((f, i) => { if (!f.dead && (f.kind !== "bear" || lvl > 20) && (f.kind !== "wolf" || lvl > 4 || s.you.hp > 8)) consider({ kind: "foe", i, x: f.x, y: f.y }); });
  if (focus !== 0) w.trees.forEach((t, i) => { if (s.treeBack[i] <= s.tick) consider({ kind: "tree", i, x: t.x * U + U / 2, y: t.y * U + U / 2 }); });
  w.herbs.forEach((h, i) => { if (s.herbBack[i] <= s.tick) consider({ kind: "herb", i, x: h.x * U + U / 2, y: h.y * U + U / 2 }); });
  return best;
}
const campXY = (s: S.Session) => { let b = w.camps[0], bd = 1e18; for (const c of w.camps) { const d = (c.x * U - s.x) ** 2 + (c.y * U - s.y) ** 2; if (d < bd) { bd = d; b = c; } } return b; };
const dirTo = (dx: number, dy: number) => {
  const a = Math.atan2(dy, dx), o = Math.round(a / (Math.PI / 4));   // -4..4, 0 = east
  return [7, 8, 1, 2, 3, 4, 5, 6, 7][o + 4];
};

// one bot's hour: segments from save to save
function play(style: "keys" | "taps") {
  let you = S.NEW_PLAYER, seg = 0;
  const saves: { seed: string; from: S.Player; evs: S.Ev[]; to: S.Player; ticks: number }[] = [];
  const r = S.rngOf(seedOf(style));
  const total = MINUTES * 60 * S.TPS, segLen = EVERY * 60 * S.TPS;
  let played = 0;
  while (played < total) {
    const seed = seedOf(`${style}|${seg++}`), s = S.start(you, seed), evs: S.Ev[] = [];
    let lastDir = 0, homeward = false, idle = 0, goal: Want | null = null, reaction = 0, tried = "", triedAt = 0;
    const skip = new Set<string>();
    const now: S.Ev[] = [];
    const say = (e: S.Ev) => { evs.push(e); return e; };
    // steering with the keys, as a person does: toward the next bend in the way they can see,
    // changing key only when the way bends (and a moment late)
    let way: [number, number][] = [], wayTo = "", pull = 0;
    const steer = (gx: number, gy: number) => {
      const key = `${Math.floor(gx / U)},${Math.floor(gy / U)}`;
      if (key !== wayTo || !way.length) { way = S.pathTo(s, Math.floor(gx / U), Math.floor(gy / U)); wayTo = key; }
      while (way.length > 1 && Math.abs(way[0][0] * U + U / 2 - s.x) < U / 2 && Math.abs(way[0][1] * U + U / 2 - s.y) < U / 2) way.shift();
      // aim a few steps ahead, not at the very next tile, and only change key once the new way has
      // held for a moment: people don't twitch at every bend
      const [tx, ty] = way.length ? way[Math.min(3, way.length - 1)] : [Math.floor(gx / U), Math.floor(gy / U)];
      const d = dirTo(tx * U + U / 2 - s.x, ty * U + U / 2 - s.y);
      const moving = s.x !== s.px || s.y !== s.py;
      if (d === lastDir) { pull = 0; return; }
      if (lastDir && moving && ++pull < 5) return;
      pull = 0; now.push(say({ t: s.tick, k: "dir", d })); lastDir = d; reaction = 2 + S.roll(r, 5);
    };
    while (true) {
      now.length = 0;
      const hurt = s.you.hp <= 4;
      if (s.tick >= segLen || hurt) homeward = true;
      // people pause: now and then, for a few seconds, nothing
      if (idle > 0) idle--;
      else if (S.roll(r, 2400) === 0) { idle = 40 + S.roll(r, 100); if (style === "keys" && lastDir) { now.push(say({ t: s.tick, k: "dir", d: 0 })); lastDir = 0; } }
      else if (reaction > 0) reaction--;
      else if (homeward) {
        const c = campXY(s);
        if (S.atCamp(s) >= 0) {
          if (style === "keys" && lastDir) { now.push(say({ t: s.tick, k: "dir", d: 0 })); lastDir = 0; }
          if (s.tick >= segLen || s.you.hp >= S.maxHp(s.you)) { now.push(say({ t: s.tick, k: "save" })); S.step(s, [...now]); break; }
        } else if (style === "taps") { if (!s.path.length) { now.push(say({ t: s.tick, k: "to", x: c.x, y: c.y + 1 })); reaction = 10; } }
        else steer(c.x * U + U / 2, (c.y + 1) * U + U / 2);
      } else if (!s.task && !s.path.length) {
        // what was last gone for is still there a moment later: there's no way to it, and a person would leave it be
        if (tried && s.tick - triedAt < 60) skip.add(tried);
        goal = want(s, seg % 3, skip);
        if (goal) {
          tried = goal.kind + goal.i; triedAt = s.tick;
          const id = goal.kind === "foe" ? S.idOf.foe(goal.i) : goal.kind === "tree" ? S.idOf.tree(s, goal.i) : S.idOf.herb(s, goal.i);
          if (style === "taps") { now.push(say({ t: s.tick, k: "on", id })); reaction = 8 + S.roll(r, 20); }
          else {
            // steer with the keys until close, then act
            const dx = goal.x - s.x, dy = goal.y - s.y, close = dx * dx + dy * dy < (1.3 * U) ** 2;
            if (close) { if (lastDir) { now.push(say({ t: s.tick, k: "dir", d: 0 })); lastDir = 0; } now.push(say({ t: s.tick, k: "act" })); reaction = 6 + S.roll(r, 10); }
            else steer(goal.x, goal.y);
          }
        }
      } else if (style === "keys" && s.task && lastDir) { now.push(say({ t: s.tick, k: "dir", d: 0 })); lastDir = 0; }
      S.step(s, [...now]);
      if (s.tick > segLen * 2) break; // lost: give up on this one
    }
    saves.push({ seed, from: you, evs, to: structuredClone(s.you), ticks: s.tick });
    you = structuredClone(s.you); played += s.tick;
  }
  return { saves, you, minutes: played / S.TPS / 60 };
}

for (const style of ["keys", "taps"] as const) {
  const t0 = performance.now(), { saves, you, minutes } = play(style), t1 = performance.now();
  const sizes = saves.map(s => saveText(1, "", s.to, s.evs).length), recs = saves.map(s => toRecords("abcdef12", saveText(1, "", s.to, s.evs)).length);
  const inputs = saves.reduce((n, s) => n + s.evs.length, 0), chars = sizes.reduce((a, b) => a + b, 0);
  // checking: every save played again from where the one before it left off
  const c0 = performance.now();
  let fine = 0;
  for (const s of saves) { const again = S.replay(s.from, s.seed, s.evs); if (JSON.stringify(again.you) === JSON.stringify(s.to)) fine++; }
  const c1 = performance.now();
  console.log(`\n${style === "keys" ? "Keyboard (WASD)" : "Tap to move"}: ${minutes.toFixed(0)} minutes in ${saves.length} saves`);
  console.log(`  ${inputs} inputs (${(inputs / minutes).toFixed(0)} a minute), ${chars} characters in all: ${(chars / minutes).toFixed(0)} a minute`);
  console.log(`  each save: ${Math.min(...sizes)}–${Math.max(...sizes)} characters, ${Math.min(...recs)}–${Math.max(...recs)} records (${PER_RECORD} characters each)`);
  console.log(`  records for the hour: ${recs.reduce((a, b) => a + b, 0)}`);
  console.log(`  checked: ${fine} of ${saves.length} saves replay exactly, in ${(c1 - c0).toFixed(0)} ms (${((c1 - c0) / saves.length).toFixed(0)} ms a save); playing it took the bot ${(t1 - t0).toFixed(0)} ms`);
  console.log(`  by the end: combat ${S.levelOf(you.xp[0])}, woodcutting ${S.levelOf(you.xp[1])}, mining ${S.levelOf(you.xp[2])}, gathering ${S.levelOf(you.xp[3])}; ${you.kills} creatures, ${you.logs} logs, ${you.ore} ore, ${you.herbs} herbs`);
}
