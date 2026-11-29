// The deep's records, and how anyone checks them. Nothing here trusts anybody.
//
//   deep.go     "go" or "go <floor>"     you go down, from the top or down someone's rope. Your fights
//                                        are decided by the block after the one this lands in, so
//                                        nobody knew them in advance. A rope goes as deep as the
//                                        deepest floor anyone had climbed out of when this landed.
//   deep.down   "down <go id> <moves>"   you went down the stairs: the moves on this floor, packed,
//                                        ending on the stairs. The next floor's fights are drawn from
//                                        the block after this lands, so nobody, you included, can know
//                                        them before you get there. A floor at a time.
//   deep.up     "up <go id> <moves>"     you came back up: the moves on your last floor. Anyone
//                                        replays them against the deep as it stood when you went
//                                        down; if you climb out alive, every relic you carried that
//                                        nobody brought up before you is yours, for good.
//   deep.fell   "fell <go id> <moves>"   you didn't. Your name stays where you fell, and what you
//                                        carried lies there for whoever comes next.
//
// One ending per going-down, written by whoever went down, within END_WITHIN blocks. Records count in
// the order they landed, so when two people bring up the same relic, the first one home has it.
import { start, step, descend, atStairs, unpack, relicName, deepestStart, LAMP, DEPTH, TORCH, MAX_TORCHES, TORCH_LOGS, MAX_FOOD, AGE1, AGE_BLOCKS, registerAge, bottomOf, type Age, type State, type Grave, type Start } from "./dungeon";
import { eventOf, hourStart } from "../../games/events";

export const GO = "deep.go", UP = "deep.up", FELL = "deep.fell", DOWN = "deep.down";
export const END_WITHIN = 720; // about a day
export type Rec = { id: string; text: string; height: number; time: number; author?: string; pending?: boolean };
export type Block = { hash: string; time: number };

// A going-down: "go", or "go <floor>" to start down someone's rope. Since the deep began saving every
// two floors, it says so: "go <floor> 2". Older ones ("go", "go <floor>") still save every floor.
export const goText = (from = 1) => `go ${from} 2`;
export function goFrom(text: string): number | null { const m = /^go(?: ([1-9]\d?)(?: 2)?)?$/.exec(text); return m ? (m[1] ? Math.min(+m[1], DEPTH) : 1) : null; }
// how many floors a descent goes between saves
export const perOf = (text: string) => / 2$/.test(text) && goFrom(text) ? 2 : 1;
// Going again: an ending (up or fell) can end with " then go [n]". One record ends this descent and
// starts the next, so going again costs one record, not two. It lands as both: an ending, and a
// going-down whose id is the record's own.
const THEN_GO = / then (go(?: [1-9]\d?(?: 2)?)?)$/;
export const endText = (kind: "up" | "fell" | "down", go: string, packed: string, then?: number) => `${kind} ${go.toLowerCase()} ${packed}${then && kind !== "down" ? ` then ${goText(then)}` : ""}`;
export function unfoldGos(ends: Rec[]): Rec[] {
  return ends.flatMap(e => { const m = THEN_GO.exec(e.text), p = m && parseEnd(e.text); return m && p && p.kind !== "down" ? [{ ...e, text: m[1] }] : []; });
}
export const withGos = (gos: Rec[], ends: Rec[]) => [...new Map([...gos, ...unfoldGos(ends)].map(r => [r.id.toLowerCase(), r])).values()];
// An ending or a floor gone down holds the moves since the last save, a floor at a time ("." between
// floors): every floor but the last ends on the stairs.
export function parseEnd(full: string): { kind: "up" | "fell" | "down"; go: string; moves: string; floors: string[] } | null {
  const text = full.replace(THEN_GO, "");
  if (text !== full && /^down /.test(text)) return null;
  const m = /^(up|fell|down) (0x[0-9a-f]{64}) ([0-9a-zA-U]{0,450}(?:\.[0-9a-zA-U]{0,450}){0,1})$/.exec(text);
  if (!m || m[3].length > 460 || !m[3].replace(".", "")) return null;
  const floors = m[3].split(".").map(unpack);
  if (floors.some(f => f === null)) return null;
  const moves = floors.join("");
  return moves.length <= LAMP + MAX_TORCHES * (TORCH + 1) ? { kind: m[1] as "up" | "fell" | "down", go: m[2], moves, floors: floors as string[] } : null;
}

// A descent's seed: the block after the going-down, and the going-down itself
export async function seedOf(blockHash: string, go: string, part = 0): Promise<string> {
  const data = new TextEncoder().encode(`deep|${blockHash.toLowerCase().replace(/^0x/, "")}|${go.toLowerCase()}${part ? `|${part}` : ""}`);
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", data))].map(b => b.toString(16).padStart(2, "0")).join("");
}
export const seedFor = async (go: Rec, block: (h: number) => Promise<Block>) => seedOf((await block(go.height + 1)).hash, go.id);

// every ending keeps what it takes to play it again: the seed, where it started, every move, and the deep as it stood
export type Replay = { seeds: string[]; segments: string[]; from: number; state: State; with: Start };
// What a descent brings: torches and food from Stillwater (given), and whether its hour was one
// where the deep sleeps
export async function startOf(g: Rec, block: (h: number) => Promise<Block>, torches = 0, food: number[] = []): Promise<Start> {
  const hb = await block(hourStart(g.height + 1)).catch(() => null);
  return { sleep: hb ? (await eventOf(hb.hash)) === "sleep" : false, torches, food };
}
// Food: every going-down takes up to MAX_FOOD of the fish its goer has cooked by
// then and not taken down before, the most filling first. Taken is gone, eaten or not.
export type Dish = { sit: string; height: number; heal: number };
export type Food = (who: string, height: number) => Dish[];
export function foodFor(gos: Rec[], food?: Food): Map<string, number[]> {
  const out = new Map<string, number[]>(), taken = new Set<string>();
  if (!food) return out;
  for (const g of [...gos].filter(g => g.author && goFrom(g.text)).sort((a, b) => a.height - b.height || a.id.localeCompare(b.id))) {
    const by = g.author!.toLowerCase();
    const have = food(by, g.height).filter(d => !taken.has(`${d.sit}:${d.height}`)).sort((a, b) => b.heal - a.heal).slice(0, MAX_FOOD);
    for (const d of have) taken.add(`${d.sit}:${d.height}`);
    out.set(g.id.toLowerCase(), have.map(d => d.heal));
  }
  return out;
}
// Torches: every going-down takes up to MAX_TORCHES from the logs its goer has chopped at Stillwater
// by then (TORCH_LOGS a torch), less what their earlier goings-down took. Taken is gone, lit or not.
export type Logs = (who: string, height: number) => number;
export function torchesFor(gos: Rec[], logs?: Logs): Map<string, number> {
  const out = new Map<string, number>(), taken = new Map<string, number>();
  if (!logs) return out;
  for (const g of [...gos].filter(g => g.author && goFrom(g.text)).sort((a, b) => a.height - b.height || a.id.localeCompare(b.id))) {
    const by = g.author!.toLowerCase(), had = taken.get(by) ?? 0;
    const n = Math.max(0, Math.min(MAX_TORCHES, Math.floor(logs(by, g.height) / TORCH_LOGS) - had));
    taken.set(by, had + n); out.set(g.id.toLowerCase(), n);
  }
  return out;
}
export type Return = { id: string; go: string; by: string; at: number; height: number; depth: number; turns: number; relics: string[]; beaten: string[]; replay: Replay; age: number };
export type Fall = Grave & { id: string; go: string; at: number; height: number; turns: number; replay: Replay; age: number };
export type History = {
  returns: Return[]; falls: Fall[];
  home: Map<string, { by: string; at: number; height: number; from: number }>; // relic id -> who brought it up, when, from which floor
  firstTo: Map<number, { by: string; at: number }>;                            // floor -> first to reach it in the deep as it is now
  deepest: number;                                                             // the deepest anyone has been in the deep as it is now
  ages: (Age & { ended?: { by?: string; height: number } })[];                 // every deep so far; the last is the one open now
  ageAt: (height: number) => Age;
  stateAt: (height: number) => State;                                         // the deep as it stood at a height
  torches: Map<string, number>;                                                // going-down id -> torches it brought
  food: Map<string, number[]>;                                                 // going-down id -> the fish it brought
};

// The whole history of the deep, worked out from its records
export async function history(gos: Rec[], ends: Rec[], block: (h: number) => Promise<Block>, logs?: Logs, cooked?: Food, tip?: number): Promise<History> {
  gos = withGos(gos, ends);
  // the deeps, in order: each opens when the last one's bottom comes up (from the block that landed
  // in), or AGE_BLOCKS after it opened if nobody got there (from the block before)
  const ages: (Age & { ended?: { by?: string; height: number } })[] = [{ ...AGE1 }];
  const ageAt = (h: number): Age => { let a: Age = ages[0]; for (const x of ages) if (x.from <= h) a = x; return a; };
  const open = (from: number, seed: string, ended: { by?: string; height: number }) => { ages[ages.length - 1].ended = ended; const a = { n: ages.length + 1, seed: `the deep|${seed.toLowerCase()}`, from }; registerAge(a); ages.push(a); };
  const sinkTo = async (h: number) => {
    for (let last = ages[ages.length - 1]; h >= last.from + AGE_BLOCKS; last = ages[ages.length - 1]) {
      const from = last.from + AGE_BLOCKS, b = await block(from - 1).catch(() => null);
      if (!b) return;
      open(from, b.hash, { height: from - 1 });
    }
  };
  const torches = torchesFor(gos.filter(g => !g.pending), logs), food = foodFor(gos.filter(g => !g.pending), cooked);
  const goBy = new Map<string, Rec & { from: number; per: number }>();
  for (const g of gos) { const from = goFrom(g.text); if (from && g.author && !g.pending) goBy.set(g.id.toLowerCase(), { ...g, from, per: perOf(g.text) }); }
  // what happened, in the order it landed: relics coming home, people falling
  const homeAt: { id: string; by: string; at: number; height: number; from: number }[] = [];
  const falls: Fall[] = [], returns: Return[] = [];
  const stateAt = (h: number): State => {
    const home = new Map<string, string>();
    for (const x of homeAt) if (x.height <= h && !home.has(x.id)) home.set(x.id, x.by);
    // a relic lies in the last grave it fell into (unless it's been brought home)
    const age = ageAt(h), lies = new Map<string, Fall>();
    for (const f of falls) if (f.height <= h) for (const id of f.relics) lies.set(id, f);
    // graves and ropes belong to the deep they were left in
    const graves = falls.filter(f => f.height <= h && f.age === age.n).map(f => ({ by: f.by, depth: f.depth, x: f.x, y: f.y, killedBy: f.killedBy, relics: f.relics.filter(id => lies.get(id) === f && !home.has(id)) }));
    let rope: State["rope"] = null;
    for (const r of returns) if (r.height <= h && r.age === age.n && (!rope || r.depth > rope.depth)) rope = { depth: r.depth, by: r.by };
    return { home, graves, rope, age };
  };
  const done = new Set<string>(), firstAll = new Map<string, { by: string; at: number }>();
  const all = [...ends].filter(e => !e.pending && e.author).map(e => ({ e, p: parseEnd(e.text) })).filter(x => x.p) as { e: Rec; p: NonNullable<ReturnType<typeof parseEnd>> }[];
  all.sort((a, b) => a.e.height - b.e.height || a.e.id.localeCompare(b.e.id));
  for (const { e, p } of all) {
    if (p.kind === "down") continue;
    const g = goBy.get(p.go);
    if (!g || done.has(p.go) || g.author!.toLowerCase() !== e.author!.toLowerCase()) continue;
    const by = e.author!.toLowerCase();
    const b = await block(g.height + 1).catch(() => null);
    if (!b) continue;
    await sinkTo(g.height);
    const st = stateAt(g.height);
    if (g.from > deepestStart(st)) continue; // nobody's rope went that deep yet
    const w = await startOf(g, block, torches.get(g.id.toLowerCase()) ?? 0, food.get(g.id.toLowerCase()) ?? []), seeds = [await seedOf(b.hash, g.id)], segments: string[] = [];
    let run = start(seeds[0], st, g.from, w), prev = g.height, hash = b.hash;
    // the floors gone down, in order: each save written after the block its floors' fights came from,
    // holding up to `per` floors, each ending on the stairs. The floors after a save are drawn from the
    // block after it.
    let ok = true;
    for (const d of all) {
      if (d.p.kind !== "down" || d.p.go !== p.go || d.e.author!.toLowerCase() !== by || d.e.height >= e.height) continue;
      if (d.e.height <= prev + 1 || d.e.height > prev + END_WITHIN || d.p.floors.length > g.per) continue;
      const trial = structuredClone(run), more: string[] = [], seedsMore: string[] = [];
      let fine = true;
      for (let j = 0; j < d.p.floors.length && fine; j++) {
        for (const m of d.p.floors[j]) step(trial, m);
        if (!atStairs(trial)) { fine = false; break; }
        more.push(d.p.floors[j]);
        if (j < d.p.floors.length - 1) { const seed = await seedOf(hash, g.id, seeds.length + seedsMore.length); descend(trial, seed); seedsMore.push(seed); }
      }
      if (!fine) continue;
      const nb = await block(d.e.height + 1).catch(() => null);
      if (!nb) { ok = false; break; }
      const seed = await seedOf(nb.hash, g.id, seeds.length + seedsMore.length);
      descend(trial, seed);
      run = trial; seeds.push(...seedsMore, seed); segments.push(...more); prev = d.e.height; hash = nb.hash;
    }
    if (!ok || e.height <= prev + 1 || e.height > prev + END_WITHIN || p.floors.length > g.per) continue;
    // the ending: the floors since the last save, the same way, the last one however it ended
    let fine = true;
    for (let j = 0; j < p.floors.length; j++) {
      for (const m of p.floors[j]) step(run, m);
      segments.push(p.floors[j]);
      if (j < p.floors.length - 1) {
        if (!atStairs(run) || run.over) { fine = false; break; }
        const seed = await seedOf(hash, g.id, seeds.length); descend(run, seed); seeds.push(seed);
      }
    }
    if (!fine) continue;
    const replay: Replay = { seeds, segments, from: g.from, state: st, with: w };
    if (p.kind === "up" && run.over === "out") {
      done.add(p.go);
      const taken = new Set(homeAt.map(x => x.id));
      const relics = run.carried.filter(id => !taken.has(id)), beaten = run.carried.filter(id => taken.has(id));
      for (const id of relics) homeAt.push({ id, by, at: e.time, height: e.height, from: +id.replace(/^\d+\//, "").split(".")[0] });
      returns.push({ id: e.id, go: p.go, by, at: e.time, height: e.height, depth: run.deepest, turns: run.turn, relics, beaten, replay, age: st.age.n });
      // the bottom of the deep that's open now, brought up: it falls in, and a new one opens
      if (relics.includes(bottomOf(st.age).id)) {
        await sinkTo(e.height);
        const nb = st.age.n === ages[ages.length - 1].n ? await block(e.height).catch(() => null) : null;
        if (nb) open(e.height + 1, nb.hash, { by, height: e.height });
      }
    } else if (p.kind === "fell" && (run.over === "dead" || run.over === "dark")) {
      done.add(p.go);
      falls.push({ id: e.id, go: p.go, by, at: e.time, height: e.height, turns: run.turn, depth: run.floor.depth, x: run.x, y: run.y, killedBy: run.killedBy, relics: run.carried.filter(id => !homeAt.some(x => x.id === id)), replay, age: st.age.n });
    } else continue;
    for (let d = run.from; d <= run.deepest; d++) if (!firstAll.has(`${st.age.n}:${d}`)) firstAll.set(`${st.age.n}:${d}`, { by, at: e.time });
  }
  if (tip !== undefined) await sinkTo(tip);
  const now = ages[ages.length - 1].n, firstTo = new Map<number, { by: string; at: number }>();
  for (const [k, v] of firstAll) { const [a, d] = k.split(":").map(Number); if (a === now) firstTo.set(d, v); }
  const home = new Map<string, { by: string; at: number; height: number; from: number }>();
  for (const x of homeAt) if (!home.has(x.id)) home.set(x.id, x);
  return { returns, falls, home, firstTo, deepest: Math.max(0, ...firstTo.keys()), stateAt, torches, food, ages, ageAt };
}

export { relicName };
export const ordinal = (n: number) => `${n}${n % 100 >= 11 && n % 100 <= 13 ? "th" : ["th", "st", "nd", "rd"][n % 10] ?? "th"}`;
