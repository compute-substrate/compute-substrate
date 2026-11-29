// Everyone's saves, read the same way. A traveller's saves make a chain: each says which save it
// follows on from, and names a block; the stretch of play it holds was drawn from that block's hash
// (with who they are, and the save before). A save counts only if playing its inputs again, from where
// the save before left them and with those dice, ends exactly where it says; and the block it names is
// no older than the last one's, and no newer than the block the save itself landed in; and there's
// been time for that much play (see GRACE). One that doesn't count is passed over.
//
// The dice come from a block that already exists when a stretch begins (not from the block the save
// before lands in), so nobody waits for a save to land before carrying on.
//
// The rules can be added to. A save names the rules its stretch was played under, it's played again
// under exactly those, and each set of rules may only be named for stretches whose dice came from a
// block in its own span of time (WHEN, below). So what was saved under earlier rules goes on counting
// as it was, a page that's a little out of date goes on working for a while after newer rules begin,
// and nobody can reach back for older rules once their time is up.
//
// Nothing here knows about browsers or the network: it's given the records and a way to ask for a
// block, so anyone can run it anywhere.
import * as S from "./sim";
import { fromRecords } from "./log";
import { isWinter, winterOf } from "../../games/season";

export type Row = { id: string; text: string; height: number; time: number; author?: string; pending?: boolean };
export type Group = { tag: string; rows: Row[]; height: number; time: number; pending: boolean };
// one stretch of play, from a save to the next (`block`: the one its dice came from)
export type Journey = { tag: string; height: number; time: number; block: number; winter: number; rules: number; from: S.Player; seed: string; evs: S.Ev[]; you: S.Player; note: string; good: boolean; ticks: number };
const sha = async (t: string) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t)))].map(b => b.toString(16).padStart(2, "0")).join("");
export const hashText = sha;
export const winterAt = (time: number) => isWinter(time) ? winterOf(time) : 0;
// When each set of rules may be played under, by the clock of the block a stretch's dice came from
// (seconds; `until` is the first moment it no longer may). The first rules were the only ones until
// the end of November 2026 and are allowed a few days more, for pages opened before the second came.
// The second lasted a day before the third, and gets the same few days.
export const WHEN: Record<number, { from: number; until: number }> = {
  1: { from: 0, until: Date.UTC(2026, 11, 3) / 1000 },
  2: { from: 0, until: Date.UTC(2026, 11, 4) / 1000 },
  3: { from: 0, until: Infinity },
};
export const allowed = (rules: number, time: number) => !!WHEN[rules] && time >= WHEN[rules].from && time < WHEN[rules].until;
// the rules a stretch beginning now is played under: the newest that may be
export const rulesAt = (time: number) => Math.max(...Object.keys(WHEN).map(Number).filter(v => allowed(v, time)));
export const seedOf = (blockHash: string, addr: string, before: string) => sha(`roam|${blockHash.toLowerCase().replace(/^0x/, "")}|${addr.toLowerCase()}|${before}`);

// every traveller's saves, grouped from their records, oldest first
export function groupsBy(rows: Row[]): Map<string, Group[]> {
  const by = new Map<string, Map<string, Row[]>>();
  for (const r of rows) {
    if (!r.author || !r.text.startsWith("roam ")) continue;
    const a = r.author.toLowerCase(), tag = r.text.split(" ")[1], mine = by.get(a) ?? new Map<string, Row[]>();
    mine.set(tag, [...(mine.get(tag) ?? []), r]); by.set(a, mine);
  }
  const out = new Map<string, Group[]>();
  for (const [a, tags] of by) out.set(a, [...tags].map(([tag, rs]) => ({ tag, rows: rs, height: Math.max(...rs.map(r => r.height || 0)), time: Math.max(...rs.map(r => r.time || 0)), pending: rs.some(r => r.pending) }))
    .sort((x, y) => (x.pending ? 1 : 0) - (y.pending ? 1 : 0) || x.height - y.height || (x.tag < y.tag ? -1 : 1)));
  return out;
}

// A save can't hold more play than there's been time for. The game runs at 20 ticks a second, so all the
// ticks in a traveller's saves that count, up to and including one, can't come to more than the time
// between the block their first save landed in and the block this one landed in, plus a few hours'
// grace (a block's time is only roughly the time: the network lets it run up to two hours ahead). So a
// first journey is at most the grace long, and after that nobody's saves add up faster than the clock.
export const GRACE = 3 * 3600;   // seconds
export type Block = { hash: string; time: number };
// `began`: the time of the block their first save landed in (null: none has yet). `spent`: the ticks in
// their saves that count. `before`: the last save in their chain (the one the next must follow).
// `block`: the block the last one that counted drew its dice from.
export type Walked = { you: S.Player; before: string; block: number; journeys: Journey[]; waiting: Group | null; ms: number; through: string | null; began: number | null; spent: number };
// Walk a traveller's chain. `after`: carry on from a point already checked (their state after the
// save with that tag), so only what's new is played again. `rest`: called between
// saves, to let whatever else is running have a turn. `play`: who plays a save's inputs again (here, unless
// someone else is given the job).
export type Play = (you: S.Player, seed: string, evs: S.Ev[], winter: number, rules: number) => { you: S.Player; tick: number } | Promise<{ you: S.Player; tick: number }>;
export type From = { tag: string; you: S.Player; block: number; began: number; spent: number };
export async function walk(addr: string, groups: Group[], tip: number, blockAt: (h: number) => Promise<Block>, after?: From, rest?: () => Promise<void>, play: Play = (y, sd, evs, wn, ru) => S.replay(y, sd, evs, undefined, wn, ru)): Promise<Walked> {
  let you = S.NEW_PLAYER, before = "", block = 0, ms = 0, waiting: Group | null = null, through: string | null = null, began: number | null = null, spent = 0;
  const here = (g: Group) => !g.pending && g.height <= tip;
  if (after && groups.some(g => g.tag === after.tag && here(g))) { you = after.you; before = after.tag; block = after.block; through = after.tag; began = after.began; spent = after.spent; }
  const read = groups.map(g => ({ g, r: fromRecords(g.rows.map(x => x.text)) })), used = new Set<string>(), journeys: Journey[] = [];
  for (;;) {
    // what follows on from the last save: if more than one says it does, the first to have landed
    const next = read.filter(x => x.r && x.r.before === before && !used.has(x.g.tag));
    const one = next.filter(x => here(x.g)).sort((a, b) => a.g.height - b.g.height || (a.g.tag < b.g.tag ? -1 : 1))[0];
    if (!one) { waiting = next.find(x => !here(x.g))?.g ?? null; break; }
    const g = one.g, r = one.r!, b = await blockAt(g.height);
    used.add(g.tag); began ??= b.time;
    let good = false, ticks = 0, seed = "", winter = 0;
    if (r.block >= 1 && r.block >= block && r.block <= g.height) {
      // the block the dice came from also says, by its own clock, whether it was winter, and whether
      // the rules the save names were to be played under then
      const from = await blockAt(r.block); winter = winterAt(from.time);
      seed = await seedOf(from.hash, addr, before);
      const t0 = performance.now(), again: { you: S.Player | null; tick: number } = allowed(r.rules, from.time) ? await play(you, seed, r.evs, winter, r.rules) : { you: null, tick: 0 };
      ms += performance.now() - t0; ticks = again.tick;
      // it counts if playing it again ends where it says, and there's been time for it
      // (compared as they're written down, so someone remembered from before a newer thing could be carried reads the same)
      good = !!again.you && S.packPlayer(again.you) === S.packPlayer(r.you) && spent + ticks <= (b.time - began + GRACE) * S.TPS;
    }
    journeys.push({ tag: g.tag, height: g.height, time: g.time, block: r.block, winter, rules: r.rules, from: you, seed, evs: r.evs, you: r.you, note: r.note, good, ticks });
    if (good) { you = r.you; spent += ticks; block = r.block; }
    before = g.tag; through = g.tag;
    if (rest) await rest();
  }
  return { you, before, block, journeys, waiting, ms, through, began, spent };
}
