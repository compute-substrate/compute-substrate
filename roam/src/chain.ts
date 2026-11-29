// Everyone's saves, read the same way. A traveller's saves, in the order they landed, make a chain:
// each stretch of play is drawn from a seed (the first from their address alone; each one after from
// the block the save before it landed in), and a save counts only if playing its inputs again, from
// where the save before left them and with its seed, ends exactly where it says. One that doesn't
// is passed over (so is one holding more play than there's been time for: see GRACE). Nothing here knows about browsers or the network: it's given the records and a way
// to ask for a block's hash, so anyone can run it anywhere.
import * as S from "./sim";
import { fromRecords } from "./log";

export type Row = { id: string; text: string; height: number; time: number; author?: string; pending?: boolean };
export type Group = { tag: string; rows: Row[]; height: number; time: number; pending: boolean };
// one stretch of play, from a save to the next
export type Journey = { tag: string; height: number; time: number; from: S.Player; seed: string; evs: S.Ev[]; you: S.Player; note: string; good: boolean; ticks: number };
const sha = async (t: string) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t)))].map(b => b.toString(16).padStart(2, "0")).join("");
export const hashText = sha;
export const firstSeed = (addr: string) => sha(`roam|first|${addr.toLowerCase()}`);
export const seedAfter = (blockHash: string, tag: string) => sha(`roam|${blockHash.toLowerCase().replace(/^0x/, "")}|${tag}`);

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
// `began`: the time of the block their first save landed in (null: none has yet). `spent`: the ticks in their saves that count
export type Walked = { you: S.Player; seed: string; journeys: Journey[]; waiting: Group | null; ms: number; through: string | null; began: number | null; spent: number };
// Walk a traveller's chain. `after`: carry on from a point already checked (their state and the next
// seed, after the save with that tag), so only what's new is played again. `rest`: called between
// saves, to let whatever else is running have a turn. `play`: who plays a save's inputs again (here, unless
// someone else is given the job).
export type Play = (you: S.Player, seed: string, evs: S.Ev[]) => { you: S.Player; tick: number } | Promise<{ you: S.Player; tick: number }>;
export async function walk(addr: string, groups: Group[], tip: number, blockAt: (h: number) => Promise<Block>, after?: { tag: string; you: S.Player; seed: string; began: number; spent: number }, rest?: () => Promise<void>, play: Play = S.replay): Promise<Walked> {
  let you = S.NEW_PLAYER, seed = await firstSeed(addr), ms = 0, waiting: Group | null = null, through: string | null = null;
  let start = 0, began: number | null = null, spent = 0;
  if (after) { const k = groups.findIndex(g => g.tag === after.tag); if (k >= 0) { start = k + 1; you = after.you; seed = after.seed; through = after.tag; began = after.began; spent = after.spent; } }
  const journeys: Journey[] = [];
  for (let i = start; i < groups.length; i++) {
    const g = groups[i], r = fromRecords(g.rows.map(x => x.text));
    // still on its way, or not all of it here yet: nothing after it can be played until it lands
    if (g.pending || g.height > tip) { if (r) waiting = g; break; }
    const b = await blockAt(g.height);
    began ??= b.time;
    if (r) {
      const t0 = performance.now(), again = await play(you, seed, r.evs);
      ms += performance.now() - t0;
      // it counts if playing it again ends where it says, and there's been time for it
      const good = JSON.stringify(again.you) === JSON.stringify(r.you) && spent + again.tick <= (b.time - began + GRACE) * S.TPS;
      journeys.push({ tag: g.tag, height: g.height, time: g.time, from: you, seed, evs: r.evs, you: r.you, note: r.note, good, ticks: again.tick });
      if (good) { you = r.you; spent += again.tick; }
    }
    seed = await seedAfter(b.hash, g.tag); through = g.tag;
    if (rest) await rest();
  }
  return { you, seed, journeys, waiting, ms, through, began, spent };
}
