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
// block in its own span of time, in a save that landed before a day of its own (WHEN, below). So what
// was saved under earlier rules goes on counting as it was, a page that's a little out of date goes on
// working for a while after newer rules begin, and nobody can reach back for older rules once their
// time is up.
//
// Nothing here knows about browsers or the network: it's given the records and a way to ask for a
// block, so anyone can run it anywhere.
import * as S from "./sim";
import { fromRecords } from "./log";
import { read as readDense } from "./dense";
import { isWinter, winterOf } from "../../games/season";

export type Row = { id: string; text: string; height: number; time: number; author?: string; pending?: boolean };
export type Group = { tag: string; rows: Row[]; height: number; time: number; pending: boolean };
// one stretch of play, from a save to the next (`block`: the one its dice came from. `winter`: what the
// rules were told of when it began: up to the third, the winter it was played in or 0; from the fourth,
// the time on that block's clock, which says that and more. See `markOf`)
export type Journey = { tag: string; height: number; time: number; block: number; winter: number; rules: number; from: S.Player; seed: string; evs: S.Ev[]; you: S.Player; note: string; good: boolean; ticks: number; slain: number[] };
const sha = async (t: string) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t)))].map(b => b.toString(16).padStart(2, "0")).join("");
export const hashText = sha;
export const winterAt = (time: number) => isWinter(time) ? winterOf(time) : 0;
// what a stretch's rules are told of when it began, by the clock of the block its dice came from: the
// winter (or none), until the fourth rules; from them, the time itself
export const markOf = (rules: number, time: number) => rules >= 4 ? time : winterAt(time);
// When each set of rules may be played under, by the clock of the block a stretch's dice came from
// (seconds; `until` is the first moment it no longer may). The first rules were the only ones until
// the end of November 2026 and are allowed a few days more, for pages opened before the second came.
// The second lasted a day before the third, and gets the same few days. The fourth (Old Mossback)
// begins the day it came, the last of November 2026: a stretch can't be laid against a block from
// before then to meet him on a day he hadn't yet come. The fifth came hours after it, to put right the
// pace of the skills, and begins the same day; and with it the third and the fourth, under which
// mining went eight times as fast as it was ever meant to, are given the same few days and no more.
// The sixth (the cathedral's walls) begins the first of December 2026, the day it came. Nothing is got by it or lost,
// so the fifth isn't closed for it: a page opened before it goes on playing under the fifth, and what
// it saves goes on counting.
//
// `land`: the first moment (by the clock of the block a save lands in) at which a save under those
// rules no longer counts, whatever block it says its dice came from. Without it, rules that had
// closed could be played under for good by someone who went on naming the last block before they did
// (a save may name the same block as the one before it). Three days past `until`: time for a stretch
// begun at the last moment to be rested from.
export const WHEN: Record<number, { from: number; until: number; land: number }> = {
  1: { from: 0, until: Date.UTC(2026, 11, 3) / 1000, land: Date.UTC(2026, 11, 7) / 1000 },
  2: { from: 0, until: Date.UTC(2026, 11, 4) / 1000, land: Date.UTC(2026, 11, 7) / 1000 },
  3: { from: 0, until: Date.UTC(2026, 11, 4) / 1000, land: Date.UTC(2026, 11, 7) / 1000 },
  4: { from: Date.UTC(2026, 10, 30) / 1000, until: Date.UTC(2026, 11, 4) / 1000, land: Date.UTC(2026, 11, 7) / 1000 },
  5: { from: Date.UTC(2026, 10, 30) / 1000, until: Infinity, land: Infinity },
  6: { from: Date.UTC(2026, 11, 1) / 1000, until: Infinity, land: Infinity },
};
// (`landed`: the clock of the block the save landed in. Left out, only the dice's block is asked about: which rules a stretch beginning now is played under)
export const allowed = (rules: number, time: number, landed = 0) => !!WHEN[rules] && time >= WHEN[rules].from && time < WHEN[rules].until && landed < WHEN[rules].land;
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
// (`slain`: how many slimes, wolves and bears were seen off in the stretch, for whoever keeps count of such things.
// Inputs come as a list, or as they're written the second way (dense.ts), which only playing them can read:
// then `evs` is the list they turned out to be, and `you` is null if they didn't read. `limit`: the most
// ticks there's been time for; inputs written the second way aren't played past it)
export type Played = { you: S.Player | null; tick: number; slain?: number[]; evs?: S.Ev[] };
export type Play = (you: S.Player, seed: string, evs: S.Ev[] | string, winter: number, rules: number, limit?: number) => Played | Promise<Played>;
export function playAgain(you: S.Player, seed: string, evs: S.Ev[] | string, winter: number, rules: number, limit?: number): Played {
  if (typeof evs !== "string") { const s = S.replay(you, seed, evs, undefined, winter, rules); return { you: s.you, tick: s.tick, slain: s.slain }; }
  const r = readDense(you, seed, winter, rules, evs, limit);
  return r ? { you: r.s.you, tick: r.s.tick, slain: r.s.slain, evs: r.evs } : { you: null, tick: 0 };
}
export type From = { tag: string; you: S.Player; block: number; began: number; spent: number };
export async function walk(addr: string, groups: Group[], tip: number, blockAt: (h: number) => Promise<Block>, after?: From, rest?: () => Promise<void>, play: Play = playAgain): Promise<Walked> {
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
    let good = false, ticks = 0, seed = "", winter = 0, slain = [0, 0, 0], evs = r.evs ?? [];
    if (r.block >= 1 && r.block >= block && r.block <= g.height) {
      // the block the dice came from also says, by its own clock, whether it was winter, and whether
      // the rules the save names were to be played under then
      const from = await blockAt(r.block); winter = markOf(r.rules, from.time);
      seed = await seedOf(from.hash, addr, before);
      const most = (b.time - began + GRACE) * S.TPS - spent;
      const t0 = performance.now(), again: Played = allowed(r.rules, from.time, b.time) ? await play(you, seed, r.dense ?? r.evs!, winter, r.rules, most) : { you: null, tick: 0 };
      ms += performance.now() - t0; ticks = again.tick; slain = again.slain ?? slain; evs = again.evs ?? evs;
      // it counts if playing it again ends where it says, and there's been time for it
      // (compared as they're written down, so someone remembered from before a newer thing could be carried reads the same)
      good = !!again.you && S.packPlayer(again.you) === S.packPlayer(r.you) && ticks <= most;
    }
    journeys.push({ tag: g.tag, height: g.height, time: g.time, block: r.block, winter, rules: r.rules, from: you, seed, evs, you: r.you, note: r.note, good, ticks, slain });
    if (good) { you = r.you; spent += ticks; block = r.block; }
    before = g.tag; through = g.tag;
    if (rest) await rest();
  }
  return { you, before, block, journeys, waiting, ms, through, began, spent };
}

// ── What the island remembers (and its standing stones say): who was first to rest at each camp, and when,
// and how many have since; who first brought down a bear; who first took a skill to 99. Each is read off
// the saves, in the order they landed, so it's the same for everyone and can't be claimed after the fact ──
export type First = { addr: string; time: number };
// (`moss`: who first sent Old Mossback back to sleep, and how many have since)
export type Memory = { camps: ((First & { since: number }) | null)[]; bear: First | null; master: (First & { skill: number }) | null; moss?: (First & { since: number }) | null };
// a traveller's own firsts: [the block the save landed in, its time] for their first rest at each camp,
// their first bear, their first 99 (and in what)
export type Deeds = { camps: ([number, number] | null)[]; bear: [number, number] | null; master: [number, number, number] | null; moss?: [number, number] | null };
// carried on from what was known of them before, over the journeys of theirs that have counted since
export function deedsOf(had: Deeds | undefined, fresh: Journey[]): Deeds {
  const d: Deeds = { camps: S.CAMP_NAMES.map((_, c) => had?.camps[c] ?? null), bear: had?.bear ?? null, master: had?.master ?? null, moss: had?.moss ?? null };
  for (const j of fresh) {
    if (!j.good) continue;
    d.camps[j.you.camp] ??= [j.height, j.time];
    if (!d.bear && j.slain[2] > 0) d.bear = [j.height, j.time];
    if (!d.master) { const k = j.you.xp.findIndex(x => S.levelOf(x) >= 99); if (k >= 0) d.master = [j.height, j.time, k]; }
    if (!d.moss && (j.you.mossN ?? 0) > 0) d.moss = [j.height, j.time];
  }
  return d;
}
// for each first, whoever's save landed earliest (two in one block: the lower address, so everyone agrees)
export function memoryOf(all: { addr: string; deeds: Deeds }[]): Memory {
  const earliest = (of: (d: Deeds) => number[] | null) => all.map(t => ({ addr: t.addr, d: of(t.deeds) })).filter(x => x.d).sort((x, y) => x.d![0] - y.d![0] || (x.addr < y.addr ? -1 : 1))[0] ?? null;
  const bear = earliest(d => d.bear), master = earliest(d => d.master), moss = earliest(d => d.moss ?? null);
  return {
    camps: S.CAMP_NAMES.map((_, c) => { const f = earliest(d => d.camps[c]); return f ? { addr: f.addr, time: f.d![1], since: all.filter(t => t.deeds.camps[c]).length - 1 } : null; }),
    bear: bear ? { addr: bear.addr, time: bear.d![1] } : null,
    master: master ? { addr: master.addr, time: master.d![1], skill: master.d![2] } : null,
    moss: moss ? { addr: moss.addr, time: moss.d![1], since: all.filter(t => t.deeds.moss).length - 1 } : null,
  };
}
// the firsts that are one traveller's: what a stone says they were the first to do, and when
export const firstsOf = (addr: string, m: Memory): { to: string; time: number }[] => [
  ...m.camps.flatMap((f, c) => f?.addr === addr ? [{ to: `rest at ${S.CAMP_NAMES[c]}`, time: f.time }] : []),
  ...(m.bear?.addr === addr ? [{ to: "bring down a bear", time: m.bear.time }] : []),
  ...(m.master?.addr === addr ? [{ to: `master a skill, ${S.SKILLS[m.master.skill].toLowerCase()}`, time: m.master.time }] : []),
];
