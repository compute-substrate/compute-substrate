// Roam on the network. A save is one or more records under the topic "roam.save" (see log.ts for what
// they hold, chain.ts for how a traveller's saves are checked). Nothing else is kept anywhere.
//
// This reads the topic, checks your own chain so you can carry on, writes a save and waits for it to
// land, and reads the island: everyone else's chains, checked the same way, for who's out there, how
// far they've come, where they last rested, their last journey to play back, and the notes they've
// pinned up. What's been checked and has settled is remembered in this browser, so each visit only
// plays again what's new.
import * as S from "./sim";
import { fromRecords, toRecords, saveText } from "./log";
import { groupsBy, walk, seedAfter, hashText, GRACE, type Journey, type Play } from "./chain";
export { GRACE };
import { readAll } from "../../games/history";
import { blockReader } from "../../games/blocks";

export const TOPIC = "roam.save";
const SETTLED = 30;
export type Note = { by: string; camp: number; text: string; time: number; pending: boolean };
export type Traveller = { addr: string; you: S.Player; time: number; saves: number; last: Journey | null };
export type Island = { travellers: Traveller[]; notes: Note[] };
export const totalLevel = (p: S.Player) => S.levelOf(p.xp[0]) + S.levelOf(p.xp[1]) + S.levelOf(p.xp[2]);
type Seen = Record<string, { tag: string; you: S.Player; seed: string; began: number; spent: number; n: number; bad?: string[]; last: { tag: string; from: S.Player; seed: string; ticks: number } | null }>;

// everyone else's saves are played again off to one side (checker.ts, as a worker), so the game never
// waits on them; where that can't be had, they're played here
let helper: Worker | null | undefined, asked = 0;
const asks = new Map<number, { you: S.Player; seed: string; evs: S.Ev[]; done: (r: { you: S.Player; tick: number }) => void }>();
const aside: Play = (you, seed, evs) => new Promise(done => {
  if (helper === undefined) {
    try {
      helper = new Worker(new URL("checker.js", import.meta.url));
      helper.onmessage = e => { const a = asks.get(e.data.id); if (a) { asks.delete(e.data.id); a.done({ you: e.data.you, tick: e.data.tick }); } };
      helper.onerror = () => { helper = null; for (const [id, a] of asks) { asks.delete(id); a.done(S.replay(a.you, a.seed, a.evs)); } };
    } catch { helper = null; }
  }
  if (!helper) return done(S.replay(you, seed, evs));
  const id = ++asked; asks.set(id, { you, seed, evs, done }); helper.postMessage({ id, you, seed, evs });
});

export function makeNet(net: any, addr: string) {
  const block = blockReader(net.node), hashAt = async (h: number) => (await block(h)).hash;
  const read = async () => { const tip = (await net.api.tip()).height; (block as any).setTip?.(tip); return { tip, by: groupsBy(await readAll(net, TOPIC, tip)) }; };
  // your own chain: where you are, and the seed for what comes next
  async function chain() { const { tip, by } = await read(); return walk(addr, by.get(addr.toLowerCase()) ?? [], tip, block); }
  // a save, written: its records, one after another
  async function save(write: (topic: string, text: string) => Promise<void>, you: S.Player, evs: S.Ev[], seed: string, note = "") {
    const text = saveText(you, evs, note), tag = (await hashText(`${seed}|${text}`)).slice(0, 12);
    for (const r of toRecords(tag, text)) await write(TOPIC, r);
    return { tag };
  }
  // wait until that save has landed, all of it: then the next stretch's seed exists
  async function landed(tag: string, every = 8000): Promise<{ seed: string; height: number }> {
    for (;;) {
      try {
        const { tip, by } = await read(), g = (by.get(addr.toLowerCase()) ?? []).find(x => x.tag === tag);
        if (g && !g.pending && g.height <= tip) return { seed: await seedAfter(await hashAt(g.height), tag), height: g.height };
      } catch {}
      await new Promise(r => setTimeout(r, every));
    }
  }
  // everyone: checked, newest first for the checking so the people most likely to be met come up soonest.
  // `part`: told what's been found so far, every few travellers, so there's something to show early
  const slot = `roam.seen2.${net.node}`, walked: Seen = {};   // what this visit has already checked, settled or not
  async function island(part?: (so: Island) => void): Promise<Island> {
    const { tip, by } = await read();
    let seen: Seen = {}; try { seen = JSON.parse(localStorage.getItem(slot) ?? "{}") ?? {}; } catch {}
    const travellers: Traveller[] = [], notes: Note[] = [];
    // (played here, each save is followed by a breath, so the game gets its turn; played aside, there's no need)
    const rest = () => helper ? Promise.resolve() : new Promise<void>(r => setTimeout(r, 0));
    const sorted = (): Island => ({
      travellers: [...travellers].sort((x, y) => totalLevel(y.you) - totalLevel(x.you) || (y.you.xp[0] + y.you.xp[1] + y.you.xp[2]) - (x.you.xp[0] + x.you.xp[1] + x.you.xp[2]) || (x.addr < y.addr ? -1 : 1)),
      notes: [...notes].sort((x, y) => (y.pending ? 1e15 : y.time) - (x.pending ? 1e15 : x.time)),
    });
    const order = [...by].sort((a, b) => b[1][b[1].length - 1].height - a[1][a[1].length - 1].height);
    for (const [a, groups] of order) {
      const parsed = new Map(groups.map(g => [g.tag, fromRecords(g.rows.map(x => x.text))]));
      const known = walked[a] ?? seen[a], had = known && groups.some(g => g.tag === known.tag) ? known : undefined;
      const w = await walk(a, groups, tip, block, had, rest, aside), fresh = w.journeys.filter(j => j.good), n = (had?.n ?? 0) + fresh.length;
      // their notes: from saves that checked out, and one of your own still on its way
      const bad = new Set([...(had?.bad ?? []), ...w.journeys.filter(j => !j.good).map(j => j.tag)]), upTo = groups.findIndex(g => g.tag === w.through);
      groups.forEach((g, i) => { const r = parsed.get(g.tag), coming = g === w.waiting && a === addr.toLowerCase(); if (r?.note && (coming || (i <= upTo && !bad.has(g.tag)))) notes.push({ by: a, camp: r.you.camp, text: r.note, time: g.time, pending: coming }); });
      if (!n) continue;
      // their last journey that checked out: one just played, or the one remembered (its inputs read again from its records)
      let last: Journey | null = fresh.length ? fresh[fresh.length - 1] : null;
      if (!last && had?.last) { const g = groups.find(x => x.tag === had.last!.tag), r = g && parsed.get(g.tag); if (g && r) last = { tag: g.tag, height: g.height, time: g.time, from: had.last.from, seed: had.last.seed, evs: r.evs, you: r.you, note: r.note, good: true, ticks: had.last.ticks }; }
      travellers.push({ addr: a, you: w.you, time: last?.time ?? 0, saves: n, last });
      // remember it once everything walked has settled
      const through = groups.find(g => g.tag === w.through);
      if (through && w.began !== null) walked[a] = { tag: through.tag, you: w.you, seed: w.seed, began: w.began, spent: w.spent, n, bad: [...bad], last: last ? { tag: last.tag, from: last.from, seed: last.seed, ticks: last.ticks } : null };
      if (through && w.began !== null && through.height <= tip - SETTLED && !w.waiting) seen[a] = walked[a];
      if (part && travellers.length % 4 === 0) part(sorted());
    }
    try { localStorage.setItem(slot, JSON.stringify(seen)); } catch {}
    return sorted();
  }
  return { chain, save, landed, island };
}
