// Roam on the network. A save is one or more records under the topic "roam.save" (see log.ts for what
// they hold, chain.ts for how a traveller's saves are checked). Nothing else is kept anywhere.
//
// This reads the topic, checks your own chain so you can carry on, writes a save, and reads the
// island: everyone else's chains, checked the same way, for who's out there, how far they've come,
// where they last rested, their last journey to play back, and the notes they've pinned up. What's
// been checked and has settled is remembered in this browser, so each visit only plays again what's new.
//
// Nobody waits for a save. Resting keeps it here, in this browser, and you carry on at once with dice
// from a block that's already there; the next save says it follows this one. Its records are written
// behind your back, one after another, as soon as there's something to write them with (a record has
// to settle before what's left over from it can pay for another, so a long save or two in a row can
// take a few blocks), and it's kept until it's seen to have landed, all of it (written again if it
// never does).
import * as S from "./sim";
import { fromRecords, toRecords, saveText } from "./log";
import { groupsBy, walk, seedOf, winterAt, rulesAt, hashText, GRACE, deedsOf, memoryOf, type Journey, type Play, type From, type Deeds, type Memory } from "./chain";
export { GRACE };
import { readAll } from "../../games/history";
import { blockReader } from "../../games/blocks";

export const TOPIC = "roam.save";
const SETTLED = 30;
export type Note = { by: string; camp: number; text: string; time: number; pending: boolean };
// `days`: how many different days they've rested on the island (days as the calendar has them, the same for everyone)
// `found`: for each rare thing, the block the save they first carried it in landed in (0: they haven't).
// `nth`: theirs was the how-manyth found on the island (0: they haven't)
export type Traveller = { addr: string; you: S.Player; time: number; saves: number; days: number; last: Journey | null; found: number[]; nth: number[]; deeds: Deeds };
export type Island = { travellers: Traveller[]; notes: Note[]; memory: Memory };
export const totalLevel = (p: S.Player) => p.xp.reduce((n, x) => n + S.levelOf(x), 0);
const allXp = (p: S.Player) => p.xp.reduce((n, x) => n + x, 0);
type Seen = Record<string, From & { good: string[]; found?: number[]; deeds?: Deeds; last: { tag: string; from: S.Player; seed: string; block: number; winter: number; rules?: number; ticks: number } | null }>;
// a save of yours that hasn't landed yet. `sent`: how many of its records have been written so far
// (none of that: one kept by an earlier build, which wrote them all before keeping it)
type Out = { tag: string; before: string; text: string; at: number; sent?: number };

// everyone else's saves are played again off to one side (checker.ts, as a worker), so the game never
// waits on them; where that can't be had, they're played here
let helper: Worker | null | undefined, asked = 0;
const asks = new Map<number, { you: S.Player; seed: string; evs: S.Ev[]; winter: number; rules: number; done: (r: { you: S.Player; tick: number; slain?: number[] }) => void }>();
const aside: Play = (you, seed, evs, winter, rules) => new Promise(done => {
  if (helper === undefined) {
    try {
      helper = new Worker(new URL("checker.js", import.meta.url));
      // (a helper kept by the browser from before these rules, or from before it kept count of what was seen off, can't do the job: then it's done here)
      helper.onmessage = e => { const a = asks.get(e.data.id); if (a) { asks.delete(e.data.id); a.done((e.data.knows ?? 1) >= a.rules && e.data.slain ? { you: e.data.you, tick: e.data.tick, slain: e.data.slain } : S.replay(a.you, a.seed, a.evs, undefined, a.winter, a.rules)); } };
      helper.onerror = () => { helper = null; for (const [id, a] of asks) { asks.delete(id); a.done(S.replay(a.you, a.seed, a.evs, undefined, a.winter, a.rules)); } };
    } catch { helper = null; }
  }
  if (!helper) return done(S.replay(you, seed, evs, undefined, winter, rules));
  const id = ++asked; asks.set(id, { you, seed, evs, winter, rules, done }); helper.postMessage({ id, you, seed, evs, winter, rules });
});

// has a save landed, all of it? (every one of its records in a block, not just some of them)
const whole = (g: { rows: { text: string; height: number; pending?: boolean }[] }, tip: number) => fromRecords(g.rows.filter(r => !r.pending && r.height <= tip).map(r => r.text)) !== null;

export function makeNet(net: any, addr: string) {
  const me = addr.toLowerCase(), block = blockReader(net.node);
  const read = async () => { const tip = (await net.api.tip()).height; (block as any).setTip?.(tip); return { tip, by: groupsBy(await readAll(net, TOPIC, tip)) }; };
  // your saves that are still on their way
  const outSlot = `roam.out.${net.node}.${me}`;
  const out = (): Out[] => { try { const v = JSON.parse(localStorage.getItem(outSlot) ?? "[]"); return Array.isArray(v) ? v : []; } catch { return []; } };
  const keep = (o: Out[]) => { try { localStorage.setItem(outSlot, JSON.stringify(o)); } catch {} };
  // Your own chain: where you stand, which save comes next after, and the last block dice were drawn
  // from. What's landed is checked; what's still on its way is taken at its word (it's yours).
  async function chain() {
    const { tip, by } = await read(), groups = by.get(me) ?? [];
    // (from wherever your chain was last checked to, so a long history isn't all played again each visit)
    let seen: Seen = {}; try { seen = JSON.parse(localStorage.getItem(slot) ?? "{}") ?? {}; } catch {}
    const known = walked[me] ?? seen[me], w = await walk(me, groups, tip, block, known && groups.some(g => g.tag === known.tag) ? known : undefined, undefined, aside);
    let you = w.you, before = w.before, last = w.block;
    const flying = out().filter(o => !groups.some(g => g.tag === o.tag && whole(g, tip))), ahead: Out[] = [];
    for (;;) {
      const o = flying.find(x => x.before === before && !ahead.includes(x)), r = o && fromRecords(toRecords(o.tag, o.text));
      if (!o || !r) break;
      you = r.you; before = o.tag; last = Math.max(last, r.block); ahead.push(o);
    }
    keep(ahead);
    return { you, before, block: last, began: w.began, ahead: ahead.map(o => o.tag) };
  }
  // dice for a stretch that follows `before`: from a block a little under the tip (no older than the last one used)
  async function fresh(before: string, notBefore = 0) {
    const tip = (await net.api.tip()).height, h = Math.max(1, notBefore, tip - 2);
    const b = await block(h);
    return { block: h, seed: await seedOf(b.hash, me, before), winter: winterAt(b.time), rules: rulesAt(b.time) };
  }
  const seedFor = async (h: number, before: string) => { const b = await block(h); return { seed: await seedOf(b.hash, me, before), winter: winterAt(b.time) }; };
  // A save, as it will be written: what it says and the tag it goes by. Nothing's kept or sent yet
  async function saveOf(from: { block: number; before: string; seed: string; rules: number }, you: S.Player, evs: S.Ev[], note = "") {
    const text = saveText(from.block, from.before, you, evs, note, from.rules), tag = (await hashText(`${from.seed}|${text}`)).slice(0, 12);
    return { tag, before: from.before, text };
  }
  // keep it here, to be written (send, below) and watched until it lands
  const hold = (o: { tag: string; before: string; text: string }) => { if (!out().some(x => x.tag === o.tag)) keep([...out(), { ...o, at: Date.now(), sent: 0 }]); };
  const left = (o: Out) => o.sent === undefined ? 0 : Math.max(0, toRecords(o.tag, o.text).length - o.sent);
  // is anything of yours still to be written?
  const unsent = () => out().some(o => left(o) > 0);
  // Write what's waiting: the oldest save first, a record at a time, noting each as it goes so a page
  // closed halfway picks up where it was. True once nothing's left; false if a record couldn't be
  // written just now (whoever writes has said why, if it needs saying). One of these runs at a time.
  let sending: Promise<boolean> | null = null;
  const send = (write: (topic: string, text: string) => Promise<void>) => sending ??= (async () => {
    try {
      for (;;) {
        const o = out().find(x => left(x) > 0);
        if (!o) return true;
        await write(TOPIC, toRecords(o.tag, o.text)[o.sent!]);
        keep(out().map(x => x.tag === o.tag ? { ...x, sent: (x.sent ?? 0) + 1, at: Date.now() } : x));
      }
    } catch { return false; } finally { sending = null; }
  })();
  // wait until that save has landed, all of it. One that was written a quarter of an hour ago and still
  // hasn't is put back to be written again
  async function landed(tag: string, every = 8000): Promise<{ height: number }> {
    for (;;) {
      try {
        const { tip, by } = await read(), g = (by.get(me) ?? []).find(x => x.tag === tag);
        if (g && whole(g, tip)) { keep(out().filter(o => o.tag !== tag)); return { height: g.height }; }
        const o = out().find(x => x.tag === tag);
        if (!o) return { height: 0 };
        if (left(o) === 0 && Date.now() - o.at > 15 * 60_000) keep(out().map(x => x.tag === tag ? { ...x, sent: 0, at: Date.now() } : x));
      } catch {}
      await new Promise(r => setTimeout(r, every));
    }
  }
  // everyone: checked, newest first for the checking so the people most likely to be met come up soonest.
  // `part`: told what's been found so far, every few travellers, so there's something to show early
  const slot = `roam.seen7.${net.node}`, walked: Seen = {};   // what this visit has already checked, settled or not
  async function island(part?: (so: Island) => void): Promise<Island> {
    const { tip, by } = await read();
    let seen: Seen = {}; try { seen = JSON.parse(localStorage.getItem(slot) ?? "{}") ?? {}; } catch {}
    const travellers: Traveller[] = [], notes: Note[] = [];
    // (played here, each save is followed by a breath, so the game gets its turn; played aside, there's no need)
    const rest = () => helper ? Promise.resolve() : new Promise<void>(r => setTimeout(r, 0));
    // which one each rare thing was: counted in the order the saves they first showed up in landed
    const number = () => { for (let i = 0; i < S.RARES.length; i++) [...travellers].filter(t => t.found[i]).sort((x, y) => x.found[i] - y.found[i] || (x.addr < y.addr ? -1 : 1)).forEach((t, k) => { t.nth[i] = k + 1; }); };
    const sorted = (): Island => (number(), {
      memory: memoryOf(travellers),
      travellers: [...travellers].sort((x, y) => totalLevel(y.you) - totalLevel(x.you) || allXp(y.you) - allXp(x.you) || (x.addr < y.addr ? -1 : 1)),
      notes: [...notes].sort((x, y) => (y.pending ? 1e15 : y.time) - (x.pending ? 1e15 : x.time)),
    });
    const order = [...by].sort((a, b) => b[1][b[1].length - 1].height - a[1][a[1].length - 1].height);
    for (const [a, groups] of order) {
      const parsed = new Map(groups.map(g => [g.tag, fromRecords(g.rows.map(x => x.text))]));
      const known = walked[a] ?? seen[a], had = known && groups.some(g => g.tag === known.tag) ? known : undefined;
      const w = await walk(a, groups, tip, block, had, rest, aside), fresh = w.journeys.filter(j => j.good);
      // the saves of theirs that count, so far
      const good = [...(had?.good ?? []), ...fresh.map(j => j.tag)], counted = groups.filter(g => good.includes(g.tag));
      // their notes: from saves that count, and one of your own still on its way
      for (const g of groups) { const r = parsed.get(g.tag), coming = a === me && (g.pending || g.height > tip); if (r?.note && (coming || good.includes(g.tag))) notes.push({ by: a, camp: r.you.camp, text: r.note, time: g.time, pending: coming }); }
      if (!good.length) continue;
      // their last journey that counted: one just played, or the one remembered (its inputs read again from its records)
      let last: Journey | null = fresh.length ? fresh[fresh.length - 1] : null;
      if (!last && had?.last) { const g = groups.find(x => x.tag === had.last!.tag), r = g && parsed.get(g.tag); if (g && r) last = { tag: g.tag, height: g.height, time: g.time, block: had.last.block, winter: had.last.winter, rules: had.last.rules ?? 1, from: had.last.from, seed: had.last.seed, evs: r.evs, you: r.you, note: r.note, good: true, ticks: had.last.ticks, slain: [0, 0, 0] }; }
      const found = S.RARES.map((_, i) => had?.found?.[i] ?? 0); for (const j of fresh) for (let i = 0; i < found.length; i++) if (!found[i] && (j.you.rare >> i & 1)) found[i] = j.height;
      const deeds = deedsOf(had?.deeds, fresh);
      travellers.push({ addr: a, you: w.you, time: last?.time ?? 0, saves: good.length, days: new Set(counted.map(g => Math.floor(g.time / 86400))).size, last, found, nth: found.map(() => 0), deeds });
      // remember it once everything walked has settled
      const through = groups.find(g => g.tag === w.through);
      if (through && w.began !== null) walked[a] = { tag: through.tag, you: w.you, block: w.block, began: w.began, spent: w.spent, good, found, deeds, last: last ? { tag: last.tag, from: last.from, seed: last.seed, block: last.block, winter: last.winter, rules: last.rules, ticks: last.ticks } : null };
      if (through && w.began !== null && through.height <= tip - SETTLED && !w.waiting) seen[a] = walked[a];
      if (part && travellers.length % 4 === 0) part(sorted());
    }
    try { localStorage.setItem(slot, JSON.stringify(seen)); } catch {}
    return sorted();
  }
  return { chain, fresh, seedFor, saveOf, hold, send, unsent, landed, island };
}
