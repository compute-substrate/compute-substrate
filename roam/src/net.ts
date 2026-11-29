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
import { fromRecords, toRecords, saveText, saveDense, encode, decode, tidyNote, PER_RECORD, PER_RECORD_WAS } from "./log";
import { writeChecked, packDense } from "./dense";
import { groupsBy, walk, seedOf, winterAt, rulesAt, hashText, playAgain, GRACE, deedsOf, memoryOf, type Journey, type Play, type Played, type From, type Deeds, type Memory } from "./chain";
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
type Seen = Record<string, From & { good: string[]; found?: number[]; deeds?: Deeds; last: { tag: string; from: S.Player; seed: string; block: number; winter: number; rules?: number; ticks: number; evs?: string } | null }>;
// (`last.evs`: their last journey's inputs, kept as a list written the first way, when the save itself
// is written the second: those can only be read by playing them, and this saves doing that every visit)
// a save of yours that hasn't landed yet. `sent`: how many of its records have been written so far
// (none of that: one kept by an earlier build, which wrote them all before keeping it). `per`: how much
// of it goes in each record (none of that: kept by a build that put less in each)
type Out = { tag: string; before: string; text: string; at: number; sent?: number; per?: number };

// everyone else's saves are played again off to one side (checker.ts, as a worker), so the game never
// waits on them; where that can't be had, they're played here
let helper: Worker | null | undefined, asked = 0;
// what's been asked of the helper and not yet answered: `takes`, whether its answer will do (one the
// browser has kept from an earlier build may not know enough); `here`, the same job done on the spot
const asks = new Map<number, { takes: (d: any) => boolean; here: () => any; done: (r: any) => void }>();
// (`patience`: how long to wait on the helper before doing the job here after all)
function ask<T>(what: object, takes: (d: any) => boolean, here: () => T, patience = 0): Promise<T> {
  return new Promise(done => {
    if (helper === undefined) {
      try {
        helper = new Worker(new URL("checker.js", import.meta.url));
        helper.onmessage = e => { const a = asks.get(e.data.id); if (a) { asks.delete(e.data.id); a.done(a.takes(e.data) ? e.data : a.here()); } };
        helper.onerror = () => { helper = null; for (const [id, a] of asks) { asks.delete(id); a.done(a.here()); } };
      } catch { helper = null; }
    }
    if (!helper) return done(here());
    const id = ++asked; asks.set(id, { takes, here, done }); helper.postMessage({ id, ...what });
    if (patience) setTimeout(() => { if (asks.delete(id)) done(here()); }, patience);
  });
}
// (a helper from before these rules, or from before it kept count of what was seen off, or from before
// the second way of writing a save, can't do the job: then it's done here)
const aside: Play = async (you, seed, evs, winter, rules, limit) => {
  const r = await ask<Played>({ you, seed, evs, winter, rules, limit }, d => (d.knows ?? 1) >= rules && !!d.slain && (typeof evs !== "string" || !!d.second), () => playAgain(you, seed, evs, winter, rules, limit));
  return { you: r.you, tick: r.tick, slain: r.slain, evs: r.evs };
};
// your own inputs, written the second way (and read back, to be sure of them): null if they can't be.
// (Resting waits on this, so the helper is given a few seconds and no more: it may be busy with everyone else's saves)
const written = async (you: S.Player, seed: string, winter: number, rules: number, evs: S.Ev[], ends: string) =>
  (await ask<{ text: string | null }>({ you, seed, evs, winter, rules, write: ends }, d => !!d.second && "text" in d, () => ({ text: writeChecked(you, seed, winter, rules, evs, ends) }), 4000)).text;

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
  // A save, as it will be written: what it says and the tag it goes by. Nothing's kept or sent yet.
  // It's written the second, denser way (`from.you`, `from.winter`: where the stretch began and in what
  // season, which writing it that way needs) unless that can't be done, or what's written doesn't read
  // back as exactly this save; then the first way
  async function saveOf(from: { block: number; before: string; seed: string; rules: number; winter?: number; you?: S.Player }, you: S.Player, evs: S.Ev[], note = "") {
    let text = saveText(from.block, from.before, you, evs, note, from.rules);
    try {
      const ends = S.packPlayer(you), inputs = from.you ? await written(from.you, from.seed, from.winter ?? 0, from.rules, evs, ends) : null, who = packDense(you);
      if (inputs !== null && who !== null) {
        const second = saveDense(from.block, from.before, who, inputs, note, from.rules), r = fromRecords(toRecords("check", second));
        if (r && r.dense === inputs && S.packPlayer(r.you) === ends && r.block === from.block && r.before === from.before && r.rules === from.rules && r.note === tidyNote(note)) text = second;
      }
    } catch (e) { console.error(e); }
    return { tag: (await hashText(`${from.seed}|${text}`)).slice(0, 12), before: from.before, text };
  }
  // keep it here, to be written (send, below) and watched until it lands
  const hold = (o: { tag: string; before: string; text: string }) => { if (!out().some(x => x.tag === o.tag)) keep([...out(), { ...o, at: Date.now(), sent: 0, per: PER_RECORD }]); };
  // (its records: cut as they were when it was first kept, so one half written by an earlier build is finished the same way)
  const records = (o: Out) => toRecords(o.tag, o.text, o.per ?? PER_RECORD_WAS);
  const left = (o: Out) => o.sent === undefined ? 0 : Math.max(0, records(o).length - o.sent);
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
        await write(TOPIC, records(o)[o.sent!]);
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
  const slot = `roam.seen8.${net.node}`, walked: Seen = {};   // what this visit has already checked, settled or not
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
      if (!last && had?.last) { const g = groups.find(x => x.tag === had.last!.tag), r = g && parsed.get(g.tag); if (g && r) last = { tag: g.tag, height: g.height, time: g.time, block: had.last.block, winter: had.last.winter, rules: had.last.rules ?? 1, from: had.last.from, seed: had.last.seed, evs: r.evs ?? (had.last.evs !== undefined ? decode(had.last.evs) : null) ?? [], you: r.you, note: r.note, good: true, ticks: had.last.ticks, slain: [0, 0, 0] }; }
      const found = S.RARES.map((_, i) => had?.found?.[i] ?? 0); for (const j of fresh) for (let i = 0; i < found.length; i++) if (!found[i] && (j.you.rare >> i & 1)) found[i] = j.height;
      const deeds = deedsOf(had?.deeds, fresh);
      travellers.push({ addr: a, you: w.you, time: last?.time ?? 0, saves: good.length, days: new Set(counted.map(g => Math.floor(g.time / 86400))).size, last, found, nth: found.map(() => 0), deeds });
      // remember it once everything walked has settled
      const through = groups.find(g => g.tag === w.through);
      if (through && w.began !== null) walked[a] = { tag: through.tag, you: w.you, block: w.block, began: w.began, spent: w.spent, good, found, deeds, last: last ? { tag: last.tag, from: last.from, seed: last.seed, block: last.block, winter: last.winter, rules: last.rules, ticks: last.ticks, ...(parsed.get(last.tag)?.dense ? { evs: encode(last.evs) } : {}) } : null };
      if (through && w.began !== null && through.height <= tip - SETTLED && !w.waiting) seen[a] = walked[a];
      if (part && travellers.length % 4 === 0) part(sorted());
    }
    try { localStorage.setItem(slot, JSON.stringify(seen)); } catch {}
    return sorted();
  }
  return { chain, fresh, seedFor, saveOf, hold, send, unsent, landed, island };
}
