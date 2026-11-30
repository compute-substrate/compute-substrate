// Roam on the network. A save is one or more records under the topic "roam.save" (see log.ts for what
// they hold, chain.ts for how a traveller's saves are checked). Nothing else is kept anywhere.
//
// This reads the topic, checks your own chain so you can carry on, writes a save, and reads the
// island: everyone else's chains, checked the same way, for who's out there, how far they've come,
// where they last rested, their last journey to play back, and the notes they've pinned up. What's
// been checked and has settled is remembered in this browser, so each visit only plays again what's new.
//
// The island's saves are read as a book that fills in from the newest back (games/history.ts), and
// nothing here waits for the whole of it unless it has to. Your own chain needs your own saves and no
// one else's: a traveller who began in this browser is never looked for further back than that; one
// already checked here is carried on from there; only a key brought from somewhere else, with nothing
// known of it here, has the whole history read to find its saves. Everyone else comes into view as
// their saves do: a traveller is shown once all of theirs, back to the first, are in hand, the most
// lately rested first, and the island is "whole" when the book reaches its beginning.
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
import { groupsBy, walk, seedOf, markOf, rulesAt, hashText, playAgain, GRACE, deedsOf, memoryOf, type Journey, type Play, type Played, type From, type Deeds, type Memory } from "./chain";
export { GRACE };
import { book, keptValue } from "../../games/history";
import { blockReader } from "../../games/blocks";

export const TOPIC = "roam.save";
const SETTLED = 30;
export type Note = { by: string; camp: number; text: string; time: number; pending: boolean };
// `days`: how many different days they've rested on the island (days as the calendar has them, the same for everyone)
// `found`: for each rare thing, the block the save they first carried it in landed in (0: they haven't).
// `nth`: theirs was the how-manyth found on the island (0: they haven't)
// `sure`: their saves have been checked from the first one on. While the island's history is still
// coming in, someone whose first save is further back than has been read is taken at their latest
// save's word (sure: false): there to be seen by the fire, but not counted in the hiscores or on the
// stones until their saves have all come and been checked
// `look`: how they've chosen to look (look.ts), as their latest save that counts says; none: as they always did
export type Traveller = { addr: string; you: S.Player; time: number; saves: number; days: number; last: Journey | null; found: number[]; nth: number[]; deeds: Deeds; sure: boolean; look?: number };
// (`whole`: every save there has ever been is in hand. Until then, travellers whose earliest saves are
// further back than has been read are yet to come, and what's counted over everyone isn't final)
// (`newer`: someone's save names rules this page has never heard of: the island has moved on, and this page should be opened again)
export type Island = { travellers: Traveller[]; notes: Note[]; memory: Memory; whole: boolean; newer?: boolean };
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
// (Resting waits on this, so the helper is given a few seconds and no more: it may be busy with everyone else's saves.
// And a helper the browser has kept from before these rules would play the stretch wrongly and say it can't be written: its answer isn't taken)
const written = async (you: S.Player, seed: string, winter: number, rules: number, evs: S.Ev[], ends: string) =>
  (await ask<{ text: string | null }>({ you, seed, evs, winter, rules, write: ends }, d => !!d.second && "text" in d && (d.knows ?? 1) >= rules, () => ({ text: writeChecked(you, seed, winter, rules, evs, ends) }), 4000)).text;

// has a save landed, all of it? (every one of its records in a block, not just some of them)
const whole = (g: { rows: { text: string; height: number; pending?: boolean }[] }, tip: number) => fromRecords(g.rows.filter(r => !r.pending && r.height <= tip).map(r => r.text)) !== null;

export function makeNet(net: any, addr: string) {
  const me = addr.toLowerCase(), block = blockReader(net.node);
  const pages = book(net, TOPIC);
  const read = async () => { const tip = (await net.api.tip()).height; (block as any).setTip?.(tip); await pages.top(tip); return { tip, by: groupsBy(pages.rows()) }; };
  // what's been checked and has settled, for each traveller: kept in the browser's database, read once a visit
  // (brought over from where an earlier build kept it, the first time)
  const slot = `roam.seen|${net.node}`, walked: Seen = {};   // (walked: what this visit has already checked, settled or not)
  let seenP: Promise<Seen> | null = null;
  const seenAll = () => seenP ??= (async () => {
    const v = await keptValue.get(slot).catch(() => null); if (v && typeof v === "object") return v as Seen;
    try { const was = `roam.seen8.${net.node}`, old = JSON.parse(localStorage.getItem(was) ?? "null"); localStorage.removeItem(was); if (old && typeof old === "object") return old as Seen; } catch {}
    return {};
  })();
  const bornSlot = `roam.born.${net.node}.${me}`;
  // your saves that are still on their way
  const outSlot = `roam.out.${net.node}.${me}`;
  const out = (): Out[] => { try { const v = JSON.parse(localStorage.getItem(outSlot) ?? "[]"); return Array.isArray(v) ? v : []; } catch { return []; } };
  const keep = (o: Out[]) => { try { localStorage.setItem(outSlot, JSON.stringify(o)); } catch {} };
  // Your own chain: where you stand, which save comes next after, and the last block dice were drawn
  // from. What's landed is checked; what's still on its way is taken at its word (it's yours).
  // (`fresh`: the key was made in this browser a moment ago, so there's nothing of it to look for.
  // `told`: called with how far back the reading has got, when it has to go a long way)
  async function chain(o: { fresh?: boolean; told?: (floor: number) => void } = {}) {
    if (o.fresh) {
      // remember when this key first appeared here: its saves can't be older, so they're never looked for further back
      try { localStorage.setItem(bornSlot, String(Math.max(0, (await net.api.tip()).height - 3))); } catch {}
      return { you: S.NEW_PLAYER, before: "", block: 0, began: null as number | null, ahead: [] as string[], look: undefined as number | undefined };
    }
    let { tip, by } = await read(), groups = by.get(me) ?? [];
    // (from wherever your chain was last checked to, so a long history isn't all played again each visit)
    const seen = await seenAll(), known0 = walked[me] ?? seen[me];
    if (!(known0 && groups.some(g => g.tag === known0.tag)) && !pages.complete()) {
      // nothing of yours is remembered here, so your saves have to be found: back to when this key first appeared in this browser, or all the way
      let born = NaN; try { born = Number(localStorage.getItem(bornSlot) ?? NaN); } catch {}
      const to = Number.isFinite(born) ? born : 0;
      while (!pages.reaches(to)) { await pages.back(to, 4); o.told?.(pages.floor()); }
      groups = groupsBy(pages.rows()).get(me) ?? [];
    }
    const known = walked[me] ?? seen[me], had = known && groups.some(g => g.tag === known.tag) ? known : undefined, w = await walk(me, groups, tip, block, had, undefined, aside);
    let you = w.you, before = w.before, last = w.block;
    // how you've chosen to look: as your newest save says (one that counts, or one still on its way)
    const good = [...(had?.good ?? []), ...w.journeys.filter(j => j.good).map(j => j.tag)], newest = groups.find(g => g.tag === good[good.length - 1]);
    let look = newest ? fromRecords(newest.rows.map(x => x.text))?.look : undefined;
    const flying = out().filter(o => !groups.some(g => g.tag === o.tag && whole(g, tip))), ahead: Out[] = [];
    for (;;) {
      const o = flying.find(x => x.before === before && !ahead.includes(x)), r = o && fromRecords(toRecords(o.tag, o.text));
      if (!o || !r) break;
      you = r.you; before = o.tag; last = Math.max(last, r.block); look = r.look; ahead.push(o);
    }
    keep(ahead);
    return { you, before, block: last, began: w.began, ahead: ahead.map(o => o.tag), look };
  }
  // dice for a stretch that follows `before`: from a block a little under the tip (no older than the last one used)
  async function fresh(before: string, notBefore = 0) {
    const tip = (await net.api.tip()).height, h = Math.max(1, notBefore, tip - 2);
    const b = await block(h);
    return { block: h, seed: await seedOf(b.hash, me, before), winter: markOf(rulesAt(b.time), b.time), rules: rulesAt(b.time) };
  }
  // (`rules`: the ones the stretch is being played under, which decide what it's told of when it began: see markOf)
  const seedFor = async (h: number, before: string, rules = 1) => { const b = await block(h); return { seed: await seedOf(b.hash, me, before), winter: markOf(rules, b.time) }; };
  // A save, as it will be written: what it says and the tag it goes by. Nothing's kept or sent yet.
  // It's written the second, denser way (`from.you`, `from.winter`: where the stretch began and in what
  // season, which writing it that way needs) unless that can't be done, or what's written doesn't read
  // back as exactly this save; then the first way. (`look`: how you've chosen to look, if you have; look.ts)
  async function saveOf(from: { block: number; before: string; seed: string; rules: number; winter?: number; you?: S.Player }, you: S.Player, evs: S.Ev[], note = "", look?: number) {
    let text = saveText(from.block, from.before, you, evs, note, from.rules, look);
    try {
      const ends = S.packPlayer(you), inputs = from.you ? await written(from.you, from.seed, from.winter ?? 0, from.rules, evs, ends) : null, who = packDense(you);
      if (inputs !== null && who !== null) {
        const second = saveDense(from.block, from.before, who, inputs, note, from.rules, look), r = fromRecords(toRecords("check", second));
        if (r && r.dense === inputs && S.packPlayer(r.you) === ends && r.block === from.block && r.before === from.before && r.rules === from.rules && r.note === tidyNote(note) && r.look === look) text = second;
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
  // what was made of each traveller's saves the last time they were looked at, kept while those saves stay as they are
  let dirty = false, newer = false;
  const made = new Map<string, { sig: string; lowest: number; t: Traveller | null; notes: Note[]; entry: Seen[string] | null; through: number; waiting: boolean }>();
  async function island(part?: (so: Island) => void): Promise<Island> {
    const { tip, by } = await read(), seen = await seenAll(), whole = pages.complete();
    const travellers: Traveller[] = [], notes: Note[] = [];
    // (played here, each save is followed by a breath, so the game gets its turn; played aside, there's no need)
    const rest = () => helper ? Promise.resolve() : new Promise<void>(r => setTimeout(r, 0));
    // which one each rare thing was: counted in the order the saves they first showed up in landed
    const number = () => { for (let i = 0; i < S.RARES.length; i++) [...travellers].filter(t => t.found[i]).sort((x, y) => x.found[i] - y.found[i] || (x.addr < y.addr ? -1 : 1)).forEach((t, k) => { t.nth[i] = k + 1; }); };
    // (`all`: everyone has been gone through. What's handed over part-way is never the whole island)
    const sorted = (all = true): Island => (number(), {
      whole: whole && all, newer, memory: memoryOf(travellers.filter(t => t.sure)),
      travellers: [...travellers].sort((x, y) => totalLevel(y.you) - totalLevel(x.you) || allXp(y.you) - allXp(x.you) || (x.addr < y.addr ? -1 : 1)),
      notes: [...notes].sort((x, y) => (y.pending ? 1e15 : y.time) - (x.pending ? 1e15 : x.time)),
    });
    const order = [...by].sort((a, b) => b[1][b[1].length - 1].height - a[1][a[1].length - 1].height);
    let fresh1 = 0;
    for (const [a, groups] of order) {
      // nothing of theirs has changed since last time: what was made of it then still stands
      const sig = groups.map(g => `${g.tag}${g.rows.length}${g.pending ? "p" : g.height > tip ? "f" : ""}`).join(), lowest = Math.min(...groups.map(g => g.height || 0)), was = made.get(a);
      if (was && was.sig === sig) {
        notes.push(...was.notes); if (was.t) travellers.push(was.t);
        if (whole && was.entry && was.through <= tip - SETTLED && !was.waiting && seen[a]?.tag !== was.entry.tag) { seen[a] = was.entry; dirty = true; }
        continue;
      }
      // (older saves of theirs have come in since they were last walked: start again from the first)
      if (was && lowest < was.lowest) delete walked[a];
      const mine: Note[] = [], done = (t: Traveller | null, entry: Seen[string] | null, through: number, waiting: boolean) => { made.set(a, { sig, lowest, t, notes: mine, entry, through, waiting }); notes.push(...mine); };
      const parsed = new Map(groups.map(g => [g.tag, fromRecords(g.rows.map(x => x.text))]));
      for (const r of parsed.values()) if (r && r.rules > S.RULES) newer = true;
      const known = walked[a] ?? seen[a], had = known && groups.some(g => g.tag === known.tag) ? known : undefined;
      const w = await walk(a, groups, tip, block, had, rest, aside), fresh = w.journeys.filter(j => j.good);
      // the saves of theirs that count, so far
      const good = [...(had?.good ?? []), ...fresh.map(j => j.tag)], counted = groups.filter(g => good.includes(g.tag));
      // their notes: from saves that count, and one of your own still on its way
      for (const g of groups) { const r = parsed.get(g.tag), coming = a === me && (g.pending || g.height > tip); if (r?.note && (coming || good.includes(g.tag))) mine.push({ by: a, camp: r.you.camp, text: r.note, time: g.time, pending: coming }); }
      if (!good.length) {
        // (nothing of theirs counts yet. If that's only because their first save is further back than has been read, they're taken at their latest save's word for now)
        const latest = whole || groups.some(g => parsed.get(g.tag)?.before === "") ? undefined : [...groups].reverse().find(g => !g.pending && g.height <= tip && parsed.get(g.tag)), r = latest && parsed.get(latest.tag);
        const t: Traveller | null = latest && r ? { addr: a, you: r.you, time: latest.time, saves: groups.length, days: new Set(groups.map(g => Math.floor(g.time / 86400))).size, last: null, found: S.RARES.map(() => 0), nth: S.RARES.map(() => 0), deeds: deedsOf(undefined, []), sure: false, look: r.look } : null;
        if (t) travellers.push(t);
        done(t, null, 0, true); continue;
      }
      // their last journey that counted: one just played, or the one remembered (its inputs read again from its records)
      let last: Journey | null = fresh.length ? fresh[fresh.length - 1] : null;
      if (!last && had?.last) { const g = groups.find(x => x.tag === had.last!.tag), r = g && parsed.get(g.tag); if (g && r) last = { tag: g.tag, height: g.height, time: g.time, block: had.last.block, winter: had.last.winter, rules: had.last.rules ?? 1, from: had.last.from, seed: had.last.seed, evs: r.evs ?? (had.last.evs !== undefined ? decode(had.last.evs) : null) ?? [], you: r.you, note: r.note, good: true, ticks: had.last.ticks, slain: [0, 0, 0] }; }
      const found = S.RARES.map((_, i) => had?.found?.[i] ?? 0); for (const j of fresh) for (let i = 0; i < found.length; i++) if (!found[i] && (j.you.rare >> i & 1)) found[i] = j.height;
      const deeds = deedsOf(had?.deeds, fresh);
      const t: Traveller = { addr: a, you: w.you, time: last?.time ?? 0, saves: good.length, days: new Set(counted.map(g => Math.floor(g.time / 86400))).size, last, found, nth: found.map(() => 0), deeds, sure: true, look: parsed.get(good[good.length - 1])?.look };
      travellers.push(t);
      // remember it once everything walked has settled
      const through = groups.find(g => g.tag === w.through);
      if (through && w.began !== null) walked[a] = { tag: through.tag, you: w.you, block: w.block, began: w.began, spent: w.spent, good, found, deeds, last: last ? { tag: last.tag, from: last.from, seed: last.seed, block: last.block, winter: last.winter, rules: last.rules, ticks: last.ticks, ...(parsed.get(last.tag)?.dense ? { evs: encode(last.evs) } : {}) } : null };
      // (kept from visit to visit only once the whole history is in hand: until then an earlier save of theirs might yet turn up)
      if (whole && through && w.began !== null && through.height <= tip - SETTLED && !w.waiting) { seen[a] = walked[a]; dirty = true; }
      done(t, through && w.began !== null ? walked[a] : null, through?.height ?? 0, !!w.waiting);
      if (part && ++fresh1 % 4 === 0) part(sorted(false));
    }
    for (const a of made.keys()) if (!by.has(a)) made.delete(a);
    if (whole && dirty) { dirty = false; keptValue.set(slot, seen).catch(() => {}); }
    return sorted();
  }
  // read a little more of the island's history, toward its beginning (true once it's all in hand)
  const more = async (n = 4) => { await pages.back(0, n); return pages.complete(); };
  return { chain, fresh, seedFor, saveOf, hold, send, unsent, landed, island, more, pages };
}
