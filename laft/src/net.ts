// 512 on the network. Nothing is kept anywhere else.
// Cartridges are records under a topic named after the machine they run on, scores under "laft.scores",
// each shared program's messages under a topic of its own, and the machine itself under "laft.machines".
// This file fetches records and writes them. It decides nothing about what they mean: which records
// count, in what order, and what a score needs to hold are all the machine's say (M, from engine.ts).
import { connect, writingKey, openInvites, claimInvite, doorwayAdd, friendlyName, type BrowserKey } from "../vendor/kit/index.ts";
import { M, MACHINE, CARTS, MACHINES, SOURCE, FROM, machinePages, machineFrom, pagesBy } from "./engine.ts";
import type { Msg, Kept, Row, Resolve } from "./rule.ts";
import { book, keptValue, listed, proveSome } from "./history.ts";
import { byAddress } from "./versions.ts";
import { pretend } from "./standin.ts";

// `built`: the cartridges it's built from or sees (its own `use` and `see` lines); `seeing`: it sees other
// programs as they stand, itself or through what it's built from; `whole`: the block its last page landed in
export type Cart = { id: string; title: string; parent: string | null; code: string; by: string; who: string; height: number; pending: boolean; you: boolean; bytes: number; pages: number; broken: string | null; shared: boolean; seeing: boolean; built: { alias: string; id: string; title: string; see: boolean }[]; whole?: number; builtin?: boolean };
export type Score = { cart: string; by: string; who: string; score: number; frames: number; height: number; pending: boolean; you: boolean };
// Where a newcomer's free start comes from, in order: 512's own pool, then the one every app shares.
// (Anyone can leave invites in either. Under Doorway it's Doorway that welcomes its key, from the shared one.)
export const FREE_STARTS = ["laft.welcome", "csd.welcome"];
// What one record takes to write: 0.25 today, and from the height the network's rules change
// what the node asks (0.001 unless its operator set it otherwise).
const need = async (n: { rules?: () => Promise<{ newRules: boolean; minFeeTx: bigint } | null> }): Promise<bigint> => {
  const r = await n.rules?.().catch(() => null);
  return r?.newRules ? r.minFeeTx : 25_000_000n;
};
export const AWAY_BLOCK = 5000;             // away from the network, a "block" is this long on the clock (ms)
const AWAY_FROM = Date.UTC(2026, 10, 1);    // and they're counted from here

const get = (k: string) => { try { return localStorage.getItem(k); } catch { return null; } };
const set = (k: string, v: string | null) => { try { v === null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch {} };
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));
const within = <T>(p: Promise<T>, ms: number) => Promise.race([p, new Promise<never>((_, no) => setTimeout(() => no(new Error("timed out")), ms))]);
// What answers a cartridge's `use x="…"`: the machine's rule over the cartridges on the network, as they
// stand at the last look (carts() renews it).
export let uses: Resolve = () => null;
// does it run at all, is it a shared program, and what is it built from? (`from`: the cartridge's id, or "draft")
type Probe = { broken: string | null; shared: boolean; seeing: boolean; built: Cart["built"] };
const probed = new Map<string, Probe>();
export function probe(code: string, from = "draft"): Probe {
  const k = from + "|" + code; let p = probed.get(k);
  if (!p) {
    try { const m = M.boot(code, "check", { use: uses, from, hold: true }); p = { broken: null, shared: m.shared, seeing: m.sees.length > 0, built: m.uses.map(u => ({ alias: u.alias, id: String(u.key), title: u.title, see: u.see })) }; }
    catch (e) { p = { broken: (e as Error).message, shared: false, seeing: false, built: [] }; }
    if (probed.size > 600) probed.clear(); probed.set(k, p);
  }
  return p;
}
export const brokenOf = (code: string, from = "draft") => probe(code, from).broken;
// power a cartridge on, with whatever it's built from
export const bootCart = (c: { code: string; id: string }, seed: string, o: Parameters<typeof M.boot>[2] = {}) => M.boot(c.code, seed, { ...o, use: uses, from: c.id });

export async function open(nodeParam?: string | null) {
  const net = connect({ node: nodeParam ?? undefined });
  let online = false, me: BrowserKey | null = null, tip = 0, tipAt = 0;
  const key = async () => me ??= await writingKey("laft");
  // A page opened from a folder on a computer (the player, as a file) reads and plays, and keeps no key:
  // every file opened that way shares one store in the browser, so a key kept there would be any other
  // file's to take.
  const loose = typeof location !== "undefined" && location.protocol === "file:";
  if (!pretend) try { tip = (await within(net.api.tip(), 6000)).height; tipAt = Date.now(); online = true; } catch {}
  const LOCAL = "laft.local";
  const awayBlock = () => Math.floor((Date.now() - AWAY_FROM) / AWAY_BLOCK);
  const kept0 = (): (Row & { topic: string })[] => { try { return (JSON.parse(get(LOCAL) ?? "[]") as (Row & { topic: string })[]).filter(r => r.height <= awayBlock() + 2); } catch { return []; } };
  const local = (): (Row & { topic: string })[] => [...(pretend?.rows(awayBlock()) ?? []), ...kept0()];
  const mine = async () => loose ? "" : online ? (await key().catch(() => null))?.address.toLowerCase() ?? "" : "you";
  const whoOf = (by: string) => by === "you" ? "you" : friendlyName(by);
  // ---- a free start: once per key, counted in this browser; a second only if the first never arrived ----
  const freeStarts = (k: BrowserKey) => ({ taken: +(get(`laft.freestart.${k.address}`) ?? 0), arrived: get(`laft.freestart.arrived.${k.address}`) === "1" });
  async function takeFreeStart(k: BrowserKey): Promise<boolean> {
    if (k.doorway) return false;
    for (const pool of FREE_STARTS) {
      const open = await openInvites(net as any, pool).catch(() => [] as { code: string }[]);
      for (const o of open.sort(() => Math.random() - 0.5)) {
        try { await claimInvite(net as any, o.code, k.address); set(`laft.freestart.${k.address}`, String(freeStarts(k).taken + 1)); return true; } catch { /* someone took it a moment ago: the next one */ }
      }
    }
    return false;
  }
  // When someone starts to write (the place a program is written is opened, or a program asks to send):
  // a key that has never held anything takes its free start then, so that by the time there's something
  // to send it's on its way or has landed. Never for only reading: what's left for newcomers is for
  // those who write. Looked into once a visit; sending looks again for itself if there was none.
  async function welcomeNew() {
    const k = await key();
    if (k.doorway || !k.kept || freeStarts(k).taken) return;
    if ((await net.api.utxos(k.address, true).catch(() => [1])).length) return;
    await takeFreeStart(k);
  }
  let welcomed: Promise<void> | null = null;
  const welcome = () => { if (online && !loose) welcomed ??= welcomeNew().catch(() => {}); };
  // the newest block: asked for again every quarter of a minute (away from the network, the clock's)
  async function tipNow(): Promise<number> {
    if (!online) return awayBlock();
    if (Date.now() - tipAt > 15000) { tipAt = Date.now(); try { tip = (await within(net.api.tip(), 6000)).height; } catch {} }
    return tip;
  }

  async function rows(topic: string, whole = false): Promise<Row[]> {
    if (!online) return local().filter(r => r.topic === topic).sort((a, b) => a.height - b.height || (a.id < b.id ? -1 : 1));
    const m = await mine();
    // the whole topic, from its first record (kept in this browser as it settles), or just its newest
    let got: { id: string; text: string; height: number; time: number; author?: string; pending?: boolean }[];
    if (whole) { const b = book(net as any, topic); await b.top(await tipNow()); if (!b.complete()) await b.back(0); got = b.rows(); }
    else got = await net.read(topic, { limit: 500, check: true });
    return got.map(r => ({ id: r.id.toLowerCase(), text: r.text, by: String(r.author ?? m).toLowerCase(), height: r.pending ? Number.MAX_SAFE_INTEGER : r.height, time: r.time, pending: !!r.pending }))
      .sort((a, b) => a.height - b.height || (a.id < b.id ? -1 : 1));
  }
  async function carts(): Promise<Cart[]> {
    const rs = await rows(CARTS, true).catch(() => [] as Row[]), me = await mine();
    const recs = M.cartsOf(rs); uses = M.usesOf(recs); probed.clear();
    return recs.map(c => ({ ...c, who: whoOf(c.by), you: c.by === me, bytes: M.byteLen(c.code), ...probe(c.code, c.id) }));
  }
  // One program by its address, and what it's built from, without proving every other program on the
  // network: how the player opens one. The topic is listed as the node gives it; the records this
  // program needs are found by what they say (a program's later pages name its first; its code names
  // what it's built from); only those are proven; and then they're put together exactly as every
  // program is, from proven records alone. What a program is built from isn't known until it's read,
  // and a record taken at its word can turn out not to prove, so it goes round until nothing more is
  // needed. It comes out as the same program the whole list would give.
  async function cartAt(address: string): Promise<Cart | null> {
    if (!online || pretend) return byAddress((await carts()).filter(c => !c.broken), address);
    const all = (await listed(net as any, CARTS)).filter(r => !r.pending), now = await tipNow(), me = await mine();
    const headOf = (t: string) => /^5c1\+\|(0x[0-9a-f]{64})\|/.exec(t)?.[1] ?? null, by = new Map<string, string | null>();
    const row = (r: { id: string; text: string; height: number; time: number }) => ({ id: r.id, text: r.text, by: by.get(r.id) ?? "?", height: r.height, time: r.time, pending: false });
    let wanted = new Set<string>();
    for (let round = 0; round < 20; round++) {
      // as it looks so far: what's proven as it is, and the rest taken at its word (what didn't prove, left out)
      const loose = M.cartsOf(all.filter(r => by.get(r.id) !== null).map(row)), res = M.usesOf(loose), at = byAddress(loose, address);
      if (!at) return null;
      wanted = new Set([at.id]);
      for (const id of wanted) {
        const c = loose.find(x => x.id === id); if (!c) continue;
        let named: string[];
        try { named = M.boot(c.code, "check", { use: res, from: c.id, hold: true }).uses.map(u => String(u.key)); }
        catch { named = [...c.code.matchAll(/(?:^|[\s;}])(?:use|see)\s+\w+\s*=\s*"([^"]*)"/g)].map(m => String(res(m[1], c.id)?.key ?? "")).filter(Boolean); }
        for (const n of named) wanted.add(n);
      }
      const need = all.filter(r => !by.has(r.id) && wanted.has(headOf(r.text) ?? r.id));
      if (!need.length) break;
      for (const [id, a] of await proveSome(net as any, CARTS, need, now)) by.set(id, a);
    }
    const recs = M.cartsOf(all.filter(r => by.get(r.id) && wanted.has(headOf(r.text) ?? r.id)).map(row)); uses = M.usesOf(recs); probed.clear();
    const c = byAddress(recs, address);
    return c ? { ...c, who: whoOf(c.by), you: c.by === me, bytes: M.byteLen(c.code), ...probe(c.code, c.id) } as Cart : null;
  }
  // every message a shared program has been sent since it began, in the order every machine runs them,
  // and how many of yours are still on their way
  async function messages(c: { id: string; height: number }): Promise<{ msgs: Msg[]; landing: number }> {
    return M.messagesOf(await rows(M.msgTopic(c.id), true), c.height);
  }

  // the dice for a run: a block's hash (the newest), or the clock's away from the network
  async function seedNow(): Promise<{ block: number; seed: string }> {
    if (!online) { const b = Math.floor(Date.now() / 120000); return { block: b, seed: `offline|${b}` }; }
    try { tip = (await within(net.api.tip(), 6000)).height; } catch {}
    const s = await seedOf(tip); return s ? { block: tip, seed: s } : { block: 0, seed: "512" };
  }
  const hashes = new Map<number, string>();
  async function seedOf(h: number): Promise<string | null> {
    if (!online) return `offline|${h}`;
    if (hashes.has(h)) return hashes.get(h)!;
    try { const j = await within(fetch(`${net.node}/block/height/${h}`).then(r => r.ok ? r.json() : null), 8000); if (!j?.hash) return null; const s = String(j.hash).toLowerCase(); hashes.set(h, s); return s; } catch { return null; }
  }

  // every cartridge's scores, each one played again; the best of each player, highest first
  async function scores(byId: Map<string, Cart>): Promise<Map<string, Score[]>> {
    const rs = await rows(M.SCORES).catch(() => [] as Row[]), me = await mine(), best = new Map<string, Score>();
    for (const r of rs) {
      const h = M.readScoreHead(r.text); if (!h) continue;
      const cart = byId.get(h.cart); if (!cart || cart.broken) continue;
      const k = `${h.cart}|${r.by}`, had = best.get(k); if (had && had.score >= h.score) continue;
      const claim = M.scoreClaim(rs, r, online); if (!claim) continue;
      const seed = await seedOf(claim.seedBlock); if (!seed) continue;
      if (!M.scoreHolds(cart.code, seed, claim, uses)) continue;                             // it has to come out exactly so
      best.set(k, { cart: h.cart, by: r.by, who: whoOf(r.by), score: h.score, frames: h.frames, height: r.height, pending: r.pending, you: r.by === me });
    }
    const out = new Map<string, Score[]>();
    for (const s of best.values()) { const l = out.get(s.cart) ?? []; l.push(s); out.set(s.cart, l); }
    for (const l of out.values()) l.sort((a, b) => b.score - a.score || a.height - b.height);
    return out;
  }

  // ---- writing: one record, then the rest of its pages pointing back at it ----
  async function write(topic: string, p: { first: string; rest: string[]; more: (id: string, i: number) => string }, say: (s: string, done?: boolean) => void, what: string): Promise<string | null> {
    if (loose && !pretend) { say("Opened from a folder, this reads and plays. To send, open it from a web address or through Doorway."); return null; }
    if (!online) {
      const all = kept0();
      const id = `local-${Date.now().toString(36)}-${Math.floor(Math.random() * 1e6).toString(36)}`, height = awayBlock() + 1, time = Math.floor(Date.now() / 1000);
      all.push({ id, topic, text: p.first, by: "you", height, time, pending: false });
      p.rest.forEach((_, i) => all.push({ id: `${id}-${i + 1}`, topic, text: p.more(id, i + 1), by: "you", height, time, pending: false }));
      set(LOCAL, JSON.stringify(all));
      say(pretend ? `Done. In this stand-in it's kept in this browser only.` : `Kept in this browser. Open this site through Doorway to put ${what} on the network.`, true);
      return id;
    }
    // Nobody sees an error meant for a programmer. When a write can't go through, this works out why:
    // the last one is still settling (wait, then by itself); a first-timer with nothing yet (a free
    // start, then by itself); used up (say so; under Doorway its window comes forward to add more, and
    // then by itself); the network didn't answer (say so, and that nothing more was spent).
    const k = await key(); let headId = "", sent = 0, started = false;
    const total = 1 + p.rest.length, What = what[0].toUpperCase() + what.slice(1);
    const sum = (us: { value: bigint | number | string }[]) => us.reduce((t, u) => t + BigInt(u.value), 0n);
    const wallet = async () => { try { const [now, all] = await Promise.all([net.api.utxos(k.address), net.api.utxos(k.address, true)]); return { now: sum(now), settling: sum(all) > sum(now) }; } catch { return null; } };
    const waitFor = async (line: string, ms: number) => { say(line); for (const end = Date.now() + ms; Date.now() < end; await sleep(6000)) { const w = await wallet(); if (w && w.now >= await need(net as any)) return true; } return false; };
    for (let tries = 0; sent < total; tries++) {
      try {
        say(total > 1 ? `Writing ${what}: page ${sent + 1} of ${total}…` : `Writing ${what}…`);
        const id = await net.write(k.signer(net as any), topic, sent === 0 ? p.first : p.more(headId, sent));
        if (sent === 0) headId = id.toLowerCase();
        sent++; set(`laft.freestart.arrived.${k.address}`, "1"); if (sent < total) await sleep(1500);
      } catch (e: any) {
        const m = String(e?.message ?? e), left = total - sent, posts = left === 1 ? "one post" : `${left} posts`;
        const part = sent ? ` ${sent} of ${total} pages are written; publishing again carries on from the start.` : "";
        if (/Declined/.test(m)) { say(sent ? `Stopped.${part}` : ""); return null; }
        const out = /not.enough|NOT_ENOUGH/i.test(m), busy = /already spent|in mempool|conflict|missing utxo|prevout/i.test(m);
        if ((!out && !busy) || tries > total * 4 + 60) { say("The network didn't answer. Nothing more was spent."); return null; }
        const w = await wallet(), f = freeStarts(k), line = "Getting your free start ready. The first time takes a minute or two, then this goes through by itself.";
        // something is still on its way: the last thing written (what's left comes back with it), or a newcomer's free start
        if (busy || w?.settling) {
          const first = !k.doorway && !sent && f.taken > 0 && !f.arrived;
          if (await waitFor(first ? line : total > 1 ? `Page ${sent + 1} of ${total} goes in a moment: the last one is still settling.` : `The last thing you wrote is still settling. ${What} goes through right after.`, 6 * 60_000)) continue;
          say(first ? "Your free start is still on its way. Try again in a minute." : "That's taking a while to settle. Try again in a few minutes."); return null;
        }
        if (k.doorway) {
          // Doorway's window comes forward with its way to add more (it may have opened it already)
          if (!/Topping up in Doorway/.test(m)) doorwayAdd();
          if (await waitFor(`Your Doorway key has run out: this needs ${posts}. Add more in Doorway's window and it goes through by itself.`, 15 * 60_000)) continue;
          say(`Nothing was added, so ${what} wasn't written.`); return null;
        }
        // a newcomer on the web: their free start (or a second, if the first never came), then by itself
        if (!started && (f.taken === 0 || (f.taken === 1 && !f.arrived))) {
          started = true;
          if (f.taken === 1 && await waitFor(line, 3 * 60_000)) continue;       // one taken when they started to write, still on its way
          say(line);
          if (await takeFreeStart(k)) { if (await waitFor(line, 3 * 60_000)) continue; say("Your free start is still on its way. Try again in a minute."); return null; }
          if (f.taken === 0) { say("There are no free starts left just now. People leave them for newcomers now and then, so come back a little later. Or open this site through Doorway, where you can add what you need yourself."); return null; }
        }
        say(`You've used up what you had: this needs ${posts}. The free start is once per person. Open this site through Doorway, where you can add more.`); return null;
      }
    }
    if (sent < total) return null;
    say(`Done: ${what} lands in the next block (about two minutes), and stays for as long as the network runs.`, true);
    return headId;
  }
  const publish = (c: { title: string; parent: string | null; code: string }, say: (s: string, done?: boolean) => void) => write(CARTS, M.cartPages(c), say, "the cartridge");
  const saveScore = (s: { cart: string; seedBlock: number; frames: number; score: number; inputs: number[] }, say: (s: string, done?: boolean) => void) => write(M.SCORES, M.scorePages(s), say, "your score");
  const sendMsg = (cart: string, vals: (number | string)[], say: (s: string, done?: boolean) => void) => write(M.msgTopic(cart), { first: M.msgText(vals), rest: [], more: () => "" }, say, "your message");
  // ---- the machine itself, as records: is it in the network's memory, and putting it there ----
  const machineRows = async () => (await rows(MACHINES, true)).map(r => ({ id: r.id, text: r.text, by: r.by, height: r.height, pending: r.pending }));
  const machine = {
    hash: MACHINE.hash, from: FROM, pages: machinePages(SOURCE, MACHINE.hash).length,
    // there: a whole copy of it has landed. yours: how many of its pages you've written so far (landed or on their way)
    async state(): Promise<{ there: boolean; yours: number }> {
      if (!online) return { there: false, yours: 0 };
      const rs = await machineRows().catch(() => []);
      return { there: machineFrom(rs.filter(r => !r.pending), MACHINE.hash) !== null, yours: pagesBy(rs, MACHINE.hash, await mine()).size };
    },
    // write it, a page a record, carrying on from whatever you've already written
    async put(say: (s: string, done?: boolean) => void): Promise<boolean> {
      if (!online) { say("Away from the network there's nowhere to put it."); return false; }
      const all = machinePages(SOURCE, MACHINE.hash), have = pagesBy(await machineRows(), MACHINE.hash, await mine()), todo = all.filter((_, i) => !have.has(i));
      if (!todo.length) { say("Every page of it is written.", true); return true; }
      return (await write(MACHINES, { first: todo[0], rest: todo.slice(1), more: (_id, i) => todo[i] }, say, "the machine")) !== null;
    },
  };
  // where each shared program had got to, kept in this browser so it needn't start from its first block again
  const spot = (cart: string) => `laft.world|${online ? net.node : "away"}|${cart}`;
  const kept = { get: (cart: string): Promise<Kept | undefined> => keptValue.get(spot(cart)).catch(() => undefined), set: (cart: string, k: Kept) => keptValue.set(spot(cart), k).catch(() => {}) };

  return { online: () => online, pretend: !!pretend, who: whoOf, carts, scores, seedNow, seedOf, publish, saveScore, tip: tipNow, mine, messages, sendMsg, kept, machine, welcome, cartAt };
}
export type Net = Awaited<ReturnType<typeof open>>;
