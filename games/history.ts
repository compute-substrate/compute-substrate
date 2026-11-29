// Reading a topic's whole history, not just its newest records, so the world never forgets: who
// brought up which relic a year ago, how many torches someone's logs have made, every cast that
// counts toward a level. A node lists a topic newest first, a page at a time (`?before=<height>`).
//
// Records deep enough under the tip don't change, so they're kept in this browser (with their proven
// authors) and only what's newer is read again. Nothing here is trusted beyond what anyone could check
// again: every author is proven by the node's signature check before a record counts, and a record
// that doesn't prove is left out.
//
// A topic can grow without end, so its history is read as a book that fills in from the newest page
// back: `top` brings it up to the tip (a page or two, once some is kept), `back` reads on toward the
// beginning for as long as it's asked to, and what's been read is kept as it goes, so a visit cut short
// is carried on by the next. Whoever needs everything waits for the beginning (`readAll`); whoever can
// make do with what's there so far, doesn't. What's kept lives in the browser's database (IndexedDB),
// which has room for it; where that can't be had, it's kept for the visit only.
type Net = { node: string; read: (topic: string, o: any) => Promise<any[]>; check: (id: any) => Promise<any> };
export type Row = { id: string; text: string; height: number; time: number; author?: string; pending?: boolean };

// the most a node lists at once (fewer, for trying things out: globalThis.fathomPage)
const page = (): number => (globalThis as any).fathomPage ?? 500;
const SETTLED = 30;    // blocks under the tip a record is taken as settled (kept, not read again)
const SHELF = 2000;    // settled records are kept in shelves of this many blocks, so adding to one doesn't rewrite the rest

// ── what's kept: a few named values in the browser's database ──
type Kept = { get: (k: string) => Promise<any>; under: (prefix: string) => Promise<any[]>; set: (k: string, v: any) => Promise<void>; del: (k: string) => Promise<void> };
let keptP: Promise<Kept> | null = null;
function kept(): Promise<Kept> {
  return keptP ??= new Promise<Kept>(done => {
    const mem = new Map<string, any>(), here: Kept = { get: async k => mem.get(k), under: async p => [...mem].filter(([k]) => k.startsWith(p)).map(([, v]) => v), set: async (k, v) => { mem.set(k, v); }, del: async k => { mem.delete(k); } };
    // (a database that won't open, or doesn't answer: after a few seconds, do without it)
    setTimeout(() => done(here), 3000);
    try {
      const open = indexedDB.open("fathom-kept", 1);
      open.onupgradeneeded = () => { open.result.createObjectStore("kv"); };
      open.onerror = open.onblocked = () => done(here);
      open.onsuccess = () => {
        const db = open.result, run = <T,>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>) => new Promise<T>((ok, no) => { try { const r = f(db.transaction("kv", mode).objectStore("kv")); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); } catch (e) { no(e); } });
        done({
          get: k => run("readonly", s => s.get(k)).catch(() => undefined),
          under: p => run("readonly", s => s.getAll(IDBKeyRange.bound(p, p + "￿"))).catch(() => []),
          set: (k, v) => run("readwrite", s => s.put(v, k)).then(() => {}, () => {}),
          del: k => run("readwrite", s => s.delete(k)).then(() => {}, () => {}),
        });
      };
    } catch { done(here); }
  });
}
// (for whoever else keeps things alongside: the island's own notes of who it has already checked)
export const keptValue = { get: async (k: string) => (await kept()).get(k), set: async (k: string, v: any) => (await kept()).set(k, v) };

async function older(net: Net, topic: string, before: number): Promise<Row[]> {
  const r = await fetch(`${net.node}/proposals/${encodeURIComponent(topic)}/${page()}?before=${before}`);
  if (!r.ok) throw new Error(`the node answered ${r.status}`);
  const j = await r.json();
  return (j?.proposals ?? []).map((p: any) => ({ id: String(p.proposal_id).toLowerCase(), text: p.uri ?? "", height: Number(p.height), time: Number(p.time) }));
}

// ── a topic's book ──
// What's kept is every settled record from `floor` up to `upTo` (blocks), with nothing missing between
// (`floor` 0: back to the beginning; -1: nothing kept yet). Above `upTo` is what's newest, read again each time.
export type Book = {
  rows: () => Row[];                                    // everything in hand, newest first
  top: (tip: number) => Promise<void>;                  // up to date at the top
  back: (to?: number, pages?: number) => Promise<void>; // on toward the beginning: until `to` is covered (0: all of it), or for so many pages
  complete: () => boolean;                              // all the way back to the beginning?
  reaches: (height: number) => boolean;                 // is everything from that block up in hand?
  floor: () => number;
};
const books = new Map<string, Book>();
// (a new visit, for tests: what was in hand is forgotten, what was kept isn't)
export const newVisit = () => books.clear();
export function book(net: Net, topic: string): Book {
  const name = `hist|${net.node}|${topic}|`, had = books.get(name);
  if (had) return had;
  const settled = new Map<string, Row>(), authors = new Map<string, string>(), bad = new Set<string>();
  let recent: Row[] = [], upTo = -1, floor = -1, opened: Promise<void> | null = null, busy: Promise<void> = Promise.resolve();
  const one = <T,>(f: () => Promise<T>): Promise<T> => { const p = busy.then(f, f); busy = p.then(() => {}, () => {}); return p; };   // one thing at a time
  const shelfOf = (h: number) => Math.floor(h / SHELF);
  const open = () => opened ??= (async () => {
    const k = await kept(), meta = await k.get(name + "meta");
    if (meta && typeof meta.upTo === "number") {
      upTo = meta.upTo; floor = meta.floor ?? 0; for (const id of meta.bad ?? []) bad.add(id);
      for (const shelf of await k.under(name + "shelf|")) for (const r of shelf as Row[]) { settled.set(r.id, r); if (r.author) authors.set(r.id, r.author); }
      return;
    }
    // (what an earlier build kept, all of it in one piece where there's only room for a little: brought over once)
    try {
      const was = `fathom.history.${net.node}.${topic}`, c = JSON.parse(localStorage.getItem(was) ?? "null");
      if (c && Array.isArray(c.rows) && typeof c.upTo === "number" && c.upTo >= 0) {
        upTo = c.upTo; floor = 0; for (const id of c.bad ?? []) bad.add(id);
        for (const r of c.rows as Row[]) { settled.set(r.id, r); if (r.author) authors.set(r.id, r.author); }
        await keep([...new Set([...settled.values()].map(r => shelfOf(r.height)))]);
      }
      localStorage.removeItem(was);
    } catch {}
  })();
  async function keep(shelves: number[]) {
    const k = await kept(), by = new Map<number, Row[]>();
    for (const s of shelves) by.set(s, []);
    for (const r of settled.values()) by.get(shelfOf(r.height))?.push(r);
    for (const [s, rows] of by) await k.set(`${name}shelf|${String(s).padStart(8, "0")}`, rows);
    await k.set(name + "meta", { upTo, floor, bad: [...bad].slice(-2000) });
  }
  // prove whoever wrote each record we haven't already (six at a time), and leave out any that don't
  async function proven(rows: Row[]): Promise<Row[]> {
    const todo = rows.filter(r => !r.pending && !r.author && !authors.has(r.id) && !bad.has(r.id));
    for (let i = 0; i < todo.length; i += 6) {
      const res = await Promise.all(todo.slice(i, i + 6).map(async r => ({ r, k: await net.check(r.id).catch(() => null) })));
      for (const { r, k } of res) { if (k?.ok) authors.set(r.id, String(k.author).toLowerCase()); else if (k) bad.add(r.id); }
    }
    return rows.map(r => r.pending ? r : { ...r, author: r.author ?? authors.get(r.id) }).filter(r => r.pending || (r.author && !bad.has(r.id)));
  }
  // Pages, newest first, of everything under block `from`, handed over one at a time (with the lowest
  // block they cover whole) until `each` says stop, or the beginning is reached (then true). A page can
  // end part-way through a block, so that block is left out and comes again, whole, with the next page.
  async function pages(from: number, each: (rows: Row[], low: number) => Promise<boolean>): Promise<boolean> {
    for (let before = from; ;) {
      const rows = await older(net, topic, before);
      // (a node too old to list anything but the newest page: what it gave the first time is all there is to be had from it)
      if (rows.some(r => r.height >= before)) { await each([], 0); return true; }
      if (rows.length < page()) { await each(rows, 0); return true; }
      const low = Math.min(...rows.map(r => r.height)), whole = rows.filter(r => r.height > low);
      // (a block with a page or more of this topic in it: a node can't list the rest of it. What there is of it is taken, and it's stepped past)
      if (!whole.length) { if (await each(rows, low)) return false; before = low; continue; }
      if (await each(whole, low + 1)) return false;
      before = low + 1;
    }
  }
  const top = (tip: number) => one(async () => {
    await open();
    const first: Row[] = (await net.read(topic, { limit: page(), check: false })).map((r: any) => ({ ...r, id: String(r.id).toLowerCase() }));
    const got = new Map<string, Row>(); for (const r of first) got.set(r.id, r);
    const listed = first.filter(r => !r.pending), edge = tip - SETTLED;
    let covered = listed.length < page() ? 0 : Math.min(...listed.map(r => r.height)) + 1;   // everything from this block up is in `got`
    // read on down until it meets what's kept (or, with nothing kept yet, until it's past what's still unsettled)
    const need = upTo >= 0 ? upTo + 1 : Math.max(0, edge + 1);
    if (covered > need) await pages(covered, async (rows, lo) => { for (const r of rows) got.set(r.id, r); covered = lo; return lo <= need; });
    const rows = (await proven([...got.values()])).filter(r => r.pending || r.height >= covered);
    // what's now settled goes on the shelves; the rest stays as "recent", and is read again next time
    const touched = new Set<number>();
    if (upTo < 0) floor = covered;
    for (const r of rows) if (!r.pending && r.height <= edge && !settled.has(r.id)) { settled.set(r.id, r); touched.add(shelfOf(r.height)); }
    if (edge > upTo) upTo = edge;
    if (upTo >= 0) await keep([...touched]);
    recent = rows.filter(r => r.pending || !settled.has(r.id));
  });
  const back = (to = 0, max = Infinity) => one(async () => {
    await open();
    if (floor <= Math.max(0, to) || upTo < 0) return;
    let n = 0;
    await pages(floor, async (rows, lo) => {
      const touched = new Set<number>();
      for (const r of await proven(rows)) if (!settled.has(r.id)) { settled.set(r.id, r); touched.add(shelfOf(r.height)); }
      floor = lo; await keep([...touched]);
      return floor <= Math.max(0, to) || ++n >= max;
    });
  });
  const b: Book = {
    rows: () => [...recent, ...[...settled.values()].filter(r => !bad.has(r.id))].sort((x, y) => (y.pending ? 1e12 : y.height) - (x.pending ? 1e12 : x.height)),
    top, back, complete: () => floor === 0, reaches: h => floor >= 0 && floor <= Math.max(0, h), floor: () => floor,
  };
  books.set(name, b);
  return b;
}

// Everything ever written to a topic (and anything this browser just wrote, still on its way), each
// with its author proven. `newest` > 0 reads only that many of the newest (for talk, say).
export async function readAll(net: Net, topic: string, tip: number, newest = 0): Promise<Row[]> {
  if (newest > 0) {
    const first: Row[] = (await net.read(topic, { limit: newest, check: false })).map((r: any) => ({ ...r, id: String(r.id).toLowerCase() }));
    const out: Row[] = [];
    for (let i = 0; i < first.length; i += 6) {
      const res = await Promise.all(first.slice(i, i + 6).map(async r => r.pending || r.author ? r : { ...r, author: await net.check(r.id).then((k: any) => k?.ok ? String(k.author).toLowerCase() : undefined, () => undefined) }));
      out.push(...res.filter(r => r.pending || r.author));
    }
    return out.sort((a, b) => (b.pending ? 1e12 : b.height) - (a.pending ? 1e12 : a.height));
  }
  const b = book(net, topic);
  await b.top(tip); await b.back(0);
  return b.rows();
}
