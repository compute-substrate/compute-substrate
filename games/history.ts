// Reading a topic's whole history, not just its newest records, so the world never forgets: who
// brought up which relic a year ago, how many torches someone's logs have made, every cast that
// counts toward a level. A node lists a topic newest first, a page at a time (`?before=<height>`);
// this pages back until it has everything.
//
// Records deep enough under the tip don't change, so they're kept in this browser (with their proven
// authors) and only what's newer is read again. The first visit reads it all; after that, a page or
// two. Nothing here is trusted beyond what anyone could check again: every author is proven by the
// node's signature check before a record counts, and a record that doesn't prove is left out.
type Net = { node: string; read: (topic: string, o: any) => Promise<any[]>; check: (id: any) => Promise<any> };
export type Row = { id: string; text: string; height: number; time: number; author?: string; pending?: boolean };

const PAGE = 500;      // the most a node lists at once
const SETTLED = 30;    // blocks under the tip a record is taken as settled (kept, not read again)
type Cache = { upTo: number; rows: Row[]; bad: string[] };
const key = (net: Net, topic: string) => `fathom.history.${net.node}.${topic}`;
const load = (net: Net, topic: string): Cache => { try { const c = JSON.parse(localStorage.getItem(key(net, topic)) ?? "null"); if (c && Array.isArray(c.rows)) return c; } catch {} return { upTo: -1, rows: [], bad: [] }; };
const save = (net: Net, topic: string, c: Cache) => { try { localStorage.setItem(key(net, topic), JSON.stringify(c)); } catch { /* full or blocked: read it all again next time */ } };
const memory = new Map<string, Cache>();

async function older(net: Net, topic: string, before: number): Promise<Row[]> {
  const r = await fetch(`${net.node}/proposals/${encodeURIComponent(topic)}/${PAGE}?before=${before}`);
  const j = r.ok ? await r.json() : null;
  return (j?.proposals ?? []).map((p: any) => ({ id: String(p.proposal_id).toLowerCase(), text: p.uri ?? "", height: Number(p.height), time: Number(p.time) }));
}

// Everything ever written to a topic (and anything this browser just wrote, still on its way), each
// with its author proven. `newest` > 0 reads only that many of the newest (for talk, say).
export async function readAll(net: Net, topic: string, tip: number, newest = 0): Promise<Row[]> {
  const c = memory.get(key(net, topic)) ?? load(net, topic);
  const first: Row[] = (await net.read(topic, { limit: newest || PAGE, check: false })).map((r: any) => ({ ...r, id: String(r.id).toLowerCase() }));
  const got = new Map<string, Row>();
  for (const r of first) got.set(r.id, r);
  let complete = newest > 0;
  if (!newest) {
    // page back until we reach what's kept here, or the beginning
    let page = first.filter(r => !r.pending), before = page.length ? Math.min(...page.map(r => r.height)) : 0;
    complete = page.length < PAGE || before <= c.upTo;
    while (!complete) {
      const rows = await older(net, topic, before + 1);
      const fresh = rows.filter(r => !got.has(r.id));
      for (const r of fresh) got.set(r.id, r);
      const low = rows.length ? Math.min(...rows.map(r => r.height)) : before;
      if (rows.length < PAGE || low <= c.upTo) { complete = true; break; }
      // a node that doesn't page (or a block with more than a page in it): step past it, or stop
      if (!fresh.length) { if (low < before) { before = low; continue; } const next = await older(net, topic, before); for (const r of next) got.set(r.id, r); complete = next.length < PAGE; break; }
      before = low;
    }
    for (const r of c.rows) if (!got.has(r.id)) got.set(r.id, r);
  }
  // prove whoever wrote each record we haven't already (six at a time), and leave out any that don't
  const known = new Map(c.rows.map(r => [r.id, r.author]));
  const bad = new Set(c.bad);
  const todo = [...got.values()].filter(r => !r.pending && !r.author && !bad.has(r.id) && !known.get(r.id));
  for (let i = 0; i < todo.length; i += 6) {
    const res = await Promise.all(todo.slice(i, i + 6).map(async r => ({ r, k: await net.check(r.id).catch(() => null) })));
    for (const { r, k } of res) { if (k?.ok) r.author = String(k.author).toLowerCase(); else if (k) bad.add(r.id); }
  }
  const rows = [...got.values()].map(r => ({ ...r, author: r.author ?? known.get(r.id) })).filter(r => r.pending || (r.author && !bad.has(r.id)));
  // keep what's settled, if we really have all of it
  if (!newest && complete) {
    const upTo = tip - SETTLED, keep = rows.filter(r => !r.pending && r.height <= upTo).map(({ pending: _, ...r }) => r);
    const next = { upTo, rows: keep, bad: [...bad].slice(-2000) };
    memory.set(key(net, topic), next); save(net, topic, next);
  }
  return rows.sort((a, b) => (b.pending ? 1e12 : b.height) - (a.pending ? 1e12 : a.height));
}
