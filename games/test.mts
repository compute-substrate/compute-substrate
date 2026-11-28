// The shared parts of Fathom: reading a topic's whole history, a page at a time
import { readAll } from "./history.ts";
let f = 0; const ok = (c: unknown, w: string) => { console.log(`${c ? "ok  " : "FAIL"} ${w}`); if (!c) f++; };

// a node with 1,234 records in a topic (several to a block), listing newest first, 500 at a time
const all = Array.from({ length: 1234 }, (_, i) => ({ proposal_id: "0x" + i.toString(16).padStart(64, "0"), uri: `r${i}`, height: 1000 + Math.floor(i / 3), time: i }));
let pages = 0, paging = true;
(globalThis as any).fetch = async (u: string) => {
  pages++;
  const before = paging ? +(new URL(u).searchParams.get("before") ?? Infinity) : Infinity;
  const rows = all.filter(r => r.height < before).sort((a, b) => b.height - a.height || a.proposal_id.localeCompare(b.proposal_id)).slice(0, 500);
  return new Response(JSON.stringify({ proposals: rows }));
};
const net = {
  node: "http://node",
  read: async (_t: string, o: any) => { const r = await (await fetch("http://node/x")).json(); return r.proposals.slice(0, o.limit).map((p: any) => ({ id: p.proposal_id, text: p.uri, height: p.height, time: p.time })); },
  check: async (id: string) => ({ ok: !id.endsWith("7"), author: "0xabc" }),
};
const tip = 1000 + 412 + 100;
const rows = await readAll(net, "t", tip);
const want = all.filter(r => !r.proposal_id.endsWith("7")).length;
ok(rows.length === want && new Set(rows.map(r => r.id)).size === want, `every record, paging back (${rows.length} of ${all.length}; the ones that don't prove are left out)`);
ok(rows.every(r => r.author === "0xabc"), "each with its author proven");
pages = 0;
const again = await readAll(net, "t", tip + 1);
ok(again.length === want && pages <= 2, `the second time, only the newest page (${pages} read)`);
paging = false;
const old = await readAll({ ...net, node: "http://other" }, "t", tip);
ok(old.length > 0 && old.length <= 500, "a node that doesn't page: the newest page, and no loop");
const talk = await readAll(net, "talk", tip, 60);
ok(talk.length <= 60, "just the newest, when that's all that's wanted");
if (f) { console.log(`${f} failed`); process.exit(1); }
console.log("all games checks passed");
