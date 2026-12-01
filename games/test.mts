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

// chosen names: an address is shown by a name it owns
{
  const { chosenNames } = await import("./chosen.ts");
  const before = (a: any, b: any) => a.effectiveHeight < b.effectiveHeight || (a.effectiveHeight === b.effectiveHeight && a.claimId < b.claimId);
  const A = "0x" + "a1".repeat(20), B = "0x" + "b2".repeat(20), C = "0x" + "c3".repeat(20);
  const names = [
    { name: "ada", owner: A, claimId: "02", effectiveHeight: 50, locked: false },                       // got in Doorway: owned, pointed nowhere
    { name: "ada2", owner: A, claimId: "01", effectiveHeight: 90, locked: false },                      // a later one of hers
    { name: "bee", owner: B, claimId: "03", effectiveHeight: 10, locked: false, addr: B },              // pointed at its owner
    { name: "notyours", owner: B, claimId: "04", effectiveHeight: 5, locked: false, addr: C },          // B's name pointed at C: not C's name, and not B's either
    { name: "amber-heron", owner: C, claimId: "05", effectiveHeight: 1, locked: false },                // reads like someone's two words
    { name: "gone", owner: C, claimId: "06", effectiveHeight: 2, locked: false, expired: true },
    { name: "soon", owner: C, claimId: "07", effectiveHeight: 3, locked: false, pending: true },
  ];
  const got = chosenNames(names, before);
  ok(got.get(A) === "ada", "a name got in Doorway (owned, pointed nowhere) is the one its owner is shown by, the earliest if there are several");
  ok(got.get(B) === "bee" && !got.has(C), "a name pointed at someone else isn't theirs; lapsed, unfinished and look-alike names aren't shown");
  // choosing: a name pointed at yourself is the one you're shown by, whichever you got first
  const chose = chosenNames([...names.slice(0, 1), { ...names[1], addr: A }], before);
  ok(chose.get(A) === "ada2", "a name its holder has pointed at themselves wins over an earlier one they only hold");
  const two = chosenNames([{ ...names[0], addr: A }, { ...names[1], addr: A }], before);
  ok(two.get(A) === "ada", "of two pointed at their holder, the earlier");
  const sold = chosenNames([names[0], { ...names[1], addr: A, locked: true }], before);
  ok(sold.get(A) === "ada", "one that's up for sale isn't shown, pointed or not");
  const alike = chosenNames([names[0], { name: "amber-heron", owner: A, claimId: "09", effectiveHeight: 1, locked: false, addr: A }], before);
  ok(alike.get(A) === "ada", "and pointing a look-alike of someone's two words at yourself doesn't make it show");
}
if (f) { console.log(`${f} failed`); process.exit(1); }
console.log("all games checks passed");
