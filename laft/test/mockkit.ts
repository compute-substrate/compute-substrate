// A pretend network for tests (test/net.test.ts): the few things net.ts and history.ts ask of the kit
// and of a node, over a chain kept in memory that the test mines by hand.
type Rec = { id: string; domain: string; text: string; height: number; time: number; author: string };
export const chain = { height: 100, recs: [] as Rec[], pool: [] as Rec[], me: "0x" + "11".repeat(20), n: 7,
  // what each address can write with, in posts: what's landed, and what's on its way (it lands with the next block)
  have: new Map<string, number>([["0x" + "11".repeat(20), 1000]]), coming: new Map<string, number>(),
  // open invites, by pool: a code, and the posts it's worth
  invites: new Map<string, { code: string; posts: number }[]>(), doorway: false, added: 0,
  checked: [] as string[] };        // every record whose writer was asked for, in order
const POST = 25_000_000n;
const newId = () => { let s = ""; for (let i = 0; i < 8; i++) { chain.n = (Math.imul(chain.n, 1103515245) + 12345) >>> 0; s += chain.n.toString(16).padStart(8, "0"); } return "0x" + s; };
export function mine(blocks = 1) { for (let i = 0; i < blocks; i++) { chain.height++; for (const r of chain.pool) { r.height = chain.height; r.time = chain.height * 120; chain.recs.push(r); } chain.pool = []; for (const [a, n] of chain.coming) chain.have.set(a, (chain.have.get(a) ?? 0) + n); chain.coming.clear(); } }
// someone else writes a record: it lands with the next block
export function put(domain: string, text: string, author: string) { const id = newId(); chain.pool.push({ id, domain, text, height: 0, time: 0, author }); return id; }
const listed = (domain: string, limit: number, before = Infinity) => chain.recs.filter(r => r.domain === domain && r.height < before).sort((a, b) => b.height - a.height).slice(0, limit);
export function connect() {
  return {
    node: "http://mock",
    api: { tip: async () => ({ height: chain.height }), utxos: async (a: string, all = false) => { const n = (chain.have.get(a) ?? 0) + (all ? chain.coming.get(a) ?? 0 : 0); return n ? [{ value: BigInt(n) * POST }] : []; } },
    read: async (domain: string, o: { limit?: number; check?: boolean } = {}) => [
      ...chain.pool.filter(r => r.domain === domain && r.author === chain.me).map(r => ({ ...r, height: chain.height + 1, time: chain.height * 120, pending: true })),
      ...listed(domain, o.limit ?? 200).map(r => o.check ? { ...r } : { ...r, author: undefined }),
    ],
    check: async (id: string) => { chain.checked.push(id); const r = chain.recs.find(r => r.id === id); return r ? { ok: true, author: r.author } : null; },
    write: async (_signer: unknown, domain: string, text: string) => {
      const n = chain.have.get(chain.me) ?? 0; if (n < 1) throw new Error(chain.doorway ? "Not enough CSD: this needs 0.25 CSD. Topping up in Doorway." : "NOT_ENOUGH_CSD");
      chain.have.set(chain.me, n - 1); return put(domain, text, chain.me);
    },
  };
}
export const writingKey = async () => ({ address: chain.me, slot: "laft", kept: true, doorway: chain.doorway, signer: () => ({}) });
export const doorwayAdd = async () => { chain.added++; return true; };
export const openInvites = async (_net: unknown, pool: string) => (chain.invites.get(pool) ?? []).map(i => ({ code: i.code, csd: i.posts * 0.25 }));
export async function claimInvite(_net: unknown, code: string, to: string) {
  for (const list of chain.invites.values()) { const i = list.findIndex(x => x.code === code); if (i >= 0) { const [inv] = list.splice(i, 1); chain.coming.set(to, (chain.coming.get(to) ?? 0) + inv.posts); return { csd: inv.posts * 0.25, txid: "0x00" }; } }
  throw new Error("that invite is gone");
}
export const friendlyName = (a: string) => "someone-" + a.slice(2, 6);
// (for the command line, which holds a key of its own: here it's the same pretend person)
export const newKey = () => "0x" + "5e".repeat(32);
export const keySigner = (_net: unknown, _key: string) => ({ address: chain.me, send: async () => "0x00" });
export type BrowserKey = Awaited<ReturnType<typeof writingKey>>;
// The machine's own file. Ordinarily the page carries it (machine.js, beside it). With
// MACHINE_FROM_NETWORK set, the page has no copy and someone has written the machine into the pretend
// network instead, by the format engine.ts describes (set down here a second time, on purpose, so the
// two have to agree), after someone else wrote a copy of it with a page that's wrong.
import { readFileSync } from "node:fs";
const current = JSON.parse(readFileSync("machines/current.json", "utf8")), machineFile = readFileSync(`machines/${current.hash}.js`, "utf8");
export const fromNetwork = !!process.env.MACHINE_FROM_NETWORK;
if (fromNetwork) {
  const pieces: string[] = []; let at = 0;
  const lead = (i: number, n: number) => i === 0 ? `5k1|${current.hash}|${n}|` : `5k1+|${current.hash.slice(0, 12)}|${i}|`;
  let n = Math.ceil(machineFile.length / 440);
  for (;;) { pieces.length = 0; at = 0; for (let i = 0; at < machineFile.length; i++) { const room = 512 - lead(i, n).length; pieces.push(lead(i, n) + machineFile.slice(at, at + room)); at += room; } if (pieces.length === n) break; n = pieces.length; }
  const vandal = "0x" + "66".repeat(20), writer = "0x" + "77".repeat(20);
  pieces.forEach((t, i) => put("laft.machines", i === 2 ? t.slice(0, -9) + "tampered!" : t, vandal)); mine();
  pieces.forEach(t => put("laft.machines", t, writer)); mine(3);
}
// the node's own listing, a page at a time, as history.ts asks for it
(globalThis as any).fetch = async (url: string) => {
  if (/machine\.js$/.test(url)) return fromNetwork ? { ok: false, status: 404, text: async () => "" } : { ok: true, status: 200, text: async () => machineFile };
  const m = /\/proposals\/([^/]+)\/(\d+)\?before=(\d+)/.exec(url);
  if (!m) return { ok: false, status: 404, json: async () => null };
  return { ok: true, status: 200, json: async () => ({ proposals: listed(decodeURIComponent(m[1]), Number(m[2]), Number(m[3])).map(r => ({ proposal_id: r.id, uri: r.text, height: r.height, time: r.time })) }) };
};
