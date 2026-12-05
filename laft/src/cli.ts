// Laft from a command line: the door for machines. The same computer the page shows, with no page:
//
//   laft list [words]             every program on the network (with words: the ones that have them)
//   laft library                  the programs most built on: what there is to build with
//   laft read <program>           its code, what it builds on, what builds on it, and the line that brings it into yours
//   laft state <program>          a shared program as it stands for everyone, worked out here
//   laft look <program>           its face, as a person sees it: the page it says in words, as text
//   laft try <file>               check a program you've written and run it here; nothing is posted
//   laft post <file> --title T    put it on the network, for good
//   laft send <program> [values]  send a shared program a message, for good
//   laft key                      the key this machine posts with, and how many posts it can make
//   laft guide                    eight steps, from one line to a program everyone shares
//  laft language                 the language programs are written in, on one page
//
// It reads the same records, finds and checks the same machine by its fingerprint (engine.ts), and has
// the machine work everything out, so it arrives at what every page arrives at: the same programs, the
// same state, the same seals. Nothing here decides what anything means.
// It posts with a key of its own, made on this machine and kept in a file. It never takes a free start:
// those are left for people.
import { mostStoodOn, stoodWords } from "./stoodon.ts";
import { guideText } from "./learn.data.ts";
import { refOf, versions } from "./versions.ts";
import { HOME } from "./keptfile.ts";      // (first: where what's read is kept between runs, set before anything reads)
import { connect, newKey, keySigner, friendlyName } from "../vendor/kit/index.ts";
import { M, MACHINE, CARTS, FROM } from "./engine.ts";
import { book, keptValue } from "./history.ts";
import { outline } from "./read.ts";
import { sealMark } from "./seal.ts";
import { pageText } from "./facetext.ts";
import { LANGUAGE } from "./language.ts";
export { LANGUAGE };
import type { Msg, Resolve, Val, Row, Kept, Machine, Said } from "./rule.ts";
import { readFileSync, writeFileSync, mkdirSync, existsSync, chmodSync } from "node:fs";
import { join, basename } from "node:path";
import { deflateSync } from "node:zlib";

export type Io = { out: (s: string) => void; err: (s: string) => void };
type Cart = { id: string; title: string; parent: string | null; code: string; by: string; who: string; height: number; pages: number; bytes: number; broken: string | null; shared: boolean; seeing: boolean; built: { alias: string; id: string; title: string; see: boolean }[] };
class Stop extends Error {}                 // something to say, and nothing more to do
// What one record takes to write: 0.25 today, and from the height the network's rules change
// what the node asks (0.001 unless its operator set it otherwise).
const need = async (n: { rules?: () => Promise<{ newRules: boolean; minFeeTx: bigint } | null> }): Promise<bigint> => {
  const r = await n.rules?.().catch(() => null);
  return r?.newRules ? r.minFeeTx : 25_000_000n;
};
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));
const short = (id: string) => id.replace(/^0x/, "").slice(0, 12);
const and = (l: string[]) => l.length < 2 ? l.join("") : `${l.slice(0, -1).join(", ")} and ${l[l.length - 1]}`;
const posts = (n: number) => n === 1 ? "one post" : `${n} posts`;

const HELP = `laft: programs that stay for good and that anyone can build on, from a command line.

  laft list [words]             every program on the network (with words: the ones that have them in their title, writer or code)
  laft library                  the programs most built on: what there is to build with
  laft read <program>           its code, what it builds on, what builds on it, and the line that brings it into yours
  laft state <program>          a shared program as it stands for everyone, worked out here
  laft look <program>           its face, as a person sees it: the page it says in words, as text
  laft try <file>               check a program you've written and run it here; nothing is posted
  laft post <file> --title T    put it on the network, for good (--remix <program>: as a remix of that one;
                                --newer <program>: as the newer version of one of your own, under its title)
  laft send <program> [values]  send a shared program a message, for good
  laft key                      the key this machine posts with, and how many posts it can make

  laft guide                    eight steps, from one line to a program everyone shares
  laft language                 the language programs are written in, on one page

A <program> is its title, or the start of its id (eight letters or more).
  --json      the answer as JSON
  --node URL  the node to ask (otherwise the network's public one)
With look and try, to do what a person at its page would:
  --field "Label=text"  what's typed in one of its fields (once for each field)
  --press "Label"       the button pressed
  --send-it             (look only) send what it then asks to send: one post, for good
With try:
  --frames N          how many frames to draw (a game: 30; otherwise 1)
  --send 1,2,HELLO    a message for it, as if someone had sent it (once for each message)
  --blocks N          how many blocks to let pass
  --screen            its screen as text: a letter for each dot
  --png FILE          its screen as a picture`;

export async function main(argv: string[], io: Io = { out: s => { process.stdout.write(s + "\n"); }, err: s => { process.stderr.write(s + "\n"); } }): Promise<number> {
  try { return await run(argv, io); }
  catch (e) { io.err(e instanceof Stop ? e.message : `laft stopped: ${(e as Error).message}`); return 1; }
}

async function run(argv: string[], io: Io): Promise<number> {
  const FLAGS = new Set(["json", "screen", "help", "send-it"]), pos: string[] = [], opt: Record<string, string[]> = {};
  for (let i = 0; i < argv.length; i++) { const a = argv[i]; if (/^--[a-z]/.test(a)) { const k = a.slice(2); (opt[k] ??= []).push(FLAGS.has(k) ? "1" : argv[++i] ?? ""); } else pos.push(a); }
  const what = pos[0], json = !!opt.json, one = (k: string) => opt[k]?.[opt[k].length - 1];
  if (!what || opt.help || what === "help") { io.out(`${HELP}\n\nThe machine: ${MACHINE.hash.slice(0, 12)}…, ${FROM === "network" ? "taken from the network's memory" : "carried with this script"}, checked against its fingerprint before it ran.`); return 0; }
  if (what === "language") { io.out(LANGUAGE); return 0; }
  if (what === "guide") { io.out(guideText()); return 0; }
  if (!["list", "library", "read", "state", "look", "try", "post", "send", "key"].includes(what)) throw new Stop(`There's no "${what}". Ask for laft help.`);

  // ---- the network ----
  const net = connect({ node: one("node") });
  let tip = -1, uses: Resolve = () => null;
  const within = <T,>(p: Promise<T>, ms: number) => Promise.race([p, new Promise<never>((_, no) => setTimeout(() => no(new Error("timed out")), ms))]);
  const reach = async () => { if (tip < 0) { try { tip = (await within(net.api.tip(), 8000)).height; } catch { throw new Stop("The network didn't answer."); } } return tip; };
  // every record of a topic that has landed, each with its writer proven, in the order every machine reads them
  const rows = async (topic: string): Promise<Row[]> => {
    const b = book(net as any, topic); await b.top(await reach()); if (!b.complete()) await b.back(0);
    return b.rows().filter(r => !r.pending).map(r => ({ id: r.id.toLowerCase(), text: r.text, by: String(r.author ?? "").toLowerCase(), height: r.height, time: r.time, pending: false })).sort((a, b) => a.height - b.height || (a.id < b.id ? -1 : 1));
  };
  const probe = (code: string, from: string) => {
    try { const m = M.boot(code, "check", { use: uses, from, hold: true }); return { broken: null, shared: m.shared, seeing: m.sees.length > 0, built: m.uses.map(u => ({ alias: u.alias, id: String(u.key), title: u.title, see: u.see })) }; }
    catch (e) { return { broken: (e as Error).message, shared: false, seeing: false, built: [] as Cart["built"] }; }
  };
  let all: Cart[] | null = null;
  // every cartridge there is, oldest first (the ones that don't run are left out)
  const carts = async (): Promise<Cart[]> => {
    if (all) return all;
    const recs = M.cartsOf(await rows(CARTS)); uses = M.usesOf(recs);
    return all = recs.map(c => ({ id: c.id, title: c.title, parent: c.parent, code: c.code, by: c.by, who: friendlyName(c.by), height: c.height, pages: c.pages, bytes: M.byteLen(c.code), ...probe(c.code, c.id) })).filter(c => !c.broken);
  };
  const byId = (id: string | null) => all?.find(c => c.id === id) ?? null;
  const messages = async (id: string, birth: number) => M.messagesOf(await rows(M.msgTopic(id)), birth).msgs;
  // which program is meant: a title, or the start of an id
  const pick = (cs: Cart[], ref: string | undefined): Cart => {
    if (!ref) throw new Stop("Which program? Give its title, or the start of its id.");
    const low = ref.trim().toLowerCase(), named = cs.filter(c => c.title.toLowerCase() === low);
    if (named.length) return versions(cs).newest(named[0]);          // (of several with one title: the first on the network, as its writer's newest version)
    const hex = refOf(low);                                          // (its address, laft:82bce85f85b7, or the start of its id)
    if (/^[0-9a-f]{8,64}$/.test(hex)) { const hit = cs.filter(c => c.id.replace(/^0x/, "").startsWith(hex)); if (hit.length) return hit[0]; }
    const close = cs.filter(c => c.title.toLowerCase().includes(low));
    if (close.length === 1) return close[0];
    if (close.length) throw new Stop(`Several programs have "${ref}" in their title: ${and(close.slice(0, 8).map(c => `${c.title} (${short(c.id)})`))}. Say which, by its id.`);
    throw new Stop(`There's no program called "${ref}" on the network.`);
  };
  const kind = (c: { shared: boolean; seeing: boolean }) => c.shared ? "shared" : c.seeing ? "screen" : "";
  const name = (id: string) => { const c = byId(id); return c ? `${c.title} (${short(c.id)})` : short(id); };
  // what a program offers whoever builds on it: the line, and what the line brings
  const offer = (c: Cart) => {
    const o = outline(c.code, c.built, id => byId(id)?.built ?? null), a = [...c.title.toLowerCase()].find(ch => /[a-z]/.test(ch) && !"fmbt".includes(ch)) ?? "a";
    return { line: `${c.shared ? "see" : "use"} ${a}="${short(c.id)}"`, alias: a, functions: o.fns.map(f => `${f.name}(${f.args.join(",")})`), holds: o.held, takesMessages: o.fns.some(f => f.name === "m") };
  };
  const pub = (c: Cart) => ({ id: c.id, title: c.title, by: c.by, who: c.who, block: c.height, bytes: c.bytes, records: c.pages, shared: c.shared, remixOf: c.parent, builtFrom: c.built.filter(b => !b.see).map(b => b.id), sees: c.built.filter(b => b.see).map(b => b.id), code: c.code });

  // ---- a shared program, worked out: its own messages and those of everything it sees, to the newest block ----
  const spot = (id: string) => `laft.world|${net.node}|${id}`;
  async function standing(c: Cart) {
    const w = M.openWorld({ code: c.code, id: c.id, by: c.by, birth: c.height, use: uses, viewer: !c.shared }), box = new Map<string, Msg[]>(), of = (id: string) => box.get(id) ?? [];
    let most = await reach();
    for (const x of [...(c.shared ? [{ id: c.id, birth: c.height }] : []), ...w.sees]) { const ms = await messages(x.id, x.birth); box.set(x.id, ms); if (ms.length) most = Math.max(most, ms[ms.length - 1].height); }
    // (carried on from where an earlier run had got to, if that's still a true beginning of its history)
    w.resume(await keptValue.get(spot(c.id)).catch(() => undefined) as Kept | undefined, of);
    for (let said = Date.now(); !w.advance(of, most, performance.now() + 200, most);) if (Date.now() - said > 2500) { said = Date.now(); io.err(`Working it out: block ${w.at} of ${most}…`); }
    await keptValue.set(spot(c.id), w.keep()).catch(() => {});
    // (and the names of the people a face might speak of: whoever wrote it, and everyone who has sent it, or what it sees, a message)
    const names: Record<string, string> = {}, add = (by: string) => { names[String(M.whoNum(by))] = friendlyName(by); }; add(c.by); for (const ms of box.values()) for (const x of ms) add(x.by);
    return { w, block: most, messages: of(c.id).length, names };
  }
  // what a person at its page would have typed and pressed: --field "Label=text" (once each), --press "Label"
  const hand = () => ({ fields: Object.fromEntries((opt.field ?? []).map(f => { const i = f.indexOf("="); return i < 0 ? [f, ""] : [f.slice(0, i), f.slice(i + 1)]; })), press: one("press") ?? "" });
  const asking = (asks: { to: string | null; vals: Val[] } | null, self: string) => asks ? `It asks to send ${asks.to ? name(asks.to) : self} a message: ${show(asks.vals as Val)}` : "";

  // ---- this machine's key ----
  const keyFile = join(HOME, "key");
  const key = () => {
    if (!existsSync(keyFile)) { mkdirSync(HOME, { recursive: true }); writeFileSync(keyFile, newKey() + "\n", { mode: 0o600 }); try { chmodSync(keyFile, 0o600); } catch {} }
    const k = readFileSync(keyFile, "utf8").trim(); if (!/^(0x)?[0-9a-f]{64}$/i.test(k)) throw new Stop(`The key in ${keyFile} isn't one.`);
    return keySigner(net as any, k as any);
  };
  const canPost = async (address: string) => { try { return Number((await net.api.utxos(address as any)).reduce((t: bigint, u: { value: bigint | number | string }) => t + BigInt(u.value), 0n) / await need(net as any)); } catch { throw new Stop("The network didn't answer."); } };
  // write records one after another: the first, then the rest pointing back at it. A page that has to
  // wait for the one before it to settle waits, and goes by itself.
  async function write(topic: string, p: { first: string; rest: string[]; more: (id: string, i: number) => string }, what: string): Promise<string> {
    const k = key(), total = 1 + p.rest.length, have = await canPost(k.address);
    if (have < total) throw new Stop(`This key can make ${have === 0 ? "no posts" : posts(have)} and ${what} takes ${posts(total)}. Nothing was posted.\nIt needs a little of the network's unit at ${k.address}: a quarter of one for each post.`);
    let head = "";
    for (let sent = 0, tries = 0; sent < total; tries++) {
      try {
        const id = await net.write(k, topic, sent === 0 ? p.first : p.more(head, sent));
        if (sent === 0) head = id.toLowerCase();
        sent++; if (sent < total) { io.err(`Posted ${sent} of ${total}…`); await sleep(1500); }
      } catch (e) {
        const m = String((e as Error)?.message ?? e), part = sent ? ` ${sent} of ${total} records were posted; posting again starts over.` : " Nothing was posted.";
        if (!/not.enough|NOT_ENOUGH|already spent|in mempool|conflict|missing utxo|prevout/i.test(m) || tries > total * 4 + 60) throw new Stop(`The network didn't take it.${part}`);
        if (sent === 0 && /not.enough|NOT_ENOUGH/i.test(m) && await canPost(k.address) < 1) throw new Stop(`This key has nothing to post with.${part}`);
        io.err(`Waiting for the last one to settle…`); await sleep(6000);
      }
    }
    return head;
  }

  // ---- a program's screen, for whoever can't look at it ----
  const grid = (s: Uint8Array) => {
    const n = new Array(16).fill(0); for (const v of s) n[v]++;
    const back = n.indexOf(Math.max(...n)), lines: string[] = [];
    for (let y = 0; y < M.H; y++) { let l = ""; for (let x = 0; x < M.W; x++) { const v = s[y * M.W + x]; l += v === back ? "." : v.toString(16); } lines.push(l); }
    return `(${M.W} dots by ${M.H}: a letter for each dot's colour, 0 to f. The commonest colour, ${back.toString(16)}, is shown as a dot.)\n${lines.join("\n")}`;
  };
  const png = (s: Uint8Array, k = 4) => {
    const crcT = Array.from({ length: 256 }, (_, n) => { let c = n; for (let i = 0; i < 8; i++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
    const crc = (b: Buffer) => { let c = 0xffffffff; for (const x of b) c = crcT[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
    const chunk = (type: string, data: Buffer) => { const len = Buffer.alloc(4); len.writeUInt32BE(data.length); const body = Buffer.concat([Buffer.from(type, "ascii"), data]), sum = Buffer.alloc(4); sum.writeUInt32BE(crc(body)); return Buffer.concat([len, body, sum]); };
    const w = M.W * k, h = M.H * k, head = Buffer.alloc(13); head.writeUInt32BE(w, 0); head.writeUInt32BE(h, 4); head[8] = 8; head[9] = 3;
    const raw = Buffer.alloc(h * (w + 1)); for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) raw[y * (w + 1) + 1 + x] = s[Math.floor(y / k) * M.W + Math.floor(x / k)];
    const pal = Buffer.from(M.PALETTE.flatMap(c => [parseInt(c.slice(1, 3), 16), parseInt(c.slice(3, 5), 16), parseInt(c.slice(5, 7), 16)]));
    return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", head), chunk("PLTE", pal), chunk("IDAT", deflateSync(raw)), chunk("IEND", Buffer.alloc(0))]);
  };
  // a value, for reading: a long list is its length and how it starts
  const show = (v: Val, deep = 0): string => typeof v === "string" ? JSON.stringify(v) : typeof v === "number" ? String(v) : v.length > 24 || deep > 1 ? `[${v.length} values: ${v.slice(0, 12).map(x => show(x, deep + 2)).join(",")}…]` : `[${v.map(x => show(x, deep + 1)).join(",")}]`;
  const holds = (vars: Record<string, Val>) => Object.keys(vars).length ? Object.entries(vars).map(([k, v]) => `  ${k} = ${show(v)}`).join("\n") : "  nothing";

  // ---- list ----
  if (what === "list") {
    const cs = await carts(), want = pos.slice(1).join(" ").toLowerCase(), found = want ? cs.filter(c => c.title.toLowerCase().includes(want) || c.who.toLowerCase().includes(want) || c.code.toLowerCase().includes(want)) : cs;
    if (json) { io.out(JSON.stringify(found.map(pub), null, 1)); return 0; }
    io.out(want ? `${found.length} of ${cs.length} ${found.length === 1 ? "has" : "have"} "${want}" in ${found.length === 1 ? "its" : "their"} title, writer or code.` : cs.length ? `${cs.length} ${cs.length === 1 ? "program" : "programs"} on the network, oldest first.` : "Nothing is on the network yet.");
    const wide = Math.min(24, Math.max(0, ...found.map(c => c.title.length)));
    const ver = versions(cs);
    for (const c of found) {
      const from = c.built.filter(b => !b.see).map(b => b.title), sees = c.built.filter(b => b.see).map(b => b.title), parent = byId(c.parent);
      io.out(`${short(c.id)}  ${c.title.padEnd(wide)}  ${kind(c).padEnd(6)}  ${String(c.bytes).padStart(4)} bytes  by ${c.who}${from.length ? `; built from ${and(from)}` : ""}${sees.length ? `; sees ${and(sees)}` : ""}${ver.old(c) ? "; an older version" : ver.older(c) ? "; a newer version" : parent ? `; a remix of ${parent.title}` : ""}`);
    }
    return 0;
  }

  // ---- read ----
  // ---- library: what's stood on most ----
  if (what === "library") {
    const cs = await carts(), lib = mostStoodOn(cs).slice(0, 100).map(x => ({ ...x, o: offer(x.c) }));
    if (json) { io.out(JSON.stringify(lib.map(x => ({ id: x.c.id, title: x.c.title, by: x.c.by, who: x.c.who, writers: x.writers, programs: x.programs, line: x.o.line, functions: x.o.functions, holds: x.c.shared ? x.o.holds : [] })), null, 1)); return 0; }
    io.out(lib.length ? "The library: the programs most built on, by how many different writers build on them. Nobody keeps it." : "Nothing has been built on yet.");
    for (const x of lib) io.out(`\n${x.c.title}, by ${x.c.who} (${stoodWords(x.writers, x.programs)})\n  ${x.o.line}${(x.c.shared ? x.o.holds : x.o.functions).length ? `\n  ${(x.c.shared ? x.o.holds : x.o.functions).map(v => `${x.o.alias}.${v}`).join("  ")}` : ""}`);
    return 0;
  }
  if (what === "read") {
    const cs = await carts(), c = pick(cs, pos.slice(1).join(" ")), o = offer(c), ver = versions(cs), older = ver.older(c), newest = ver.old(c) ? ver.newest(c) : null;
    const onOld = c.built.map(b => byId(b.id)).filter((x): x is Cart => !!x && ver.old(x));
    const rel = { newerVersionOf: older?.id ?? null, newerVersion: newest?.id ?? null, remixOf: c.parent && byId(c.parent) && !older ? [c.parent] : [], builtFrom: c.built.filter(b => !b.see).map(b => b.id), sees: c.built.filter(b => b.see).map(b => b.id), builtOnBy: cs.filter(u => u.built.some(b => b.id === c.id && !b.see)).map(u => u.id), seenBy: cs.filter(u => u.built.some(b => b.id === c.id && b.see)).map(u => u.id), remixedInto: cs.filter(u => u.parent === c.id && ver.newer(c) !== u).map(u => u.id) };
    if (json) { io.out(JSON.stringify({ ...pub(c), ...rel, line: o.line, functions: o.functions, holds: c.shared ? o.holds : [], takesMessages: o.takesMessages }, null, 1)); return 0; }
    const said: [string, string[]][] = [["A remix of", rel.remixOf], ["Built from", rel.builtFrom], ["Sees", rel.sees], ["Built on by", rel.builtOnBy], ["Seen by", rel.seenBy], ["Remixed into", rel.remixedInto]];
    io.out([c.title, `${c.shared ? "A shared program, by" : c.seeing ? "A screen onto other programs, by" : "By"} ${c.who}, in block ${c.height}. ${c.bytes} bytes${c.pages > 1 ? `, on ${c.pages} records` : ""}.`, `Its id: ${c.id}`,
      ...(older ? [`A newer version of: ${name(older.id)}`] : []), ...(newest ? [`Its writer has posted a newer version: ${name(newest.id)}. This one stays as it is.`] : []),
      ...said.filter(([, ids]) => ids.length).map(([label, ids]) => `${label}: ${and(ids.map(name))}`),
      ...onOld.map(x => `It builds on an older version of ${x.title}: there's a newer one, ${short(ver.newest(x).id)}.`),
      c.shared ? `To build on it as it is for everyone: ${o.line}${o.holds.length ? `\n  then ${and(o.holds.map(v => `${o.alias}.${v}`))} can be read${o.takesMessages ? `, and ${o.alias}.send() asks to send it a message` : ""}.` : ""}`
        : `To build on it: ${o.line}${o.functions.length ? `\n  then ${and(o.functions.map(f => `${o.alias}.${f}`))} ${o.functions.length === 1 ? "is" : "are"} yours.` : ""}`,
      "", c.code].join("\n"));
    return 0;
  }

  // ---- state ----
  if (what === "state") {
    const cs = await carts(), c = pick(cs, pos.slice(1).join(" "));
    if (!c.shared) throw new Stop(c.seeing ? `${c.title} holds nothing of its own: it's a screen onto ${and(c.built.filter(b => b.see).map(b => b.title))}. Ask for one of those.` : `${c.title} isn't a shared program: it holds nothing for everyone. (laft read ${short(c.id)} shows its code.)`);
    const s = await standing(c), seal = s.w.read().seal, vars = s.w.vars();
    if (json) { io.out(JSON.stringify({ id: c.id, title: c.title, block: s.block, messages: s.messages, seal, letters: sealMark(seal).word, stopped: s.w.dead, holds: vars }, null, 1)); return 0; }
    io.out(`${c.title}, as it stands for everyone at block ${s.block}.\nWorked out here from ${s.messages === 1 ? "one message" : `${s.messages} messages`}. Its seal: ${sealMark(seal).word}.${s.w.dead ? `\nIt has stopped for good: ${s.w.dead}` : ""}\nIt holds:\n${holds(vars)}`);
    return 0;
  }

  // ---- look ----
  if (what === "look") {
    const cs = await carts(), c = pick(cs, pos.slice(1).join(" ")), h = hand();
    let view: Machine, block = 0, me = 0;
    try { if (existsSync(keyFile)) me = M.whoNum(key().address); } catch {}
    if (c.shared || c.seeing) {
      // the copy that's looked at, as the page makes it: the world's variables put into it, then one frame of f()
      const s = await standing(c); block = s.block;
      view = M.boot(c.code, `world|${c.id}`, { at: { blk: c.height, who: M.whoNum(c.by) }, use: uses, from: c.id, hold: true }); s.w.show(view); view.start(); s.w.show(view);
      view.at.who = 0; view.at.me = me; view.at.names = s.names;
    } else view = M.boot(c.code, "look", { use: uses, from: c.id });
    view.at.fields = h.fields; view.at.press = h.press;
    const frames = Math.max(1, Number(one("frames") ?? 1) || 1); for (let i = 0; i < frames && !view.fault && !view.ended; i++) view.step(0);
    const asks = view.take(), pngFile = one("png"); if (pngFile) writeFileSync(pngFile, png(view.screen));
    let sent: string | null = null;
    if (opt["send-it"]) {
      if (!asks) throw new Stop(`${c.title} didn't ask to send anything, so nothing was sent.`);
      const to = byId(asks.to ?? c.id), vals = M.msgValues(asks.vals as (number | string)[]);
      if (!to || !offer(to).takesMessages || !vals) throw new Stop(`What ${c.title} asked to send can't be sent, so nothing was.`);
      sent = await write(M.msgTopic(to.id), { first: M.msgText(vals), rest: [], more: () => "" }, "a message");
    }
    if (json) { io.out(JSON.stringify({ id: c.id, title: c.title, block: c.shared || c.seeing ? block : undefined, page: view.page as Said[], picture: view.drawn, fault: view.fault ?? null, asksToSend: asks ? { to: asks.to ?? c.id, values: asks.vals } : null, sent, png: pngFile }, null, 1)); return 0; }
    io.out([c.shared || c.seeing ? `${c.title}, as it stands for everyone at block ${block}.` : `${c.title}, as it starts.`, "",
      ...(view.spoke ? [pageText(view.page, h.fields)] : [view.drawn ? `Its face is a picture, and it says nothing in words.${pngFile ? "" : " (--png FILE saves the picture.)"}` : "It shows nothing."]),
      ...(view.spoke && view.drawn ? ["", `It draws a picture as well.${pngFile ? "" : " (--png FILE saves it.)"}`] : []), ...(pngFile ? [`Its picture is in ${pngFile}.`] : []),
      ...(view.fault ? ["", `It stopped: ${view.fault}`] : []), ...(asks ? ["", asking(asks, "itself")] : []),
      ...(sent ? [`Sent. It changes ${byId(asks!.to ?? c.id)!.title} for everyone when it lands, in the next block (about two minutes).`] : [])].join("\n"));
    return 0;
  }

  // ---- try ----
  if (what === "try") {
    const file = pos[1]; if (!file) throw new Stop("Which file? laft try <file>");
    let code: string; try { code = readFileSync(file, "utf8").trimEnd(); } catch { throw new Stop(`There's no file at ${file}.`); }
    const title = one("title") ?? basename(file).replace(/\.[^.]*$/, "");
    // (what it's built from is on the network; with no network it can still be tried on its own)
    let away = false; try { await carts(); } catch (e) { if (!(e instanceof Stop)) throw e; away = true; }
    const p = probe(code, "draft"), bytes = M.byteLen(code), records = p.broken ? 0 : 1 + M.cartPages({ title, parent: null, code }).rest.length;
    if (p.broken) { if (json) io.out(JSON.stringify({ file, runs: false, fault: p.broken, bytes }, null, 1)); else io.out(`${file} doesn't run: ${p.broken}${away && /\b(use|see)\b/.test(code) ? "\n(The network didn't answer, so nothing it's built from could be had.)" : ""}`); return 1; }
    const sends = (opt.send ?? []).map(s => s === "" ? [] : s.split(",").map(v => /^-?\d+(\.\d+)?$/.test(v) ? Number(v) : v)), bad = sends.findIndex(v => !M.msgValues(v));
    if (bad >= 0) throw new Stop(`Message ${bad + 1} can't be sent: a message is up to ${M.MSG_VALUES} values, each a number or up to ${M.MSG_STRING} letters.`);
    const out: Record<string, unknown> = { file, runs: true, bytes, records, shared: p.shared, builtFrom: p.built.filter(b => !b.see).map(b => b.id), sees: p.built.filter(b => b.see).map(b => b.id) };
    const lines = [`${file} runs. ${bytes} bytes: ${posts(records)} to put it on the network.${records > M.MAX_PAGES ? ` That's too long: the most is ${M.MAX_PAGES}.` : ""}`,
      ...(p.shared ? ["A shared program."] : p.seeing ? ["A screen onto other programs."] : []),
      ...(p.built.some(b => !b.see) ? [`Built from: ${and(p.built.filter(b => !b.see).map(b => name(b.id)))}`] : []), ...(p.built.some(b => b.see) ? [`Sees: ${and(p.built.filter(b => b.see).map(b => name(b.id)))}`] : [])];
    let view: Machine;
    if (p.shared || p.seeing) {
      // as the page tries one out: its own clock and the messages given here, seeing the real programs as they stand
      const viewer = !p.shared, w = M.openWorld({ code, id: "draft", by: "you", birth: 0, use: uses, apart: !viewer, viewer }), box = new Map<string, Msg[]>(), of = (id: string) => box.get(id) ?? [];
      box.set("draft", sends.map((args, i) => ({ id: `try-${String(i).padStart(6, "0")}`, height: i + 1, time: 0, by: "you", args })));
      let most = 0; if (w.sees.length) { most = await reach(); for (const x of w.sees) { const ms = await messages(x.id, x.birth); box.set(x.id, ms); if (ms.length) most = Math.max(most, ms[ms.length - 1].height); } }
      const blocks = Math.max(sends.length, Number(one("blocks") ?? sends.length + 1) || 0);
      view = M.boot(code, "world|draft", { at: { blk: 0, who: M.whoNum("you") }, use: uses, from: "draft", hold: true }); w.show(view); view.start(); view.at.who = 0; view.at.me = M.whoNum("you");
      for (let said = Date.now(); !w.advance(of, viewer ? most : blocks, performance.now() + 200, most);) if (Date.now() - said > 2500) { said = Date.now(); io.err(`Working out what it sees: block ${w.at} of ${most}…`); }
      w.show(view);
      const h = hand(); view.at.fields = h.fields; view.at.press = h.press; view.at.names = { [String(M.whoNum("you"))]: "you" };
      const frames = Math.max(1, Number(one("frames") ?? 1) || 1); for (let i = 0; i < frames && !view.fault; i++) view.step(0);
      const asks = view.take(), vars = viewer ? {} : w.vars();
      Object.assign(out, { blocks: viewer ? undefined : blocks, messages: sends.length, stopped: w.dead, holds: vars, fault: view.fault ?? null, asksToSend: asks ? { to: asks.to, values: asks.vals } : null });
      lines.push(viewer ? `Drawn here over what it sees, as that stands at block ${most}. Nothing was posted.` : `Ran here for ${blocks === 1 ? "one block" : `${blocks} blocks`}, with ${sends.length === 1 ? "one message" : `${sends.length} messages`}. Nothing was posted.`);
      if (w.dead) lines.push(`It stopped for good: ${w.dead}`);
      if (!viewer) lines.push(`It holds:\n${holds(vars)}`);
      if (view.fault) lines.push(`Drawing its screen stopped: ${view.fault}`);
      if (asks) lines.push(asking(asks, "itself"));
    } else {
      view = M.boot(code, "try", { use: uses, from: "draft" });
      const h = hand(); view.at.fields = h.fields; view.at.press = h.press;
      const frames = Math.max(1, Number(one("frames") ?? 30) || 30); let n = 0; for (; n < frames && !view.ended && !view.fault; n++) view.step(0);
      Object.assign(out, { frames: n, ended: view.ended, score: view.score, fault: view.fault ?? null });
      lines.push(`Ran here for ${n === 1 ? "one frame" : `${n} frames`} with no buttons pressed.${view.ended ? ` It ended, with a score of ${view.score}.` : ""} Nothing was posted.`);
      if (view.fault) lines.push(`It stopped: ${view.fault}`);
    }
    if (view.spoke) { out.page = view.page; lines.push(`Its face, in words:\n${pageText(view.page, hand().fields)}`); }
    const pngFile = one("png"); if (pngFile) { writeFileSync(pngFile, png(view.screen)); out.png = pngFile; lines.push(`Its screen is in ${pngFile}.`); }
    if (opt.screen) { if (json) out.screen = grid(view.screen).split("\n").slice(1); else lines.push(grid(view.screen)); }
    io.out(json ? JSON.stringify(out, null, 1) : lines.join("\n"));
    return records > M.MAX_PAGES ? 1 : 0;
  }

  // ---- post ----
  if (what === "post") {
    const file = pos[1]; if (!file) throw new Stop("Which file? laft post <file> --title \"…\"");
    let code: string; try { code = readFileSync(file, "utf8").trimEnd(); } catch { throw new Stop(`There's no file at ${file}.`); }
    const cs = await carts(), old = one("newer") ? pick(cs, one("newer")) : null;
    // a newer version: a remix of one of your own under its own title. The old one stays, and points here.
    if (old && one("remix")) throw new Stop("Either --newer or --remix, not both.");
    if (old && old.by.toLowerCase() !== key().address.toLowerCase()) throw new Stop(`${old.title} (${short(old.id)}) isn't this key's: only its writer can post a newer version of it. To make your own from it: --remix.`);
    if (old && (one("title") ?? "").trim() && M.cleanTitle(one("title")!) !== old.title) throw new Stop(`A newer version keeps its title, "${old.title}". With another title it's a remix: --remix.`);
    if (!old && !(one("title") ?? "").trim()) throw new Stop("A program needs a title: --title \"…\"");
    const title = old ? old.title : M.cleanTitle(one("title")!);
    const parent = old ? old.id : one("remix") ? pick(cs, one("remix")).id : null, p = probe(code, "draft");
    if (p.broken) throw new Stop(`${file} doesn't run, so it wasn't posted: ${p.broken}`);
    const pages = M.cartPages({ title, parent, code }), total = 1 + pages.rest.length;
    if (total > M.MAX_PAGES) throw new Stop(`${file} is too long: it would take ${total} records, and the most is ${M.MAX_PAGES}.`);
    const id = await write(CARTS, pages, "this"), a = [...title.toLowerCase()].find(ch => /[a-z]/.test(ch) && !"fmbt".includes(ch)) ?? "a", line = `${p.shared ? "see" : "use"} ${a}="${short(id)}"`;
    if (json) io.out(JSON.stringify({ id, title, records: total, remixOf: old ? null : parent, newerVersionOf: old?.id ?? null, line }, null, 1));
    else io.out(`Posted. ${title} is ${id}.${old ? `\nIt's the newer version of ${short(old.id)}, which stays as it is and points here. What builds on the old one doesn't move.` : ""}\nIt lands in the next block (about two minutes), and stays for as long as the network runs.\nOnce it has landed, anyone can build on it: ${line}`);
    return 0;
  }

  // ---- send ----
  if (what === "send") {
    const cs = await carts(), c = pick(cs, pos[1]), vals = pos.slice(2).map(v => /^-?\d+(\.\d+)?$/.test(v) ? Number(v) : v), checked = M.msgValues(vals);
    if (!offer(c).takesMessages) throw new Stop(`${c.title} takes no messages: it has no m().`);
    if (!checked) throw new Stop(`That can't be sent: a message is up to ${M.MSG_VALUES} values, each a number or up to ${M.MSG_STRING} letters.`);
    const id = await write(M.msgTopic(c.id), { first: M.msgText(checked), rest: [], more: () => "" }, "a message");
    if (json) io.out(JSON.stringify({ id, to: c.id, values: checked }, null, 1));
    else io.out(`Sent. It changes ${c.title} for everyone when it lands, in the next block (about two minutes).`);
    return 0;
  }

  // ---- key ----
  const k = key(), have = await canPost(k.address);
  if (json) io.out(JSON.stringify({ address: k.address, name: friendlyName(k.address), posts: have, file: keyFile }, null, 1));
  else io.out(`This machine posts as ${friendlyName(k.address)}: ${k.address}\n${have ? `It can make ${posts(have)}.` : "It can't post yet. It needs a little of the network's unit at that address: a quarter of one for each post."}\nThe key is kept in ${keyFile}. Whoever has that file can post as it.`);
  return 0;
}
