// The network's side of shared programs, against a pretend network (mockkit.ts): publishing one,
// reading every message it was sent however many pages that takes, sending one, and noticing when
// history has moved. Run by test/net.mjs, which puts the pretend network in the kit's place.
import { chain, mine, put, fromNetwork } from "./mockkit.ts";
import { M, MACHINE, FROM, SOURCE, CARTS, MACHINES, machinePages, machineFrom } from "../src/engine.ts";
import { open } from "../src/net.ts";
import { runShared } from "../src/live.ts";
import { openWorld } from "../src/world.ts";            // (the source, to check the machine's file against)
import { msgTopic, msgText } from "../src/records.ts";
import { readFileSync } from "node:fs";

let fails = 0; const ok = (c: boolean, m: string) => { if (!c) { fails++; console.log("FAIL", m); } };
// (nothing in a test needs to wait as long as the page does)
const realTimeout = setTimeout; (globalThis as any).setTimeout = (f: () => void, ms = 0, ...a: unknown[]) => realTimeout(f, Math.min(ms, 4), ...(a as []));
const sleep = (ms: number) => new Promise(r => realTimeout(r, ms));
// (the newest block is asked for at most every quarter of a minute: the test's clock jumps instead of waiting)
const realNow = Date.now.bind(Date); let skew = 0; Date.now = () => realNow() + skew; const later = () => { skew += 20000; };
const quiet = () => {};
const A = "0x" + "a1".repeat(20), B = "0x" + "b2".repeat(20);

// ---- the machine: found, checked, and the very one the source makes ----
ok(FROM === (fromNetwork ? "network" : "page") && SOURCE.length === MACHINE.size && M.sha256hex(SOURCE) === MACHINE.hash, `the machine came from ${FROM}, and is the one expected`);
ok(CARTS === "laft.programs." + MACHINE.hash, "cartridges are kept under the machine's own name");
{ // what the checked machine does is what the source does: every launch cartridge, the same buttons, every dot
  const { readdirSync } = await import("node:fs"); const { boot: bootSrc } = await import("../src/machine.ts"); let same = true, frames = 0;
  for (const f of readdirSync(new URL("../carts/", import.meta.url)).filter(f => f.endsWith(".laft"))) { const c = readFileSync(new URL("../carts/" + f, import.meta.url), "utf8").trim(), a = M.boot(c, "x"), b = bootSrc(c, "x"); for (let i = 0; i < 200 && same; i++) { const btn = (i % 47 < 6 ? 16 : 0) | (i % 90 < 30 ? 1 : 2); a.step(btn); b.step(btn); frames++; same = a.score === b.score && a.fault === b.fault && a.screen.every((v, k) => v === b.screen[k]); } }
  ok(same, `the machine's file and its source agree, over ${frames} frames`);
}
{ // as records: there and back, and a copy with a wrong page spoils nothing
  const pages = machinePages(SOURCE, MACHINE.hash), X = "0x" + "c3".repeat(20), Y = "0x" + "d4".repeat(20);
  ok(pages.every(p => p.length <= 512) && pages[0].startsWith(`5k1|${MACHINE.hash}|${pages.length}|`), `the machine is ${pages.length} records`);
  const rec = (text: string, by: string, i: number) => ({ id: "0x" + String(i).padStart(64, "0"), text, by, height: 10 + (i % 7) });
  const goodRows = pages.map((t, i) => rec(t, X, 1000 + i)), bad = pages.map((t, i) => rec(i === 5 ? t.slice(0, -3) + "zzz" : t, Y, i));
  ok(machineFrom([...bad, ...goodRows], MACHINE.hash) === SOURCE && machineFrom(bad, MACHINE.hash) === null && machineFrom(goodRows.slice(1), MACHINE.hash) === null && machineFrom(goodRows.filter((_, i) => i !== 9), MACHINE.hash) === null, "put back together only when every page is there and the whole matches its fingerprint");
  ok(machineFrom([...goodRows.slice(0, 20), ...bad.slice(20)], MACHINE.hash) === null, "one writer's pages don't fill in for another's");
}
const net = await open(null);
ok(net.online(), "on the (pretend) network");
{ // putting it into the network's memory: a page a record, carrying on from what's already written
  const before = await net.machine.state(); ok(before.there === fromNetwork && before.yours === 0, "is it in the network's memory? " + before.there);
  const pages = machinePages(SOURCE, MACHINE.hash); put(MACHINES, pages[0], chain.me); put(MACHINES, pages[3], chain.me); mine(); later();
  const pool = chain.pool.length; ok(await net.machine.put(quiet), "written");
  ok(chain.pool.length === pool + pages.length - 2, `only the pages still missing were written: ${chain.pool.length - pool} of ${pages.length}`);
  mine(); later(); const after = await net.machine.state(); ok(after.there && after.yours === pages.length, "and now it's there, whole");
  const again = chain.pool.length; await net.machine.put(quiet); ok(chain.pool.length === again, "writing it again writes nothing");
}
(globalThis as any).fiveTwelvePage = 5;                 // from here on, a node that lists five at a time, so reading takes pages
const code = readFileSync(new URL("../carts/garden.laft", import.meta.url), "utf8").trim();
const id = await net.publish({ title: "Garden", parent: null, code }, quiet);
ok(!!id, "published");
{ const c = (await net.carts())[0]; ok(!!c && c.pending && c.shared, "while it's landing it's there, as pending"); }
mine(); later();
const cart = (await net.carts()).find(c => c.id === id)!;
ok(!!cart && !cart.pending && cart.shared && cart.pages === 2 && cart.code === code && cart.height === chain.height && cart.you, "landed: two pages, put back together, shared");

// other people send it things: 23 messages over several blocks, some sharing a block, and some that aren't messages at all
const topic = msgTopic(id!);
ok((await net.messages(cart)).msgs.length === 0, "nothing sent yet");
for (let i = 0; i < 23; i++) { put(topic, msgText([i % 32, (i * 7) % 32]), i % 3 ? A : B); if (i % 4 === 3) mine(i % 8 === 7 ? 9 : 1); }
put(topic, "5m1|[1e9]", A); put(topic, "hello", B); put("laft.m.somethingelse", msgText([1, 1]), A);
mine(40); later();
const got = await net.messages(cart);
ok(got.msgs.length === 23 && got.landing === 0, `every message, across pages: ${got.msgs.length}`);
ok(got.msgs.every((m, i) => i === 0 || got.msgs[i - 1].height < m.height || (got.msgs[i - 1].height === m.height && got.msgs[i - 1].id < m.id)), "in order: by block, then by record id");
ok(got.msgs.every(m => (m.by === A || m.by === B) && m.time === m.height * 120 && m.height > cart.height), "each with who sent it, and its block's time");

// worked out by the page's own runner: the same as worked out directly
async function settle(l: ReturnType<typeof runShared>) { for (let i = 0; i < 400; i++) { l.frame(0); const s = l.status; if (s.loaded && s.behind === 0 && s.tip === chain.height) return; await sleep(5); } }
const direct = (msgs: typeof got.msgs, tip: number) => { const w = openWorld({ code, id: id!, by: chain.me, birth: cart.height }); w.advance(msgs, tip); return w.read().seal; };
const live = runShared(cart, net);
await settle(live);
ok(live.status.seal === direct(got.msgs, chain.height) && live.status.messages === 23 && !live.trying, "the runner arrives at the same seal");

// pressing A asks; sending writes one record; it counts once it's in a block
live.frame(16); live.frame(0);
ok(JSON.stringify(live.ask) === "[16,16]", "f() asked to send: " + JSON.stringify(live.ask));
const before = chain.pool.length; ok(await live.send(quiet), "sent"); ok(chain.pool.length === before + 1 && chain.pool[chain.pool.length - 1].text === "5m1|[16,16]" && live.ask === null, "one record, as asked");
await live.look(); ok(live.status.landing === 1 && live.status.messages === 23, "on its way: not yet part of the world");
mine(); later(); await live.look(); await settle(live);
const now = await net.messages(cart);
ok(live.status.messages === 24 && live.status.landing === 0 && live.status.seal === direct(now.msgs, chain.height) && now.msgs[23].by === chain.me, "landed: everyone's world has it");

// history moves under it (the last message turns up a block later): it's noticed, and worked out again
const sealWas = live.status.seal;
mine(2); const moved = chain.recs.filter(r => r.text === "5m1|[16,16]").pop()!; moved.height += 2; moved.time = moved.height * 120;
later(); await live.look(); await settle(live);
const after = await net.messages(cart);
ok(after.msgs[23].height === moved.height && live.status.seal === direct(after.msgs, chain.height) && live.status.seal !== direct(now.msgs, chain.height), "a moved message is noticed and the world worked out again");
void sealWas;

// a second visit takes up from what was kept, and comes to the same seal
mine(60); later(); await live.look(); await settle(live); live.frame(0); await sleep(30);
const again = runShared(cart, net); await settle(again);
ok(again.status.from > cart.height && again.status.seal === live.status.seal, `a later visit starts from what was kept (block ${again.status.from - cart.height}) and agrees`);
live.stop(); again.stop();

// ---- a cartridge built from another: published, found by the start of its id, and run ----
{ const big = readFileSync(new URL("../carts/parts/big.laft", import.meta.url), "utf8").trim();
  const partId = await net.publish({ title: "Big", parent: null, code: big }, quiet); mine(); later();
  const line = `use d="${partId!.slice(2, 14)}"`, tally = `${line}\nn=0\nm(){n+=1}\nf(){cls(2)d.big(n,8,48,6,10)\nif(btnp(4))send()}`;
  const tooSoon = await net.publish({ title: "Too soon", parent: null, code: `use q="${"0".repeat(12)}"\nf(){}` }, quiet);
  const tallyId = await net.publish({ title: "Tally", parent: null, code: tally }, quiet); mine(); later();
  const cs = await net.carts(), t = cs.find(c => c.id === tallyId)!, part = cs.find(c => c.id === partId)!;
  ok(!!t && !t.broken && t.shared && t.built.length === 1 && t.built[0].id === partId && t.built[0].title === "Big" && !part.shared && part.built.length === 0, "a cartridge built from another runs, and says what it's built from: " + t?.broken);
  ok(/no older cartridge/.test(cs.find(c => c.id === tooSoon)!.broken ?? ""), "one that names nothing older doesn't run");
  put(msgTopic(tallyId!), msgText([]), A); put(msgTopic(tallyId!), msgText([]), B); mine(); later();
  const l = runShared(t, net); await settle(l);
  const n = l.view!.g[l.view!.names.indexOf("n")]; ok(n === 2 && !l.fault && l.view!.screen.some(v => v === 10), "and as a shared program it comes out the same, drawn with the other's function: " + n + " " + l.fault);
  l.stop();
  // ---- another screen for it: a cartridge that sees Tally as it stands, and can ask to send to it ----
  const remoteId = await net.publish({ title: "Remote", parent: null, code: `see y="${tallyId!.slice(2, 14)}"\nf(){cls(1)text(y.n,4,4,7)if(btnp(4))y.send()}` }, quiet);
  const notesId = await net.publish({ title: "Witness", parent: null, code: `see y="${tallyId!.slice(2, 14)}"\ns=0 k=0\nm(){s=y.n k+=1}` }, quiet); mine(); later();
  const cs2 = await net.carts(), remote = cs2.find(c => c.id === remoteId)!, witness = cs2.find(c => c.id === notesId)!;
  ok(!remote.broken && remote.seeing && !remote.shared && remote.built[0].see && remote.built[0].title === "Tally" && witness.shared && witness.seeing, "a cartridge that sees another: " + remote.broken);
  const r = runShared(remote, net); await settle(r);
  ok(r.viewer && !r.trying && r.view!.g[r.view!.names.indexOf("y.n")] === 2 && r.status.seal === "", "it shows the other as it stands: " + r.view!.g[r.view!.names.indexOf("y.n")]);
  r.frame(16); r.frame(0); ok(JSON.stringify(r.ask) === "[]" && r.askTo === "Tally", "pressing A asks to send to the other program: " + r.askTo);
  const before = chain.pool.length; ok(await r.send(quiet) && chain.pool.length === before + 1 && chain.pool[chain.pool.length - 1].domain === msgTopic(tallyId!), "and the message goes to that program's own topic");
  // the one that keeps what it saw: its message lands in the same block as Tally's third, so it still sees two
  put(msgTopic(notesId!), msgText([]), A); mine(); later(); await r.look(); await settle(r);
  ok(r.view!.g[r.view!.names.indexOf("y.n")] === 3, "everyone's Tally has it, and the other screen shows it");
  const wl = runShared(witness, net); await settle(wl); const seen1 = wl.view!.g[wl.view!.names.indexOf("s")];
  put(msgTopic(notesId!), msgText([]), B); mine(); later(); await wl.look(); await settle(wl);
  ok(seen1 === 2 && wl.view!.g[wl.view!.names.indexOf("s")] === 3 && wl.view!.g[wl.view!.names.indexOf("k")] === 2 && wl.status.seal !== "", "a shared program that sees another: a block behind, and the same for everyone: " + seen1 + " then " + wl.view!.g[wl.view!.names.indexOf("s")]);
  r.stop(); wl.stop();
}
// ---- writing with nothing: a newcomer gets a free start, and the message goes through by itself ----
{ const said: string[] = [], say = (t: string) => { if (t) said.push(t); }; const storeWas = (globalThis as any).localStorage;
  const mem = new Map<string, string>(); (globalThis as any).localStorage = { getItem: (k: string) => mem.get(k) ?? null, setItem: (k: string, v: string) => { mem.set(k, v); }, removeItem: (k: string) => { mem.delete(k); } };
  const newcomer = "0x" + "9e".repeat(20), was = chain.me; chain.me = newcomer;
  chain.invites.set("csd.welcome", [{ code: "a", posts: 4 }, { code: "b", posts: 4 }]);
  const n2 = await open(null);                                  // opening takes nothing: a free start is for someone who writes
  await sleep(40); ok(!chain.coming.get(newcomer) && chain.invites.get("csd.welcome")!.length === 2, "only reading, a new key takes no free start");
  n2.welcome(); n2.welcome(); await sleep(40);                  // they start to write (asked twice in the one visit)
  ok((chain.coming.get(newcomer) ?? 0) === 4 && chain.invites.get("csd.welcome")!.length === 1, "starting to write, it takes one free start, once");
  // it sends before the free start has landed: it waits for it, then goes through by itself
  const sending = n2.sendMsg(id!, [3, 3], say); await sleep(60); ok(said.some(t => /free start/.test(t)) && chain.pool.every(r => r.author !== newcomer), "sending before it lands waits for the free start: " + said[said.length - 1]);
  mine(); ok(!!(await sending) && chain.pool.some(r => r.author === newcomer) && chain.invites.get("csd.welcome")!.length === 1, "and goes through by itself once it has, without taking a second");
  // used up: said in plain words, with no second free start
  chain.have.set(newcomer, 0); said.length = 0; ok((await n2.sendMsg(id!, [1, 1], say)) === null && /used up/.test(said.join(" ")) && chain.invites.get("csd.welcome")!.length === 1, "used up is said plainly, and the free start is once: " + said[said.length - 1]);
  // nobody has left any: said so
  const late = "0x" + "8d".repeat(20); chain.me = late; chain.invites.set("csd.welcome", []); mem.clear(); const n3 = await open(null); said.length = 0;
  ok((await n3.sendMsg(id!, [1, 1], say)) === null && /no free starts left/.test(said.join(" ")), "no free starts left is said plainly");
  // a program asking to send is someone starting to write, too; only looking at it isn't
  { const asker = "0x" + "7c".repeat(20); chain.me = asker; chain.invites.set("csd.welcome", [{ code: "c", posts: 4 }]); mem.clear();
    const n5 = await open(null), g = runShared(cart, n5); await settle(g); await sleep(30);
    ok(chain.invites.get("csd.welcome")!.length === 1 && !chain.coming.get(asker), "looking at a shared program takes no free start");
    g.frame(16); await sleep(40);
    ok(!!g.ask && chain.invites.get("csd.welcome")!.length === 0 && (chain.coming.get(asker) ?? 0) === 4, "when it asks to send, a newcomer's free start is taken");
    g.stop(); chain.invites.set("csd.welcome", []); chain.me = late; }
  // under Doorway: its window is asked to come forward, and the write goes through once something's added
  chain.doorway = true; chain.have.set(late, 0); const n4 = await open(null); said.length = 0;
  const viaDoorway = n4.sendMsg(id!, [2, 2], say); await sleep(60); ok(/Doorway/.test(said.join(" ")) && chain.added === 0, "under Doorway, which had already opened its own window, it waits: " + said[said.length - 1]);
  chain.have.set(late, 2); ok(!!(await viaDoorway), "and goes through once more is added");
  ok(!said.concat(mem.size ? [] : []).some(t => /CSD|·/.test(t)), "nothing it says mentions the unit");
  chain.doorway = false; chain.me = was; (globalThis as any).localStorage = storeWas; mine(); later();
}
// ---- one program, opened by itself (the player): the same program the whole list gives, with only its own records proven ----
{
  const whole = (await net.carts()).filter(c => !c.pending), tally = whole.find(c => c.title === "Tally")!, big = whole.find(c => c.title === "Big")!;
  // someone else writes a page that claims to be Big's second: it counts for nothing, either way of reading
  put(CARTS, `5c1+|${big.id}|1|x=1 `, "0x" + "e5".repeat(20)); mine(); later();
  const all = (await net.carts()).filter(c => !c.pending), same = (a: any, b: any) => !!a && a.id === b.id && a.title === b.title && a.code === b.code && a.by === b.by && a.height === b.height && a.broken === b.broken && a.shared === b.shared && a.seeing === b.seeing && JSON.stringify(a.built) === JSON.stringify(b.built);
  ok(all.length === whole.length && all.find(c => c.id === big.id)!.code === big.code, "(a page by somebody else changes no program)");
  const fresh = await open(null); chain.checked.length = 0;
  const one = await fresh.cartAt("laft:" + tally.id.slice(2, 14));
  const mineOf = (id: string) => { const r = chain.recs.find(r => r.id === id)!, m = /^5c1\+\|(0x[0-9a-f]{64})\|/.exec(r.text); return m ? m[1] : r.id; };
  ok(same(one, all.find(c => c.id === tally.id)), "opened by its address, a program is the one the whole list gives: " + one?.broken);
  ok(chain.checked.length > 0 && chain.checked.every(id => [tally.id, big.id].includes(mineOf(id))) && chain.checked.length < chain.recs.filter(r => r.domain === CARTS).length, `and only its own records and what it's built from were proven (${chain.checked.length} of ${chain.recs.filter(r => r.domain === CARTS).length})`);
  let every = true; for (const c of all) every &&= same(await fresh.cartAt(c.id), c) && same(await fresh.cartAt(c.id.slice(2, 14)), c);
  ok(every, `every program on the network comes out the same that way (${all.length} of them, built on others or not, broken or not)`);
  ok(await fresh.cartAt("laft:" + "f".repeat(12)) === null && await fresh.cartAt("laft:zz") === null, "an address nothing has gives nothing");
  // (it's proven once: a second look asks for nothing again once the records have settled)
  mine(40); later(); const again = await open(null); await again.cartAt(tally.id); chain.checked.length = 0; await again.cartAt(tally.id);
  ok(chain.checked.length === 0, "what has settled is proven once");
  const r = runShared(one!, fresh); await settle(r); ok(!r.fault && r.view!.g[r.view!.names.indexOf("n")] === 3, "and it runs as it stands: " + r.fault + " " + r.view!.g[r.view!.names.indexOf("n")]); r.stop();
  await net.carts();     // (what the rest of these tests build on: the whole list again)
}
// a cartridge that isn't on the network is tried out against nothing
{ const t = runShared({ ...cart, id: "draft", builtin: false }, net); for (let i = 0; i < 20; i++) { t.frame(i === 5 ? 16 : 0); await sleep(5); }
  ok(t.trying && JSON.stringify(t.ask) === "[16,16]", "a draft is tried out here"); const p = chain.pool.length; await t.send(quiet); ok(chain.pool.length === p, "and what it sends goes nowhere"); t.stop(); }
console.log(fails ? `${fails} failures` : "network good");
process.exit(fails ? 1 : 0);
