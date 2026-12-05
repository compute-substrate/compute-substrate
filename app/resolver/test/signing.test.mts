// Which key signs for a person, and what a write pays, on each side of the height the rules change
// (src/wallet.ts `signerFor`, `priced`, `send`; src/letters.ts `writeAll`), against a node that
// answers as the real one does (compute-substrate, branch pq: /rules, /key, /utxos, /tx/submit).
import { wallet, letters } from "../src/main";
import { bytesToHex, keyCommitment, sha256d, utf8, MIN_FEE_TX, MIN_OUTPUT, NEW_FORM_BYTES, type Hex } from "../../../kit/src/core";

let failures = 0;
const ok = (c: unknown, what: string) => { console.log(`${c ? "ok  " : "FAIL"} ${what}`); if (!c) failures++; };
const NODE = "http://node.test", me = wallet.newKey(), mine = me.address.toLowerCase();
const ours = bytesToHex(keyCommitment(wallet.signingKey(me.secret).publicKey));
const hexOf = (a: number[]) => "0x" + a.map(b => b.toString(16).padStart(2, "0")).join("");

// the node: the rules of the next block, the address's key record, its coins, and what it was sent
const node = { newRules: false, key: null as string | null, waiting: null as string | null, coins: [] as { txid: string; vout: number; value: number }[], sent: [] as any[], paid: [] as number[] };
const fund = (...values: number[]) => { node.coins = values.map((value, i) => ({ txid: "0x" + (0xa0 + i).toString(16).repeat(32), vout: 0, value })); node.sent = []; node.paid = []; };
(globalThis as any).fetch = async (url: string, init?: any) => {
  const p = new URL(String(url)).pathname, json = (o: unknown) => new Response(JSON.stringify(o));
  if (p === "/tip") return json({ height: 200_000 });
  if (p === "/rules") return json({ ok: true, next_height: 200_001, new_rules: node.newRules, switch_on_height: node.newRules ? 200_000 : null,
    min_fee: node.newRules ? { per_tx: 10_000, per_byte: 1 } : { propose: 25_000_000, attest: 5_000_000 }, node_min_fee: node.newRules ? { per_tx: 100_000, per_byte: 10 } : null, min_output: node.newRules ? 10_000 : 0 });
  if (p.startsWith("/key/")) return json({ ok: true, key: node.key && { commitment: node.key, txid: "0x" + "cd".repeat(32), height: 199_000 }, pending: node.waiting && { commitment: node.waiting, txid: "0x" + "ce".repeat(32) } });
  if (p.startsWith("/utxos/")) return json({ utxos: node.coins });
  if (p === "/tx/submit") {
    // a block's worth at once: the coins it spends are gone, and those it pays this address exist
    const tx = JSON.parse(String(init.body)).tx, id = "0x" + (0xf0 + node.sent.length).toString(16).repeat(32);
    const spent = new Set(tx.inputs.map((i: any) => `${hexOf(i.prevout.txid)}:${i.prevout.vout}`));
    const inSum = node.coins.filter(c => spent.has(`${c.txid}:${c.vout}`)).reduce((s, c) => s + c.value, 0);
    node.paid.push(inSum - tx.outputs.reduce((s: number, o: any) => s + o.value, 0));
    node.coins = [...node.coins.filter(c => !spent.has(`${c.txid}:${c.vout}`)), ...tx.outputs.map((o: any, vout: number) => ({ o, vout })).filter((x: any) => hexOf(x.o.script_pubkey) === mine).map((x: any) => ({ txid: id, vout: x.vout, value: x.o.value }))];
    node.sent.push(tx);
    return json({ ok: true, txid: id });
  }
  return new Response("{}", { status: 404 });
};
const record = (text: string, fee: bigint): wallet.Ask => ({ app: { kind: "propose", domain: "csd.talk", uri: text, payloadHash: sha256d(utf8(text)), expiresEpoch: 10_000_000n }, fee, burn: 0n });
const backing = (fee: bigint): wallet.Ask => ({ app: { kind: "attest", proposalId: ("0x" + "ab".repeat(32)) as Hex, score: 1, confidence: 1 }, fee, burn: 0n });
const send = (ask: wallet.Ask, secret: Hex | null = me.secret) => wallet.send(NODE, me.key as Hex, ask, undefined, secret);
const says = async (f: () => Promise<unknown>) => { try { await f(); return ""; } catch (e: any) { return String(e?.message ?? e); } };
const last = () => node.sent[node.sent.length - 1], form = (tx: any) => tx.inputs.map((i: any) => i.script_sig.length).join();

// ── today ───────────────────────────────────────────────────────────────────
fund(100_000_000);
await send(record("today", 25_000_000n));
ok(form(last()) === "99" && node.paid[0] === 25_000_000, "today a record is signed by the key and pays the 0.25 it says");
ok(/fee too low/.test(await says(() => send(record("cheap", 100_000n)))) && node.sent.length === 1, "and one that offers less than today's fixed fee is not signed");
node.key = ours;
await send(record("bound, before the height", 25_000_000n));
ok(form(last()) === "99", "a key record changes nothing before the height: the key still signs");

// ── from the height, an address with no key record ──────────────────────────
node.newRules = true; node.key = null; fund(100_000_000, 100_000_000, 100_000_000, 100_000_000);
await send(record("least", 25_000_000n));
ok(form(last()) === "99" && node.paid[0] === Number(MIN_FEE_TX), "from the height an ask at today's fixed fee pays what the node asks, 0.001, still signed by the key");
await send(record("more", 50_000_000n));
ok(node.paid[1] === 50_000_000, "an ask that offers more pays what it offers");
await send(backing(5_000_000n)); await send(backing(2_000_000n));
ok(node.paid[2] === Number(MIN_FEE_TX) && node.paid[3] === 2_000_000, "an attestation at today's fixed fee pays the least, and one that names its weight pays that");
ok(node.sent.every(tx => tx.outputs.every((o: any) => o.value >= Number(MIN_OUTPUT))), "no output under the smallest coin");

// ── from the height, an address bound to this person's new key ──────────────
node.key = ours; fund(100_000_000);
await send(record("with the new key", 25_000_000n));
const sig = last().inputs[0].script_sig as number[];
ok(sig.length === NEW_FORM_BYTES && sig[0] === 1 && hexOf(sig.slice(1, 33)) === bytesToHex(wallet.signingKey(me.secret).publicKey) && node.paid[0] === Number(MIN_FEE_TX),
  "once its key record is in, the new key signs, for the same 0.001");
ok(/both halves/.test(await says(() => send(record("no secret", 25_000_000n), null))), "a copy of Doorway that holds only the old key says what to restore");
node.key = "0x" + "77".repeat(32);
ok(/another wallet/.test(await says(() => send(record("other", 25_000_000n)))), "an address another wallet bound is not signed for");
node.key = null; node.waiting = ours;
ok(/being registered/.test(await says(() => send(record("early", 25_000_000n)))) && node.sent.length === 1, "while the first key record waits to be mined, nothing else is signed: the old key's writes would be dropped when it lands");
node.waiting = null;

// keeping a site still sets its own price aside, on top of the fee
node.key = null; fund(100_000_000, 100_000_000, 100_000_000);
await send({ app: { kind: "propose", domain: "csd.keep", uri: "ipfs://bafybeih4sszbxx3lao542tqhzwa37uk2clof5vxddvtbpqqp5nyaidsh24", payloadHash: new Uint8Array(32).fill(1), expiresEpoch: 1n }, fee: 25_000_000n, burn: 25_000_000n });
ok(node.paid[0] === Number(MIN_FEE_TX) && last().outputs.some((o: any) => o.value === 50_000_000 && o.script_pubkey.every((b: number) => b === 0)),
  "a site that asks the old way for two years (today's fee and 0.25 set aside) has both years set aside, and pays the node's fee beside them");
await send(wallet.keepAsk("bafybeih4sszbxx3lao542tqhzwa37uk2clof5vxddvtbpqqp5nyaidsh24", 3, 200_000, await wallet.rulesAt(NODE)));
ok(node.paid[1] === Number(MIN_FEE_TX) && last().outputs.some((o: any) => o.value === 75_000_000 && o.script_pubkey.every((b: number) => b === 0)), "Doorway's own keep for three years sets 0.75 aside");
ok(/0\.25 CSD set aside/.test(await says(() => send({ app: { kind: "propose", domain: "csd.keep", uri: "ipfs://bafybeih4sszbxx3lao542tqhzwa37uk2clof5vxddvtbpqqp5nyaidsh24", payloadHash: new Uint8Array(32).fill(1), expiresEpoch: 1n }, fee: 0n, burn: 0n }))), "and a keep that sets nothing aside is not signed: it would keep nothing");

// ── several records at once (a letter) ──────────────────────────────────────
node.key = ours; fund(100_000_000);
const ids = await letters.writeAll(NODE, me.key as Hex, ["one", "two", "three"].map(t => record(t, 25_000_000n)), () => {}, undefined, me.secret);
ok(ids.length === 3 && node.sent.every(tx => tx.inputs[0].script_sig.length === NEW_FORM_BYTES) && node.paid.every(p => p === Number(MIN_FEE_TX)), "three records in a row: each signed by the new key, each at 0.001");
ok(node.sent[0].outputs.filter((o: any) => o.value === Number(MIN_FEE_TX) + 1_000_000).length === 2, "the first sets a coin aside for each of the others: its fee and a little change");
node.newRules = false; node.key = null; fund(100_000_000);
await letters.writeAll(NODE, me.key as Hex, ["one", "two"].map(t => record(t, 25_000_000n)), () => {}, undefined, me.secret);
ok(form(node.sent[0]) === "99" && node.paid.join() === "25000000,25000000" && node.sent[0].outputs.some((o: any) => o.value === 26_000_000), "today the same is what it was: the key, 0.25 each, a coin of 0.26 set aside");

// ── what the window counts with ─────────────────────────────────────────────
// A post is what a record costs under the rules of the next block: 0.25 today, and from the
// height what the node asks.
node.newRules = false;
const today = await wallet.rulesAt(NODE);
node.newRules = true;
const then = await wallet.rulesAt(NODE);
ok(wallet.postPrice(today) === 0.25 && wallet.postPrice(null) === 0.25 && wallet.postPrice(then) === 0.001, "a post costs 0.25 today and 0.001 from the height");
ok(wallet.costOfAsk(record("x", 25_000_000n), today) === 0.25 && wallet.costOfAsk(record("x", 25_000_000n), then) === 0.001 && wallet.costOfAsk(record("x", 0n), then) === 0.001, "an ask at today's fee, or with none named, is one post's worth on either side");
ok(wallet.costOfAsk(record("x", 50_000_000n), then) === 0.5, "one that offers more costs what it offers");
const keepAsk: wallet.Ask = { app: { kind: "propose", domain: "csd.keep", uri: "ipfs://bafybeih4sszbxx3lao542tqhzwa37uk2clof5vxddvtbpqqp5nyaidsh24", payloadHash: new Uint8Array(32).fill(1), expiresEpoch: 1n }, fee: 25_000_000n, burn: 25_000_000n };
ok(/2 more years, 2 posts' worth/.test(wallet.describe(keepAsk, today)) && /2 more years, 501 posts' worth/.test(wallet.describe(keepAsk, then)), "the same ask keeps two years on either side: 2 posts' worth today, 501 from the height, where a year is still 0.25 and a post is 0.001");
ok(!/worth/.test(wallet.describe(record("hello", 25_000_000n), then)) && /Write "hello"/.test(wallet.describe(record("hello", 25_000_000n), then)), "a single post is said without a count, as today");
ok(letters.costOf(3, today) === 0.75 && Math.abs(letters.costOf(3, then) - 0.003) < 1e-12, "three records of a letter: three posts' worth");

console.log(failures ? `${failures} failed` : "all passed");
process.exit(failures ? 1 : 0);
