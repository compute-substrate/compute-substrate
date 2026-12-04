// The kit's own layer, against a stand-in node: writing builds a correctly signed transaction from
// the key's coins, reading lists newest first, and records that don't prove are left out.
import { connect, keySigner, newKey, signerOf, deserializeTx, hexToBytes, txid, MIN_FEE_PROPOSE, type Hex } from "../src/index";

let failures = 0;
const ok = (c: unknown, what: string) => { console.log(`${c ? "ok  " : "FAIL"} ${what}`); if (!c) failures++; };

let submitted: any = null, landed = false;
const key = newKey();
const fakeFetch = (async (u: string, init?: any) => {
  const url = new URL(String(u));
  const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
  if (url.pathname === "/tip") return json({ height: 145000 });
  if (url.pathname.startsWith("/utxos/")) return json({ utxos: [{ txid: "0x" + "11".repeat(32), vout: 0, value: "100000000" }] });
  if (url.pathname.startsWith("/proposals/")) return json({ proposals: [
    { proposal_id: "0x" + "aa".repeat(32), height: 10, time: 1, domain: "guestbook.example", payload_hash: "0x00", uri: "older" },
    { proposal_id: "0x" + "bb".repeat(32), height: 20, time: 2, domain: "guestbook.example", payload_hash: "0x00", uri: "newer" },
    ...(landed ? [{ proposal_id: "0x" + "cc".repeat(32), height: 30, time: 3, domain: "guestbook.example", payload_hash: "0x00", uri: "hello" }] : []) ] });
  if (url.pathname === "/tx/submit") { submitted = JSON.parse(init.body).tx; return json({ ok: true, txid: "0x" + "cc".repeat(32) }); }
  return json({ ok: false }, 404);
}) as unknown as typeof fetch;

const net = connect({ node: "http://stand-in", fetch: fakeFetch });
const unchecked = await net.read("guestbook.example", { check: false });
ok(unchecked.length === 2 && unchecked[0].text === "newer", "reads a topic, newest first");
const checked = await net.read("guestbook.example");
ok(checked.length === 0, "records the node can't prove are left out of a checked read");
const me = keySigner(net, key);
ok(/^0x[0-9a-f]{40}$/.test(me.address), "a key signer has an address");
ok((await net.balance(me.address)) === 1, "reads a balance in whole CSD");
const id = await net.write(me, "guestbook.example", "hello");
ok(id === "0x" + "cc".repeat(32), "write returns the node's txid");
ok(submitted?.app?.Propose?.domain === "guestbook.example" && submitted.app.Propose.uri === "hello", "the transaction carries the record");
const fee = submitted && BigInt(submitted.outputs.reduce((s: number, o: any) => s - Number(o.value), 100000000));
ok(fee === MIN_FEE_PROPOSE, "it pays the network's fee for a proposal, and the rest comes back as change");
// what was just written shows at once, as on its way, until it's in a block
const after = await net.read("guestbook.example", { check: false });
ok(after[0].text === "hello" && after[0].pending && after[0].id === id && after.length === 3, "a record just written is read first, as pending");
landed = true;
const later = await net.read("guestbook.example", { check: false });
ok(later.filter(e => e.id === id).length === 1 && !later.find(e => e.id === id)!.pending, "once it's in a block it's read once, from the block");
let threw = false;
try { await net.write(me, "guestbook.example", "x".repeat(600)); } catch { threw = true; }
ok(threw, "text over 512 bytes is refused before anything is sent");

// A key record's fixed bytes, against the values the node's own code gives (compute-substrate,
// branch pq, tests/pq_key_record_vectors.rs) for two public keys.
{
  const { keyCommitment, newAddress, keyRecord, serializeTx, bytesToHex, KEY_TOPIC, KEY_TEXT } = await import("../src/core");
  const hex = (b: Uint8Array) => bytesToHex(b).slice(2);
  const a = hexToBytes("0x202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c");
  const b = hexToBytes("0xffffffffffffffffffffffffffffffff508b3b1cfe5ac21509c0801f4d4534ff");
  ok(hex(keyCommitment(a)) === "1dff318c4115043acd991f5f299e0883fcecc829c526ba24ce55ae8682dffeda" && hex(keyCommitment(b)) === "8cc84561f9078bb42a629f83b012650ae650a4d71783228c0be3dd24abf99a16", "a key record's commitment is the node's");
  ok(newAddress(a) === "0x03fc4f4d486941c2f49ad355e968e44df4f3083e" && newAddress(b) === "0xf697d1e335061babe39170795bec04016c98a75d", "and a new key's address");
  const rec = keyRecord(a, 10_000_000n);
  ok(KEY_TOPIC === "csd.key" && KEY_TEXT === "slh-dsa-sha2-128s" && rec.kind === "propose" && rec.domain === KEY_TOPIC && rec.uri === KEY_TEXT, "the record's topic and text");
  // the record's 84 bytes are the tail of a transaction that carries it
  const bytes = hex(serializeTx({ version: 1, inputs: [], outputs: [], locktime: 0, app: rec }));
  ok(bytes.endsWith("0100000007000000000000006373642e6b65791dff318c4115043acd991f5f299e0883fcecc829c526ba24ce55ae8682dffeda1100000000000000736c682d6473612d736861322d313238738096980000000000"), "and its 84 bytes");
  let refusedShort = false;
  try { keyCommitment(a.slice(1)); } catch { refusedShort = true; }
  ok(refusedShort, "a key of another length is refused");
}
console.log(failures ? `\n${failures} failed` : "\nall passed"); process.exit(failures ? 1 : 0);
