// Doorway's own signing code against a real node taken through the height the rules change.
// Run by test/height.sh, which starts the node (a build that lets a test name the height) and
// has it mine to the address made here. Not part of `npm test`: it mines real blocks.
//
//   node .out.mjs newkey                        prints a Doorway key, its secret and its address
//   NODE=.. KEY=.. SECRET=.. H=.. node .out.mjs run
import { wallet, letters } from "../src/main";
import { connect } from "../../../kit/src/index";
import { bytesToHex, deserializeTx, hexToBytes, keyCommitment, sha256d, signerOf, signsFor, utf8, NEW_FORM_BYTES, type Hex } from "../../../kit/src/core";

if (process.argv[2] === "newkey") { console.log(JSON.stringify(wallet.newKey())); process.exit(0); }

const NODE = process.env.NODE!, key = process.env.KEY as Hex, secret = process.env.SECRET as Hex, H = Number(process.env.H);
const me = wallet.readBackup(wallet.backupOf({ key, secret })).address.toLowerCase() as Hex;
const ours = keyCommitment(wallet.signingKey(secret).publicKey), net = connect({ node: NODE }), api = net.api;
let failures = 0;
const ok = (c: unknown, what: string) => { console.log(`${c ? "ok  " : "FAIL"} ${what}`); if (!c) { failures++; console.log("stopping at the first failure"); process.exit(1); } };
const until = async (what: string, secs: number, f: () => Promise<unknown>) => {
  for (const end = Date.now() + secs * 1000; Date.now() < end; await new Promise(r => setTimeout(r, 3000))) { try { if (await f()) return; } catch { /* not yet */ } }
  ok(false, `waited ${secs}s for: ${what}`);
};
const height = async () => (await api.tip()).height;
const record = (text: string, fee = 25_000_000n): wallet.Ask => ({ app: { kind: "propose", domain: "csd.talk", uri: text, payloadHash: sha256d(utf8(text)), expiresEpoch: 10_000_000n }, fee, burn: 0n });
// a record of ours as the network holds it: its transaction, and whom the node names as its author
const mined = async (txid: string) => {
  const got = await api.events("csd.talk", 0, 2000);
  return got?.events.find(e => e.txid.toLowerCase() === txid.toLowerCase()) ?? null;
};

// ── before the height: the key record, signed by the old key ────────────────
await until("the first blocks", 900, async () => (await height()) >= 2);
ok((await height()) < H - 3, `the network is at ${await height()}, well before the height ${H}`);
ok((await wallet.rulesAt(NODE))?.newRules === false && wallet.postPrice(await wallet.rulesAt(NODE)) === 0.25, "today's rules: a post is 0.25");
ok(wallet.signingKeyWorks(secret), "the new key signs and checks on this machine");
const before = await wallet.send(NODE, key, record("written before the height"), undefined, secret);
await until("the record written before the height, in a block", 900, async () => !!(await mined(before)));
const b = (await mined(before))!;
ok(signerOf(deserializeTx(hexToBytes(b.tx_raw))) === me && deserializeTx(hexToBytes(b.tx_raw)).inputs[0].scriptSig.length === 99, "before the height a record is signed by the old key");
const recId = await wallet.send(NODE, key, wallet.keyRecordAsk(secret, await height()), undefined, secret);
await until("the key record in a block", 900, async () => (await api.keyState(me))?.key?.commitment === bytesToHex(ours));
const st = (await api.keyState(me))!.key!;
ok(st.txid === recId.toLowerCase() && st.height < H, `the address is bound to the new key at block ${st.height}, by the record Doorway made with the old key`);
ok((await wallet.keyStanding(NODE, me, secret)).state === "ours", "and Doorway reads that as its own lock");

// ── from the height: the new key signs ──────────────────────────────────────
await until(`the block before the height ${H}`, 1800, async () => (await wallet.rulesAt(NODE))?.newRules === true);
const r = await wallet.rulesAt(NODE);
ok(wallet.postPrice(r) === 0.001 && r!.minOutput === 10_000n, `from block ${H} the node asks 0.001 for a post`);
const coins = await api.utxos(me);
ok(coins.length > 0, `${coins.length} coins can be spent in the next block (rewards wait 100 blocks and are not among them)`);
const after = await wallet.send(NODE, key, record("written after the height"), undefined, secret);
await until("the record signed by the new key, in a block", 900, async () => !!(await mined(after)));
const a = (await mined(after))!, atx = deserializeTx(hexToBytes(a.tx_raw));
ok(a.height >= H && atx.inputs[0].scriptSig.length === NEW_FORM_BYTES, `block ${a.height}: the node took a record Doorway signed with the new key`);
ok(String(a.author).toLowerCase() === me && signsFor(atx, me, ours) && !signsFor(atx, me), "the node names this address as its author, and the kit's own check agrees: by the key record, not without it");
const paid = async (txid: string) => { const j: any = await (await fetch(`${NODE}/tx/${txid.replace(/^0x/, "")}`)).json(); return j; };
const shown = await paid(after);
ok(shown.ok !== false, "the node shows the transaction");

// a site's ask with no fee named, and an attestation that names its weight
const least = await wallet.send(NODE, key, record("a site that names no fee", 0n), undefined, secret);
await until("the record with no fee named, in a block", 900, async () => !!(await mined(least)));
const weighed = await wallet.send(NODE, key, { app: { kind: "attest", proposalId: after.toLowerCase() as Hex, score: 1, confidence: 1 }, fee: 2_000_000n, burn: 0n }, undefined, secret);
await until("the attestation in a block", 900, async () => { const j: any = await paid(weighed); return j.ok !== false && j.height != null; });
ok(true, "a record that names no fee and an attestation that names its weight are both mined");

// a letter's worth: three records, the first setting a coin aside for each of the others
const ids = await letters.writeAll(NODE, key, ["one", "two", "three"].map(t => record(`several at once: ${t}`)), s => console.log(`     ${s}`), undefined, secret);
await until("all three records in blocks", 1200, async () => (await Promise.all(ids.map(mined))).every(Boolean));
const three = (await Promise.all(ids.map(mined))).map(e => deserializeTx(hexToBytes(e!.tx_raw)));
ok(three.every(t => t.inputs[0].scriptSig.length === NEW_FORM_BYTES && signsFor(t, me, ours)), "three records sent in a row are each signed by the new key and mined");

// the old key signs nothing for this address any more
const { buildAppTx, keyFromPrivate } = await import("../../../kit/src/core");
const stale = buildAppTx(await api.utxos(me), keyFromPrivate(hexToBytes(key)), record("with the old key").app, 100_000n, r);
let refusal = ""; try { await api.submit(stale); } catch (e: any) { refusal = String(e?.message ?? e); }
ok(/old key signs nothing/.test(refusal), `a record signed with the old key is refused: "${refusal.slice(0, 80)}"`);

console.log(failures ? `${failures} failed` : "all passed");
process.exit(failures ? 1 : 0);
