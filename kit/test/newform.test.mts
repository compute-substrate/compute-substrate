// The new signature form, against the values the node and the Cairn developer's vectors fix
// (compute-substrate, branch pq: tests/pq_key_record_vectors.rs, tests/pq_rules.rs).
import { readFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, concat, deserializeTx, feeFloor, hexToBytes, isNewKey, keyCommitment, keyFromPrivate, newAddress, newKeyFromSeed,
  newSignature, newSignerOf, node, serializeTx, sighash, signerOf, signsFor, signTx, txid, MIN_FEE_TX, NEW_FORM_BYTES, NEW_SIG_BYTES, TX_CONTEXT, type Hex, type Tx } from "../src/core";

let failures = 0;
const ok = (c: unknown, what: string) => { console.log(`${c ? "ok  " : "FAIL"} ${what}`); if (!c) failures++; };
const hex = (b: Uint8Array) => bytesToHex(b).slice(2);

// Vector A of the key record file: key generation input 00 01 .. 2f
const keyA = newKeyFromSeed(Uint8Array.from({ length: 48 }, (_, i) => i));
ok(hex(keyA.pub32) === "202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c" && keyA.secret.length === 64, "the key of vector A from its 48 bytes");
ok(keyA.addr20 === "0x03fc4f4d486941c2f49ad355e968e44df4f3083e" && isNewKey(keyA), "a new key signs for its own new address unless told another");
ok(hex(TX_CONTEXT) === "6373642f74782f7631", "the transaction context is csd/tx/v1");

// Section 3's transaction without its signature area, and section 4's known answer: the
// deterministic signature of its digest by the key of vector A
const unsigned = deserializeTx(hexToBytes("01000000010000000000000011111111111111111111111111111111111111111111111111111111111111110000000000000000000000000100000000000000c068780400000000751e76e8199196d454941c45d1b3a323f1433bd6000000000100000007000000000000006373642e6b65791dff318c4115043acd991f5f299e0883fcecc829c526ba24ce55ae8682dffeda1100000000000000736c682d6473612d736861322d313238738096980000000000"));
ok(hex(sighash(unsigned)) === "1d92e53ba8c1a75dec09be8d1a8c29126fc812d78a99d5588a90e495d4cc2573", "the digest both forms sign");
const sig = newSignature(unsigned, keyA, true);
ok(sig.length === NEW_SIG_BYTES && hex(sig.slice(0, 16)) === "5d74b77cc6db21fe9c3f7bdef223309a" && hex(sha256(sig)) === "2c11e82a7325f7bf074ed2f44a43d17e74591676a1c4e29f4e70eb948f33ef6a", "the signer gives the known answer when its randomness is fixed");
const one = signTx(unsigned, keyA, true);
ok(one.inputs[0].scriptSig.length === NEW_FORM_BYTES && hex(sha256(one.inputs[0].scriptSig)) === "7dee04c9aefa8a5e7e0452ee5c67ab43ab36a86016240061edcc98519ecb1114", "and the signature area is the byte 1, the key, the signature");
ok(txid(one) === txid(unsigned), "signing does not change a transaction's id");

// One signature per address: the full form on the first input, the single byte 2 on the rest
const coin = (n: number) => ({ txid: ("0x" + n.toString(16).padStart(2, "0").repeat(32)) as Hex, vout: 0, scriptSig: new Uint8Array(0) });
const three: Tx = { version: 1, inputs: [coin(1), coin(2), coin(3)], outputs: [{ value: 1_000_000n, addr20: ("0x" + "77".repeat(20)) as Hex }], locktime: 0, app: { kind: "none" } };
const signed = signTx(three, keyA);
ok(signed.inputs.map(i => i.scriptSig.length).join() === `${NEW_FORM_BYTES},1,1` && signed.inputs[1].scriptSig[0] === 2 && signed.inputs[2].scriptSig[0] === 2, "three coins of one address: one signature, then the byte 2 twice");
ok(hex(newSignerOf(signed)!) === hex(keyA.pub32), "the kit's own check finds the key that signed");
ok(hex(signed.inputs[0].scriptSig) !== hex(signTx(three, keyA, true).inputs[0].scriptSig) && newSignerOf(signTx(three, keyA, true)) !== null, "an everyday signature mixes in randomness; both kinds verify");
const round = deserializeTx(serializeTx(signed));
ok(hex(serializeTx(round)) === hex(serializeTx(signed)) && newSignerOf(round) !== null, "a signed transaction survives its own encoding");

// What must not verify
const flip = (t: Tx, at: number): Tx => ({ ...t, inputs: t.inputs.map((i, n) => n ? i : { ...i, scriptSig: i.scriptSig.map((b, k) => k === at ? b ^ 1 : b) }) });
ok(newSignerOf(flip(signed, 5000)) === null && newSignerOf(flip(signed, 10)) === null, "one changed bit in the signature or the key");
ok(newSignerOf({ ...signed, locktime: 1 }) === null, "another transaction under the same signature");
ok(newSignerOf(flip(signed, 0)) === null && newSignerOf(three) === null && signerOf(signed) === null, "another first byte, no signature, and the old form's check on the new form");

// Whose coin a signature spends: the author rule
const other = newKeyFromSeed(new Uint8Array(48).fill(0xff));
ok(hex(other.pub32) === "ffffffffffffffffffffffffffffffff508b3b1cfe5ac21509c0801f4d4534ff", "the key of vector B");
const oldKey = keyFromPrivate(hexToBytes("0x" + "00".repeat(31) + "01"));
const oldSigned = signTx(three, oldKey);
ok(signsFor(signed, keyA.addr20) && !signsFor(signed, other.addr20) && !signsFor(signed, oldKey.addr20), "a new address is spent by the key it is the hash of");
ok(signsFor(signed, oldKey.addr20, keyCommitment(keyA.pub32)) && !signsFor(signed, oldKey.addr20, keyCommitment(other.pub32)), "an address with a key record by the key the record commits to");
ok(signsFor(oldSigned, oldKey.addr20) && !signsFor(oldSigned, oldKey.addr20, keyCommitment(keyA.pub32)), "and by its old key only while it has no key record");
ok(oldSigned.inputs.every(i => i.scriptSig.length === 99), "an old key repeats its 99 bytes on every input, as before");
// a key that signs for an existing address
const bound = newKeyFromSeed(Uint8Array.from({ length: 48 }, (_, i) => i), oldKey.addr20);
ok(bound.addr20 === oldKey.addr20 && hex(bound.pub32) === hex(keyA.pub32), "a key can be told the existing address it signs for");

// What a transaction pays from the height the rules change: the price a node asks, not the
// rules' own floor, which is ten times lower
ok(feeFloor(oldSigned) === MIN_FEE_TX && feeFloor(signed) === MIN_FEE_TX, "under 10,000 bytes the flat 0.001 a node takes by default, whichever key signed");
const twoKeys: Tx = { ...three, inputs: [{ ...coin(1), scriptSig: signed.inputs[0].scriptSig }, { ...coin(2), scriptSig: signed.inputs[0].scriptSig }] };
ok(serializeTx(twoKeys).length === 15_922 && feeFloor(twoKeys) === 159_220n, "over 10,000 bytes, 10 base units a byte");
// a node says both floors, and what is sent through it pays the node's own
const says = (o: object) => node("http://node.test", (async () => new Response(JSON.stringify({ ok: true, next_height: 9, switch_on_height: 8, min_output: 10_000, ...o }))) as typeof fetch).rules();
const atDefault = await says({ new_rules: true, min_fee: { per_tx: 10_000, per_byte: 1 }, node_min_fee: { per_tx: 100_000, per_byte: 10 } });
ok(atDefault?.minFeeTx === MIN_FEE_TX && atDefault.minFeePerByte === 10n && atDefault.minOutput === 10_000n, "a node at its default asks what the kit pays");
const asksLess = await says({ new_rules: true, min_fee: { per_tx: 10_000, per_byte: 1 }, node_min_fee: { per_tx: 10_000, per_byte: 1 } });
ok(asksLess?.minFeeTx === 10_000n && asksLess.minFeePerByte === 1n, "a node told to ask no more than the rules says so");
const noFloorOfItsOwn = await says({ new_rules: true, min_fee: { per_tx: 10_000, per_byte: 1 } });
ok(noFloorOfItsOwn?.minFeeTx === 10_000n, "a node that names no floor of its own is read by the rules'");
const before = await says({ new_rules: false, min_fee: { propose: 25_000_000, attest: 5_000_000 }, node_min_fee: null });
ok(before?.minFeeTx === 0n && before.newRules === false, "before the height neither applies");

// ── transactions exchanged with the node ────────────────────────────────────
// Two files are the same bytes here (test/fixtures) and in the node's tests on the branch pq
// (tests/fixtures, tests/pq_rules.rs): a transaction the kit signs, which the node takes in its
// pool and in a block, and one the node's own signer made, which the kit's check takes.
const shared = (name: string): Record<string, string> => Object.fromEntries(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8")
  .split("\n").filter(l => l.trim() && !l.startsWith("#")).map(l => [l.slice(0, l.indexOf(" ")), l.slice(l.indexOf(" ") + 1).trim()]));

const forNode = shared("pq_kit_tx.txt");
const spent = (c: string) => ({ txid: ("0x" + c.split(":")[0]) as Hex, vout: Number(c.split(":")[1]), scriptSig: new Uint8Array(0) });
const spend: Tx = { version: 1, inputs: [spent(forNode.coin1), spent(forNode.coin2)], outputs: [{ value: 200_000_000n - MIN_FEE_TX, addr20: ("0x" + "77".repeat(20)) as Hex }], locktime: 0, app: { kind: "none" } };
const forNodeTx = signTx(spend, keyA, true);
ok(hex(serializeTx(forNodeTx)) === forNode.tx, "the kit makes, byte for byte, the transaction the node's tests take");
ok(signsFor(forNodeTx, keyA.addr20) && feeFloor(forNodeTx) === MIN_FEE_TX, "two coins of a new address, one signature, the minimum paid");

const fromNode = shared("pq_node_tx.txt");
const nodeTx = deserializeTx(hexToBytes("0x" + fromNode.tx));
const nodeAddr = ("0x" + fromNode.address) as Hex;
ok(hex(serializeTx(nodeTx)) === fromNode.tx && txid(nodeTx).length === 66, "the node's transaction reads and writes back the same");
ok(signsFor(nodeTx, nodeAddr, hexToBytes("0x" + fromNode.commitment)), "a transaction the node signed passes the kit's check, for the address its key record binds");
ok(!signsFor(nodeTx, nodeAddr) && !signsFor(nodeTx, nodeAddr, keyCommitment(keyA.pub32)), "and for nothing else: not without the record, not under another key's");
ok(nodeTx.app.kind === "propose" && nodeTx.app.domain === "csd.talk" && nodeTx.inputs.length === 1 && `${nodeTx.inputs[0].txid.slice(2)}:${nodeTx.inputs[0].vout}` === fromNode.coin, "it is the record the node's test describes");

console.log(failures ? `${failures} failed` : "all passed");
process.exit(failures ? 1 : 0);
