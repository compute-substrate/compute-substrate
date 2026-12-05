// Who wrote a record, from the height the rules change: the reader's rule (src/authors.ts),
// against records signed here with old keys and new ones.
import { authors, authorsOn } from "../src/authors";
import { bytesToHex, keyFromPrivate, keyRecord, newKeyFromSeed, serializeTx, signTx, type AnyKey, type AppPayload, type Hex, type Tx } from "../src/core";

let failures = 0;
const ok = (c: unknown, what: string) => { console.log(`${c ? "ok  " : "FAIL"} ${what}`); if (!c) failures++; };

const H = 100;
const old = (n: number) => keyFromPrivate(new Uint8Array(32).fill(n));
const alice = old(1), bob = old(2), dan = old(3), mallory = old(4);
const seed = (n: number) => new Uint8Array(48).fill(n);
// K1 and K2 as bob's keys, K1 as dan's too, and N: a key with its own new address
const k1 = newKeyFromSeed(seed(1), bob.addr20), k2 = newKeyFromSeed(seed(2), bob.addr20), nKey = newKeyFromSeed(seed(3));
let coins = 0;
const tx = (key: AnyKey, app: AppPayload): Tx => signTx({ version: 1, inputs: [{ txid: ("0x" + (++coins).toString(16).padStart(64, "0")) as Hex, vout: 0, scriptSig: new Uint8Array(0) }],
  outputs: [{ value: 1_000_000n, addr20: key.addr20 }], locktime: 0, app }, key);
const note = (key: AnyKey, text: string) => tx(key, { kind: "propose", domain: "t", payloadHash: new Uint8Array(32).fill(5), uri: text, expiresEpoch: 10_000_000n });
const binds = (key: AnyKey, to: Uint8Array) => tx(key, keyRecord(to, 10_000_000n));
const at = (height: number, pos: number, author?: string) => ({ height, pos, author });

const rule = authors(H);

// ── before the height ───────────────────────────────────────────────────────
const a1 = note(alice, "a1");
ok(rule.of(a1, at(50, 1)) === alice.addr20 && rule.of(a1, at(50, 1, alice.addr20)) === alice.addr20, "before the height the signature names the author, with or without the node's word");
ok(rule.of(a1, at(50, 1, bob.addr20)) === null, "a node that names somebody else than the signature shows is not believed");
rule.keyRecord(binds(bob, k1.pub32), at(60, 1, bob.addr20));
rule.keyRecord(binds(bob, k2.pub32), at(60, 2, bob.addr20));      // a second one before the height: ignored
rule.keyRecord(binds(dan, k1.pub32), at(61, 1, dan.addr20));      // two addresses, one key
rule.keyRecord(binds(mallory, k2.pub32), at(62, 1, bob.addr20));  // signed by mallory, said to be bob's: ignored
ok(rule.of(note(bob, "b-before"), at(70, 1)) === bob.addr20, "a bound address still writes with its old key until the height");
const early = note(nKey, "too early");
ok(rule.of(early, at(99, 1, nKey.addr20)) === null, "the new form before the height is nobody's");

// ── from the height ─────────────────────────────────────────────────────────
const byK1 = note(k1, "from the shared key");
ok(rule.of(byK1, at(100, 1, bob.addr20)) === bob.addr20 && rule.of(byK1, at(100, 2, dan.addr20)) === dan.addr20, "two addresses bound to one key: the node says whose coin it was, and the key fits both");
ok(rule.of(byK1, at(100, 3, alice.addr20)) === null && rule.of(byK1, at(100, 3, mallory.addr20)) === null, "the same key for an address not bound to it is refused (mallory's record for bob bound nothing)");
ok(rule.of(byK1, at(100, 3)) === null, "the new form with no author named is nobody's: a signature cannot say whose coin was spent");
ok(rule.of(note(bob, "old key, late"), at(100, 4, bob.addr20)) === null, "from the height the old key of a bound address writes nothing");
ok(rule.of(note(alice, "still unbound"), at(100, 5, alice.addr20)) === alice.addr20, "an address with no key record goes on as before");
const byN = note(nKey, "from a new address");
ok(rule.of(byN, at(101, 1, nKey.addr20)) === nKey.addr20, "a new address is its key's hash: the signature proves it");
ok(rule.of(byN, at(101, 1, bob.addr20)) === null && rule.of(byN, at(101, 1, alice.addr20)) === null, "and proves it for no other address");
const bent: Tx = { ...byN, inputs: [{ ...byN.inputs[0], scriptSig: byN.inputs[0].scriptSig.map((b, i) => i === 4000 ? b ^ 1 : b) }] };
ok(rule.of(bent, at(101, 1, nKey.addr20)) === null, "one changed bit in the signature");

// a change of key, with the key the address has
const change = binds(k1, k2.pub32);
ok(rule.of(change, at(102, 1, bob.addr20)) === bob.addr20, "bob's change of key is signed by the key he has");
rule.keyRecord(change, at(102, 1, bob.addr20));
const byK2 = note(k2, "with the next key");
ok(rule.of(byK1, at(102, 0, bob.addr20)) === bob.addr20, "a record before the change in the same block is under the key before it");
ok(rule.of(byK1, at(102, 2, bob.addr20)) === null && rule.of(byK2, at(102, 2, bob.addr20)) === bob.addr20, "after it the replaced key writes nothing and the new one does");
ok(rule.of(byK1, at(102, 2, dan.addr20)) === dan.addr20, "dan, bound to the first key, is untouched by bob's change");
rule.keyRecord(binds(bob, k1.pub32), at(103, 1, bob.addr20));     // bob's old key tries to take the address back
ok(rule.of(byK2, at(104, 1, bob.addr20)) === bob.addr20 && rule.keyAt(bob.addr20, at(104, 1)) !== rule.keyAt(dan.addr20, at(104, 1)), "the old key of a bound address cannot change its key");
// a new address makes its first key record with the key it is the hash of
rule.keyRecord(binds(nKey, k2.pub32), at(104, 1, nKey.addr20));
ok(rule.of(byN, at(105, 1, nKey.addr20)) === null && rule.of(byK2, at(105, 1, nKey.addr20)) === nKey.addr20, "a new address that binds answers to the bound key from then on");
ok(rule.of(byN, at(104, 0, nKey.addr20)) === nKey.addr20, "and to its own key for what stands before the record");

// ── no height set ───────────────────────────────────────────────────────────
const never = authors(null);
never.keyRecord(binds(bob, k1.pub32), at(60, 1, bob.addr20));
ok(never.of(byK1, at(1_000_000, 1, bob.addr20)) === null && never.of(note(bob, "x"), at(1_000_000, 1)) === bob.addr20, "while no height is set only the old form exists, for a bound address too");

// ── read from a node ────────────────────────────────────────────────────────
// (real heights: the topic csd.key is read from 156,000, where it began)
const B = 156_000, raw = (t: Tx) => bytesToHex(serializeTx(t));
const served = [
  { height: B + 60, pos: 1, author: bob.addr20, tx_raw: raw(binds(bob, k1.pub32)) },
  { height: B + 60, pos: 2, author: bob.addr20, tx_raw: raw(binds(bob, k2.pub32)) },
  { height: B + 102, pos: 1, author: bob.addr20, tx_raw: raw(change) },
  { height: B + 103, pos: 1, author: bob.addr20, tx_raw: "0xzz" },
];
let asked: number[] = [], tip = B + 110, height: number | null = B + H, rulesFail = false;
const api = {
  tip: async () => ({ height: tip }),
  rules: async () => { if (rulesFail) throw new Error("NODE_503"); return { switchOnHeight: height }; },
  events: async (_domain: string, from: number, count = 2000) => {
    asked.push(from);
    const to = Math.min(from + count - 1, tip);
    return { to, tip, events: served.filter(e => e.height >= from && e.height <= to) };
  },
};
const read = await authorsOn(api);
ok(read.of(byK2, at(B + 105, 1, bob.addr20)) === bob.addr20 && read.of(byK1, at(B + 105, 1, bob.addr20)) === null && read.of(byK1, at(B + 101, 1, bob.addr20)) === bob.addr20,
  "the key records a node serves, followed in order: the first one before the height, then the change");
const calls = asked.length;
ok(calls === 1 && asked[0] === B && read.readTo === B + 110, "reading starts where the topic began and says how far it got");
tip = B + 115;
ok((await authorsOn(api)).readTo === B + 115 && asked.length === calls + 1 && asked[calls] === B + 111, "a later read only asks for what is new");
rulesFail = true;
ok((await authorsOn(api)).of(byK2, at(B + 105, 1, bob.addr20)) === bob.addr20, "a node that cannot be asked for its rules keeps the height it gave");
rulesFail = false;
const quiet = { ...api, rules: async () => null, events: async () => { throw new Error("should not be read"); } };
const unset = await authorsOn(quiet);
ok(unset.of(a1, at(50, 1)) === alice.addr20 && unset.readTo === Infinity, "a node that sets no height is asked for no key records, and every record can be judged");
const notYet = { ...api, tip: async () => ({ height: B + 50 }), events: async () => { throw new Error("should not be read"); } };
const below = await authorsOn(notYet);
ok(below.of(note(bob, "y"), at(B + 40, 1)) === bob.addr20 && below.readTo === B + H - 1, "nor is one whose tip is still below the height: records are judged up to the block before it");

console.log(failures ? `${failures} failed` : "all passed");
process.exit(failures ? 1 : 0);
