// The lists Doorway reads (letters, kept pages) name each record's writer by the kit's rule
// (kit/src/authors.ts) from the height the network's rules change: a person whose address is
// bound to a new key stays in them, under that address, and nobody else can write in their name.
import { records } from "../src/letters";
import * as P from "../src/pages";
import { bytesToHex, keyFromPrivate, keyRecord, newKeyFromSeed, serializeTx, signTx, type AnyKey, type AppPayload, type Hex, type Tx } from "../../../kit/src/core";

let failures = 0;
const ok = (c: unknown, what: string) => { console.log(`${c ? "ok  " : "FAIL"} ${what}`); if (!c) failures++; };

const B = 156_000, H = B + 100, TIP = B + 110;
const alice = keyFromPrivate(new Uint8Array(32).fill(1)), bob = keyFromPrivate(new Uint8Array(32).fill(2));
const bobNew = newKeyFromSeed(new Uint8Array(48).fill(1), bob.addr20), fresh = newKeyFromSeed(new Uint8Array(48).fill(3));
let coins = 0;
const tx = (key: AnyKey, app: AppPayload): Tx => signTx({ version: 1, inputs: [{ txid: ("0x" + (++coins).toString(16).padStart(64, "0")) as Hex, vout: 0, scriptSig: new Uint8Array(0) }],
  outputs: [{ value: 1_000_000n, addr20: key.addr20 }], locktime: 0, app }, key);
const note = (key: AnyKey, topic: string, text: string) => tx(key, { kind: "propose", domain: topic, payloadHash: new Uint8Array(32).fill(5), uri: text, expiresEpoch: 10_000_000n });
const ev = (height: number, pos: number, author: string | undefined, t: Tx) => ({ txid: "0x" + String(height).padStart(62, "0") + String(pos).padStart(2, "0"), height, pos, author, tx_raw: bytesToHex(serializeTx(t)) });

const cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
const page = (key: AnyKey, url: string) => tx(key, P.pageAsk(cid, url, TIP).app);
const topics: Record<string, ReturnType<typeof ev>[]> = {
  "csd.key": [ev(B + 60, 1, bob.addr20, tx(bob, keyRecord(bobNew.pub32, 10_000_000n)))],
  "t.box": [
    ev(B + 50, 1, alice.addr20, note(alice, "t.box", "from alice, before")),
    ev(B + 70, 1, bob.addr20, note(bob, "t.box", "from bob, old key, before")),
    ev(B + 105, 1, bob.addr20, note(bobNew, "t.box", "from bob, new key")),
    ev(B + 105, 2, alice.addr20, note(bobNew, "t.box", "bob's key, said to be alice")),
    ev(B + 106, 1, bob.addr20, note(bob, "t.box", "bob's old key, after")),
    ev(B + 107, 1, fresh.addr20, note(fresh, "t.box", "from a new address")),
    ev(B + 108, 1, undefined, note(fresh, "t.box", "new form, no author named")),
  ],
  [P.PAGES]: [
    ev(B + 105, 1, bob.addr20, page(bobNew, "https://example.com/kept-by-bob")),
    ev(B + 105, 2, alice.addr20, page(bobNew, "https://example.com/not-alices")),
  ],
};
let switchOn: number | null = H;
(globalThis as any).fetch = async (url: string) => {
  const p = new URL(String(url)).pathname, json = (o: unknown) => new Response(JSON.stringify(o));
  if (p === "/tip") return json({ height: TIP });
  if (p === "/rules") return json({ ok: true, next_height: TIP + 1, new_rules: switchOn !== null, switch_on_height: switchOn, min_fee: { per_tx: 10_000, per_byte: 1 }, node_min_fee: switchOn !== null ? { per_tx: 100_000, per_byte: 10 } : null, min_output: 10_000 });
  const m = /^\/events\/([^/]+)\/(\d+)\/(\d+)$/.exec(p);
  if (m) {
    const from = Number(m[2]), to = Math.min(from + Number(m[3]) - 1, TIP);
    return json({ ok: true, from, to, tip_height: TIP, events: (topics[decodeURIComponent(m[1])] ?? []).filter(e => e.height >= from && e.height <= to) });
  }
  return new Response("{}", { status: 404 });
};

const got = await records("http://changed", "t.box", B, TIP);
const by = (text: string) => got.find(r => r.uri === text)?.proposer;
ok(by("from alice, before") === alice.addr20 && by("from bob, old key, before") === bob.addr20, "before the height: the signature names the writer, a bound address's old key included");
ok(by("from bob, new key") === bob.addr20, "from the height a bound person's record is still theirs, under the address they always had");
ok(by("from a new address") === fresh.addr20, "and a new address writes under its own");
ok(!by("bob's key, said to be alice") && !by("bob's old key, after") && !by("new form, no author named") && got.length === 4, "what the network would not take as theirs is left out");

const copies = await P.allCopies("http://changed");
ok(copies.length === 1 && copies[0].by === bob.addr20 && copies[0].url === "https://example.com/kept-by-bob", "a kept page: by the bound address, and not by whoever a node names for the same key");

// a node that sets no height: exactly as before, and the new form is nobody's
switchOn = null;
const before = await records("http://unchanged", "t.box", B, TIP);
ok(before.length === 3 && before.every(r => r.proposer === alice.addr20 || r.proposer === bob.addr20), "on a network whose rules have not changed, only the old form is anyone's");

console.log(failures ? `${failures} failed` : "all passed");
process.exit(failures ? 1 : 0);
