// Who wrote a record, for a reader that is handed a topic's records by a node or a door.
//
// Until the height the rules change, a record's author is the address its first signature's key
// hashes to, and the signature alone proves it. From that height the author is the owner of the
// coin the record's first input spends, and an address may answer to a key that does not hash to
// it. So the node's list of a topic's records says who wrote each one (it checked the block), and
// the reader checks the signature against that author:
//
//   an old address with no key record   the old form, by the key the address is the hash of
//   a new address                       the new form, by the key the address is the hash of
//   an address with a key record        the new form, by the key its record commits to
//
// Key records are records too, in the topic csd.key, and are followed by the same rule: an
// address's first one is signed with its old key, and each later one with the key before it. So
// whoever passes records on can leave some out, but cannot make one up in somebody else's name.
// (For an address not yet bound that rests on its old key, as everything does today.)
import { KEY_TEXT, KEY_TOPIC, bytesToHex, deserializeTx, hexToBytes, keyCommitment, newAddress, newSignerOf, signerOf, type Hex, type Tx } from "./core";

// the topic csd.key held no record at this height: where reading it starts
export const KEY_FROM = 156_000;

// where a record stands in the network's order, and who the node says wrote it
export type Place = { height: number; pos: number; author?: string | null };
type Bound = { height: number; pos: number; commitment: string };
const hexOf = (b: Uint8Array) => bytesToHex(b).slice(2);

// The rule, for a network whose rules change at `switchOn` (null: no such height is set, and only
// the old form exists). Feed it every record of the topic csd.key in the network's order
// (`keyRecord`), then ask it who wrote any record at or below the place read to (`of`).
export function authors(switchOn: number | null) {
  const keys = new Map<string, Bound[]>();
  const changed = (height: number) => switchOn !== null && height >= switchOn;
  // the commitment `addr` answered to for a transaction at `p`: its newest key record before it
  const keyAt = (addr: string, p: Place): string | null => {
    let c: string | null = null;
    for (const b of keys.get(addr.toLowerCase()) ?? []) {
      if (b.height < p.height || (b.height === p.height && b.pos < p.pos)) c = b.commitment; else break;
    }
    return c;
  };
  // Who wrote `tx`, standing at `p`: null when its signature is not the one the network takes
  // for the author the node names, so the record is not shown as anyone's.
  const of = (tx: Tx, p: Place): Hex | null => {
    const said = p.author ? p.author.toLowerCase() : null;
    const old = signerOf(tx);
    if (old) {
      if (said && said !== old) return null;
      // from the height the rules change, the old key of a bound address signs nothing
      return changed(p.height) && keyAt(old, p) ? null : old;
    }
    // the new form exists only from that height, and only the node can say whose coin was spent
    if (!changed(p.height) || !said) return null;
    const pub = newSignerOf(tx);
    if (!pub) return null;
    const bound = keyAt(said, p);
    return (bound ? bound === hexOf(keyCommitment(pub)) : newAddress(pub) === said) ? (said as Hex) : null;
  };
  // A record of the topic csd.key, in the network's order. Until the rules change an address's
  // first key record counts and no later one; from then on the key it is bound to replaces it.
  const keyRecord = (tx: Tx, p: Place): void => {
    if (tx.app.kind !== "propose" || tx.app.domain !== KEY_TOPIC || tx.app.uri !== KEY_TEXT || tx.app.expiresEpoch > 0xffff_ffffn) return;
    const who = of(tx, p);
    if (!who) return;
    const all = keys.get(who) ?? [];
    if (all.length && !changed(p.height)) return;
    all.push({ height: p.height, pos: p.pos, commitment: hexOf(tx.app.payloadHash) });
    keys.set(who, all);
  };
  return { of, keyRecord, keyAt };
}
export type Authors = ReturnType<typeof authors>;

type Api = {
  tip: () => Promise<{ height: number }>;
  rules: () => Promise<{ switchOnHeight: number | null } | null>;
  events: (domain: string, from: number, count?: number) => Promise<{ to: number; tip: number; events: { height: number; pos: number; tx_raw: string; author?: string | null }[] } | null>;
};

// The rule for one node, with the key records it serves read up to its tip. Kept per node and
// extended as the tip moves. While no height is set, or the tip is below it, nothing is read:
// key records only decide authors from that height on.
//
// `readTo` is the height the key records are known through. A record above it cannot be judged
// yet (a change of key in between would be missed), so a reader takes records up to `readTo`
// and comes back for the rest.
const kept = new WeakMap<object, { switchOn: number | null; next: number; rule: Authors }>();
export async function authorsOn(api: Api): Promise<Authors & { readTo: number }> {
  let k = kept.get(api);
  // a node that cannot be asked right now keeps the height it gave before
  let said: { switchOnHeight: number | null } | null | undefined;
  try { said = await api.rules(); } catch { said = undefined; }
  const switchOn = said === undefined ? (k?.switchOn ?? null) : (said?.switchOnHeight ?? null);
  if (!k || k.switchOn !== switchOn) kept.set(api, k = { switchOn, next: KEY_FROM, rule: authors(switchOn) });
  if (switchOn === null) return { ...k.rule, readTo: Infinity };
  let tip = (await api.tip()).height;
  if (tip < switchOn) return { ...k.rule, readTo: switchOn - 1 };
  while (k.next <= tip) {
    const r = await api.events(KEY_TOPIC, k.next, 2000);
    if (!r) break;
    for (const e of r.events) {
      let tx; try { tx = deserializeTx(hexToBytes(String(e.tx_raw).replace(/^(0x)?/, "0x") as Hex)); } catch { continue; }
      k.rule.keyRecord(tx, { height: Number(e.height), pos: Number(e.pos ?? 0), author: e.author });
    }
    if (r.to < k.next) break;
    k.next = r.to + 1;
    tip = Math.max(tip, r.tip);
  }
  return { ...k.rule, readTo: k.next - 1 };
}
