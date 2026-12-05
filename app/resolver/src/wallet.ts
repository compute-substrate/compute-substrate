// Doorway's key: one key, one balance, for every site opened through Doorway. Sites ask for a
// write at their own address (/.doorway/write on <name>.localhost); the window shows what's asked,
// and signs only once it's allowed. The key never reaches a site.
import { connect, claimInvite, openInvites, sendAs } from "../../../kit/src/index";
import type { AnyKey, Rules } from "../../../kit/src/core";
import { buildAppTx, buildSplitTx, bytesToHex, concat, hexToBytes, keyCommitment, keyFromPrivate, keyRecord, newAddress, sha256d, utf8, EPOCH_LEN, KEY_TEXT, KEY_TOPIC, MIN_FEE_ATTEST, MIN_FEE_PROPOSE, type AppPayload, type Hex } from "../../../kit/src/core";
export { keyCommitment, newAddress, KEY_TEXT, KEY_TOPIC };
import { DIRECTORY } from "./directory";
import { nameProfile, nameSet, ZERO_ADDR, nameCommit, nameCommitRecord, nameClaim, nameFinalize, nameRenew, nameRegFee, finalizeWinnerCheck, resolve, TREASURY_ADDR, REG_COMMIT_MAX_BLOCKS, REG_FINALIZE_GRACE_BLOCKS, FINALIZE_TIP_MARGIN, NAME_TERM_EPOCHS, DOMAIN as CAIRNX } from "@inversealtruism/cairnx-core";
import { keepRecord, keptSites, heightToDate, monthYear, PER_YEAR } from "../../../kit/src/keep";
import { signGrant } from "../../../kit/src/live";
export { keptSites, heightToDate, monthYear };
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { sha256 } from "@noble/hashes/sha2";
import { hkdf } from "@noble/hashes/hkdf";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";

// the most one write may cost without the person typing it in somewhere else
export const MAX_FEE = 100_000_000n; // 1 CSD

// Doorway keeps two things for a person. The key signs: it is what the network knows them by, and
// its public half is on the network with everything it signs. The secret is 32 random bytes that
// nothing public leads to; what has to stay sealed whatever becomes of the key hangs on it (letters,
// resolver/src/letters.ts). It is never derived from the key: anyone who worked the key out of its
// public half would then have the secret too.
export const newSecret = (): Hex => bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
export function newKey(): { key: Hex; address: Hex; secret: Hex } {
  const key = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
  return { key, address: keyFromPrivate(hexToBytes(key)).addr20, secret: newSecret() };
}

// A backup: the key and then the secret, 128 hex characters. A backup copied before there was a
// secret is the key alone, 64 characters, and is still taken: it restores the key and everything
// the key alone could read, and not the letters sealed to a secret it doesn't hold.
export const backupOf = (w: { key: string; secret?: string | null }): string =>
  w.key.replace(/^0x/i, "").toLowerCase() + (w.secret ? w.secret.replace(/^0x/i, "").toLowerCase() : "");
export function readBackup(text: string): { key: Hex; address: Hex; secret: Hex | null } {
  const t = text.replace(/\s+/g, "").replace(/^0x/i, "").toLowerCase();
  if (!/^([0-9a-f]{64}|[0-9a-f]{128})$/.test(t)) throw new Error("That isn't a key backup: it's 128 hex characters, or 64 if it was copied before letters got their new lock.");
  const key = ("0x" + t.slice(0, 64)) as Hex;
  return { key, address: keyFromPrivate(hexToBytes(key)).addr20, secret: t.length === 128 ? (("0x" + t.slice(64)) as Hex) : null };
}
export const addressOf = (backup: string): Hex => readBackup(backup).address;

// What a site asked for, read strictly: a record (propose) or an attestation, and its fee
// `burn`: CSD sent to the all-zero address, which nobody can spend; only for keeping a site
// (csd.keep), a year for every 0.25 CSD
// `pay`: a payment in the same transaction, for Doorway's own name records only (a name's yearly
// fee to the name service, as its rules require); never from a site
export type Ask = { app: AppPayload; fee: bigint; burn: bigint; pay?: { to: Hex; value: bigint } };
const BURN = ("0x" + "00".repeat(20)) as Hex;
export const isKeep = (a: Ask) => a.app.kind === "propose" && a.app.domain === "csd.keep";
export function readAsk(body: any): Ask {
  const a = body?.app, fee = BigInt(String(body?.fee ?? "0")), burn = BigInt(String(body?.burn ?? "0"));
  let app: AppPayload;
  if (a?.kind === "propose") {
    const domain = String(a.domain ?? ""), uri = String(a.uri ?? "");
    if (!domain || utf8(domain).length > 128 || !uri || utf8(uri).length > 512) throw new Error("bad record");
    // Cairn's records move names and tokens: a site never gets those signed, with or without asking.
    // Doorway's own window points names (pointAsk), with nothing in between.
    if (/^cairnx/i.test(domain.trim())) throw new Error("Doorway doesn't sign Cairn's records (names, tokens) for a site. Manage names in Doorway itself.");
    // A key record says which key an address answers to from the day the network changes over. One
    // signed for a site would hand the site this address. Only Doorway's own window makes one.
    if (/^csd\.key/i.test(domain.trim())) throw new Error("Doorway doesn't sign a key record for a site.");
    const ph = hexToBytes(String(a.payloadHash ?? ""));
    if (ph.length !== 32) throw new Error("bad record");
    app = { kind: "propose", domain, uri, payloadHash: ph, expiresEpoch: BigInt(String(a.expiresEpoch ?? "0")) };
  } else if (a?.kind === "attest") {
    const id = String(a.proposalId ?? "").toLowerCase();
    if (!/^0x[0-9a-f]{64}$/.test(id)) throw new Error("bad attestation");
    const score = Number(a.score), confidence = Number(a.confidence ?? 1);
    if (![score, confidence].every(n => Number.isInteger(n) && n >= 0 && n <= 0xffffffff)) throw new Error("bad attestation");
    app = { kind: "attest", proposalId: id as Hex, score, confidence };
  } else throw new Error("Doorway signs records and attestations only.");
  // (whether the fee is enough depends on the rules the next block is under: `priced`)
  if (fee < 0n) throw new Error("bad record");
  if (fee > MAX_FEE) throw new Error("That costs more than 1 CSD, which Doorway doesn't sign for a site.");
  if (burn < 0n) throw new Error("bad record");
  if (burn > 0n) {
    // only keeping a site burns, whole years of it, and never more than 1000
    if (app.kind !== "propose" || app.domain !== "csd.keep" || !/^ipfs:\/\/b[a-z2-7]{50,100}$/.test(app.uri)) throw new Error("Doorway burns CSD only to keep a site.");
    if (burn % PER_YEAR !== 0n || burn / PER_YEAR > 1000n) throw new Error("bad keep record");
  }
  return { app, fee, burn };
}

// What an ask pays, under the rules the next block is under (`r`: a node's rules, null for
// today's).
//   today             what it says, which is at least the fixed fee of its kind (0.25 for a
//                     record, 0.05 for an attestation)
//   from the height   the fixed fees are gone. An ask at exactly today's fixed fee, or under what
//                     the node asks, means "the least there is" and pays what the node asks;
//                     one that offers more pays what it offers (an attestation's fee is its weight)
//
// Keeping a site: today a keep record's fee is its first year, and every 0.25 burned a year more.
// From the height only what it burns counts (kit/src/keep.ts). A site built before that asks the
// old way, with today's fixed fee standing for a year: the year it meant is then burned as well,
// so the person keeps the site as long as the page said, for what the page said.
export function priced<T extends { app: AppPayload; fee: bigint; burn?: bigint }>(ask: T, r: Rules | null): T {
  const fixed = ask.app.kind === "attest" ? MIN_FEE_ATTEST : MIN_FEE_PROPOSE;
  const keep = ask.app.kind === "propose" && ask.app.domain === "csd.keep";
  if (!r?.newRules) {
    if (ask.fee < fixed) throw new Error("fee too low");
    // (today the fee is a year too, so 999 burned is the thousand years a record may keep)
    if (keep && (ask.burn ?? 0n) / PER_YEAR > 999n) throw new Error("bad keep record");
    return ask;
  }
  const burn = keep ? (ask.burn ?? 0n) + (ask.fee === fixed ? PER_YEAR : 0n) : ask.burn;
  if (keep && burn! < PER_YEAR) throw new Error("Keeping a site takes 0.25 CSD set aside for each year.");
  return { ...ask, fee: ask.fee === fixed || ask.fee < r.minFeeTx ? r.minFeeTx : ask.fee, ...(burn === undefined ? {} : { burn }) };
}

// ── The new signing key, and its key record ────────────────────────────────────────────────────
// The network is moving its signatures off elliptic curves, to SLH-DSA-SHA2-128s (FIPS 205), which
// rests on SHA-256 alone. An address stays what it is. A key record, an ordinary record in the topic
// csd.key, says which new key the address answers to; it is signed with today's key, the first one
// an address makes counts, and from the height the rules change only that new key spends from the
// address. Until that height it protects nothing, and after it the address is lost to anyone who
// cannot produce the new key again. So the new key comes from the secret, which the backup holds,
// and Doorway checks that it signs before it posts its record.
//
// These bytes are fixed with the node (compute-substrate, branch pq: src/crypto/mod.rs
// `key_commitment`, `hash160_new`, src/state/keys.rs) and with Cairn's test values
// (tests/pq_key_record_vectors.rs there, test/wallet.test.mts here).
const TX_CONTEXT = utf8("csd/tx/v1");

// The 48 bytes the new key is made from (FIPS 205: SK.seed, SK.prf, PK.seed), out of the secret
// under a label of their own, so nothing else that hangs on the secret shares a byte with them.
// FROZEN: a key record already on the network commits to the key these bytes give.
export const signingSeed = (secret: Hex): Uint8Array =>
  hkdf(sha256, hexToBytes(secret), utf8("csd.sign"), utf8("csd.sign/v1 slh-dsa-sha2-128s"), 48);
const madeKeys = new Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }>();
export function signingKey(secret: Hex): { publicKey: Uint8Array; secretKey: Uint8Array } {
  // (making the key takes a quarter of a second, and the window asks for it often)
  const id = secret.toLowerCase();
  let k = madeKeys.get(id);
  if (!k) { const g = slh_dsa_sha2_128s.keygen(signingSeed(secret)); k = { publicKey: g.publicKey, secretKey: g.secretKey }; madeKeys.set(id, k); }
  return k;
}
// The record itself, at what a record costs today
export function keyRecordAsk(secret: Hex, tip: number): Ask {
  return { app: keyRecord(signingKey(secret).publicKey, BigInt(Math.floor(tip / EPOCH_LEN)) + 10_000_000n), fee: MIN_FEE_PROPOSE, burn: 0n };
}

// The new key signs and its signature checks, on this machine, with the code that will sign for it:
// made twice from the secret with the same result, a signature under the transactions' own label
// that verifies, and that does not verify without the label. Takes a second or two.
export function signingKeyWorks(secret: Hex): boolean {
  try {
    // made a second time from the secret, not taken from what was made before
    const a = signingKey(secret), b = slh_dsa_sha2_128s.keygen(signingSeed(secret));
    if (bytesToHex(a.publicKey) !== bytesToHex(b.publicKey) || a.publicKey.length !== 32) return false;
    const digest = crypto.getRandomValues(new Uint8Array(32));
    const sig = slh_dsa_sha2_128s.sign(digest, a.secretKey, { context: TX_CONTEXT });
    return sig.length === 7856
      && slh_dsa_sha2_128s.verify(sig, digest, b.publicKey, { context: TX_CONTEXT })
      && !slh_dsa_sha2_128s.verify(sig, digest, b.publicKey);
  } catch { return false; }
}

// The same new key in the form the node's command line takes for --privkey: its 48 bytes, then
// the address it signs for (compute-substrate, src/cli/wallet.rs `Signer::parse`). From the height
// the rules change, that one line spends from this address there, so a key whose new lock was
// registered in Doorway is not tied to Doorway. It is the key itself: whoever has it has the
// address from that height on.
export const commandLineKey = (secret: Hex, address: Hex): string =>
  bytesToHex(signingSeed(secret)) + "@" + address.toLowerCase();

// Where an address stands, read from what the node says it has done:
//   "none"   no key record yet            "ours"   its key record commits to this secret's key
//   "other"  its key record commits to another key: made by another wallet that holds this key,
//            or by someone who has the key
// `sent`: whether the address has ever sent or written anything. One that has not has never shown
// its old key, and a key record would show it; it is better made shortly before the change.
// The first exact record an address made is the one that counts (before the change).
export type KeyStanding = { state: "none" | "ours" | "other"; sent: boolean; txid?: string; height?: number };
type Act = { kind: string; txid: string; height: number; domain?: string; payload_hash?: string; uri?: string; value_delta?: number | string };
export function keyStandingFrom(acts: Act[], mine: string[], secret: Hex): KeyStanding {
  const sent = acts.some(a => Number(a.value_delta ?? 0) < 0);
  const made = new Set(mine.map(t => t.toLowerCase()));
  const recs = acts
    .filter(a => a.kind === "proposal" && a.domain === KEY_TOPIC && a.uri === KEY_TEXT && made.has(String(a.txid).toLowerCase()))
    .sort((x, y) => x.height - y.height);
  if (!recs.length) return { state: "none", sent };
  const ours = bytesToHex(keyCommitment(signingKey(secret).publicKey));
  const first = recs[0];
  return { state: String(first.payload_hash).toLowerCase() === ours ? "ours" : "other", sent: true, txid: first.txid, height: first.height };
}
export async function keyStanding(node: string, address: Hex, secret: Hex): Promise<KeyStanding> {
  const api = connect({ node }).api;
  const acts = (await api.activity(address, 500)) as Act[];
  // a record in the topic shows under every address its transaction touched: only those this
  // address wrote count, which the node says per record
  const mine: string[] = [];
  for (const a of acts) {
    if (a.kind !== "proposal" || a.domain !== KEY_TOPIC) continue;
    const p = await api.proposal(a.txid as Hex).catch(() => null);
    if (p && String(p.proposer).toLowerCase() === address.toLowerCase()) mine.push(a.txid);
  }
  const st = keyStandingFrom(acts, mine, secret);
  // The node lists an address's newest 500 doings. For a busier address an older record could be
  // out of sight, so its own is looked for in the topic as well, by its commitment. (One made for
  // another key, that far back, this cannot see.)
  if (st.state === "none" && acts.length >= 500) {
    const ours = bytesToHex(keyCommitment(signingKey(secret).publicKey));
    for (const p of await api.proposalsIn(KEY_TOPIC, 500)) {
      if (p.uri !== KEY_TEXT || String(p.payload_hash).toLowerCase() !== ours) continue;
      const full = await api.proposal(p.proposal_id).catch(() => null);
      if (full && String(full.proposer).toLowerCase() === address.toLowerCase()) return { state: "ours", sent: true, txid: p.proposal_id, height: p.height };
    }
  }
  return st;
}

// The key that signs for this person's address in the next block, and the rules that block is
// under.
//   today, and for an address with no key record   the key it always was
//   from the height, once its key record is in     the new key, made from the secret
// Two things stop a write here, with words for the person, because the network would drop it:
// a first key record that still waits to be mined (what the old key signs now is gone when it
// lands), and an address that answers to a key this Doorway cannot make.
export async function signerFor(node: string, key: Hex, secret?: Hex | null): Promise<{ k: AnyKey; r: Rules | null }> {
  const net = connect({ node }), old = keyFromPrivate(hexToBytes(key));
  const r = await net.rules();
  if (!r?.newRules) return { k: old, r };
  const st = await net.api.keyState(old.addr20);
  if (!st?.key) {
    if (st?.waiting) throw new Error("Your new lock is being registered, which takes a couple of minutes. Try again when it's done.");
    return { k: old, r };
  }
  if (!secret) throw new Error("This key has a new lock, and this copy of Doorway holds only the old one. Restore your key from the backup that has both halves (128 characters).");
  const ours = signingKey(secret);
  if (bytesToHex(keyCommitment(ours.publicKey)) !== st.key.commitment) throw new Error("This key's new lock was registered by another wallet, so Doorway can't sign with it. Use the wallet that registered it.");
  return { k: { secret: ours.secretKey, pub32: ours.publicKey, addr20: old.addr20 }, r };
}

// Sign and send, through `node`. "Not enough CSD" is worded as the kit words it, so pages show
// their ways to get some.
// A write sent but not in a block yet: the coins it spends, and the change coming back. Until the
// next block the node lists neither (the coins are being spent, the change doesn't exist yet), so
// a balance read from the node alone drops to nothing after a single post and comes back two
// minutes later.
export type InFlight = { txid: string; inputs: string[]; change: number; at: number };

export async function send(node: string, key: Hex, ask: Ask, sent?: (f: InFlight) => void, secret?: Hex | null): Promise<Hex> {
  const net = connect({ node });
  const { k, r } = await signerFor(node, key, secret);
  const a = priced(ask, r);
  const { txid, tx } = await sendAs({ ...net, rules: async () => r }, k, a.app, a.fee, a.burn ?? 0n, a.pay);
  sent?.({
    txid,
    inputs: tx.inputs.map(i => `${String(i.txid).toLowerCase()}:${i.vout}`),
    change: Number(tx.outputs.filter(o => o.addr20.toLowerCase() === k.addr20.toLowerCase()).reduce((s, o) => s + o.value, 0n)) / 1e8,
    at: Date.now(),
  });
  return txid;
}

// What the key holds, counting the change of its writes that aren't in a block yet (in whole CSD):
// `now` can be spent at once, `soon` after the next block. A write still counts as on its way while
// a coin it spends is listed as being spent; once it's in a block (or was dropped) it doesn't.
export async function spendable(node: string, address: Hex, inFlight: InFlight[] = []): Promise<{ now: number; soon: number; waiting: InFlight[] }> {
  const api = connect({ node }).api;
  const [avail, all] = await Promise.all([api.utxos(address), api.utxos(address, true)]);
  const free = new Set(avail.map(u => `${u.txid.toLowerCase()}:${u.vout}`));
  const spending = new Set(all.map(u => `${u.txid.toLowerCase()}:${u.vout}`).filter(o => !free.has(o)));
  const waiting = inFlight.filter(f => Date.now() - f.at < 3600_000 && f.inputs.some(i => spending.has(i)));
  const now = Number(avail.reduce((s, u) => s + u.value, 0n)) / 1e8;
  return { now, soon: now + waiting.reduce((s, f) => s + f.change, 0), waiting };
}

// That this key controls its address, for a trade on the CSD/USDC market (the kit's top-up): CSD
// can only be delivered to it, so there's nothing to approve
export function prove(key: Hex, authHash: string) {
  const h = hexToBytes(authHash as Hex);
  if (h.length !== 32) throw new Error("bad trade");
  const priv = hexToBytes(key);
  const s = secp256k1.sign(keccak_256(concat(utf8("AON CSD/USDC: I control this CSD address for trade "), h)), priv, { lowS: true });
  return { pubKey: bytesToHex(secp256k1.getPublicKey(priv, false).slice(1)), sig: bytesToHex(concat(s.toCompactRawBytes(), new Uint8Array([27 + s.recovery]))) };
}

// A site asking to speak as this key on a topic's live channel (the kit's live.ts): what's said there
// isn't kept, costs nothing, and is passed along by the doors for a few seconds. The key stays here: the
// page makes one for the visit, and this lets that one speak for this one, under that one topic, for a
// day. What's signed is tagged for this alone, so it can never be a transaction's or a record's.
export const LIVE_HOURS = 24;
export function liveGrant(key: Hex, topic: unknown, speaker: unknown, now = Date.now()) {
  if (typeof topic !== "string" || !/^[A-Za-z0-9._:-]{1,64}$/.test(topic)) throw new Error("That isn't a topic.");
  if (typeof speaker !== "string" || !/^(0x)?0[23][0-9a-f]{64}$/i.test(speaker)) throw new Error("That isn't a key to speak with.");
  const pub33 = hexToBytes(("0x" + speaker.replace(/^0x/i, "").toLowerCase()) as Hex);
  secp256k1.ProjectivePoint.fromHex(pub33); // (throws unless it's a real one)
  return signGrant(keyFromPrivate(hexToBytes(key)), topic, pub33, Math.floor(now / 1000) + LIVE_HOURS * 3600);
}

export async function balance(node: string, address: Hex): Promise<number> {
  return connect({ node }).balance(address);
}

// A newcomer's welcome: one of the invites people left in the shared pool, onto this key
// "has": the key holds something already; "none": nobody has left an invite just now
export async function welcomeKey(node: string, address: Hex): Promise<number | "has" | "none"> {
  const net = connect({ node });
  if ((await net.api.utxos(address)).length) return "has";
  const open = await openInvites(net as any);
  while (open.length) {
    const [pick] = open.splice(Math.floor(Math.random() * open.length), 1);
    try { return (await claimInvite(net as any, pick.code, address)).csd; } catch { /* taken a moment ago */ }
  }
  return "none";
}

// The rules the next block is under, as the node says them (null: today's), for the window to
// count with.
export const rulesAt = (node: string): Promise<Rules | null> => connect({ node }).rules();
// What a post costs under those rules, in CSD: today the fixed fee of a record, and from the
// height the rules change what the node asks for a transaction.
export const postPrice = (r: Rules | null): number => Number(r?.newRules ? r.minFeeTx : MIN_FEE_PROPOSE) / 1e8;
// What an ask costs in all under those rules, in CSD: its fee as it will be paid, and whatever it
// sets aside or pays on. (One that today's rules refuse is counted as it stands.)
export function costOfAsk(ask: Ask, r: Rules | null): number {
  let a = ask;
  try { a = priced(ask, r); } catch { /* as it stands */ }
  return Number(a.fee + (a.burn ?? 0n) + (a.pay?.value ?? 0n)) / 1e8;
}

// Words for what a site asks
// (what it costs is said beside it, counted in posts: what a record costs under the rules `r`)
export function describe(ask: Ask, r: Rules | null = null): string {
  const posts = (costOfAsk(ask, r) - Number(ask.pay?.value ?? 0n) / 1e8) / postPrice(r);
  const worth = posts >= 2 ? `, ${Math.round(posts)} posts' worth` : "";
  if (isKeep(ask) && ask.app.kind === "propose") {
    // (today the fee is the first year; from the height only what is set aside counts: `priced`)
    let a = ask; try { a = priced(ask, r); } catch { /* as it stands */ }
    const years = (r?.newRules ? 0 : 1) + Number((a.burn ?? 0n) / PER_YEAR);
    return `Keep the site ${ask.app.uri.slice(7, 19)}… up for ${years} more year${years === 1 ? "" : "s"}${worth}`;
  }
  if (ask.app.kind === "propose") return `Write "${ask.app.uri.length > 140 ? ask.app.uri.slice(0, 140) + "…" : ask.app.uri}"${worth}`;
  if (ask.app.kind === "attest") return `Back a post (${ask.app.proposalId.slice(0, 10)}…)${worth}`;
  return worth.slice(2);
}

// Recommending a site in the directory: the first recommendation is a record naming it, the rest
// attest to that record (see directory.ts)
export function recommendAsk(site: { key: string; listing: string | null }, tip: number): Ask {
  if (site.listing) return { app: { kind: "attest", proposalId: site.listing as Hex, score: 1, confidence: 1 }, fee: MIN_FEE_ATTEST, burn: 0n };
  return { app: { kind: "propose", domain: DIRECTORY, uri: site.key, payloadHash: sha256d(utf8(site.key)), expiresEpoch: BigInt(Math.floor(tip / EPOCH_LEN)) + 10_000_000n }, fee: MIN_FEE_PROPOSE, burn: 0n };
}

// Pointing a name Doorway's key holds at a site: its profile record (Cairn's nprofile), which
// replaces the whole profile, so every other field is kept as it was
export function pointAsk(name: string, profile: Record<string, string>, cid: string, tip: number): Ask {
  if (!/^b[a-z2-7]{50,100}$/.test(cid)) throw new Error("That isn't a site's address.");
  const p = { ...profile, contenthash: `ipfs://${cid}` };
  const b = nameProfile({ name, p });
  return { app: { kind: "propose", domain: CAIRNX, payloadHash: hexToBytes(b.payloadHash), uri: b.uri, expiresEpoch: BigInt(Math.floor(tip / EPOCH_LEN)) + 10_000_000n }, fee: MIN_FEE_PROPOSE, burn: 0n };
}

// ── Getting a .csd name with Doorway's own key (CairnX names, sealed registration) ──
// Three records, each a little CSD: a sealed commit (the name stays hidden), the reveal within 8
// blocks of it, and, once the 8-block contest has passed, the finalize, which pays the name's fee
// for a year. About 25 minutes in all. Only the winner of a contest ever pays the fee: a finalize is
// sent only when the check says the reservation is ours (cairnx-core's finalizeWinnerCheck).
const cx = (b: { payloadHash: string; uri: string }, tip: number): AppPayload =>
  ({ kind: "propose", domain: CAIRNX, payloadHash: hexToBytes(b.payloadHash as Hex), uri: b.uri, expiresEpoch: BigInt(Math.floor(tip / EPOCH_LEN)) + 10_000_000n });
export const REVEAL_BY = REG_COMMIT_MAX_BLOCKS;                                     // blocks after the commit
export const FINALIZE_FROM = REG_COMMIT_MAX_BLOCKS + FINALIZE_TIP_MARGIN + 1;        // tip at least commit + this
export const FINALIZE_BY = REG_COMMIT_MAX_BLOCKS + REG_FINALIZE_GRACE_BLOCKS - FINALIZE_TIP_MARGIN;
// a name's fee for a year, in CSD, at about this height
export const nameFee = (name: string, tip: number) => Number(nameRegFee(name, tip + 30)) / 1e8;
export const newSalt = () => bytesToHex(crypto.getRandomValues(new Uint8Array(32))).slice(2);
export function commitAsk(name: string, salt: string, owner: Hex, tip: number): Ask {
  return { app: cx(nameCommitRecord({ commit: nameCommit(name, salt, owner) }), tip), fee: MIN_FEE_PROPOSE, burn: 0n };
}
export function revealAsk(name: string, salt: string, tip: number): Ask {
  return { app: cx(nameClaim({ name, salt }), tip), fee: MIN_FEE_PROPOSE, burn: 0n };
}
// refuses unless the reservation is ours and the finalize window is open, so the fee can't be lost
export function finalizeAsk(name: string, salt: string, st: any, me: Hex, commitHeight: number, tip: number): Ask {
  const ok = finalizeWinnerCheck(st, me, commitHeight, tip);
  if (!ok.safe) throw new Error(`FINALIZE_UNSAFE: ${ok.reason}`);
  return { app: cx(nameFinalize({ name, salt }), tip), fee: MIN_FEE_PROPOSE, burn: 0n, pay: { to: TREASURY_ADDR as Hex, value: nameRegFee(name, tip + 30) } };
}
// another year for a name, from its current end (anyone may pay it while the name is live)
export function renewAsk(name: string, tip: number): Ask {
  return { app: cx(nameRenew({ name }), tip), fee: MIN_FEE_PROPOSE, burn: 0n, pay: { to: TREASURY_ADDR as Hex, value: nameRegFee(name, tip + 30) } };
}
export const NAME_YEAR_EPOCHS = NAME_TERM_EPOCHS;
// Being shown by one of your names, in every app (kit/src/shown.ts): the name is pointed at your
// own address (Cairn's nset), the names' own way of saying "this one is me". An earlier name of
// yours that already says so would still come first, so each of those is cleared (an nset to the
// zero address, the names' way of switching), a record apiece. `mine`: the names this key could be
// shown by, first by the names' order (me.ts). The one that matters is sent first.
export function showAsAsks(name: string, me: Hex, mine: { name: string; own: boolean }[], tip: number): Ask[] {
  const i = mine.findIndex(n => n.name === name);
  if (i < 0) throw new Error("That isn't a name this key holds.");
  const set = (n: string, addr: string): Ask => ({ app: cx(nameSet({ name: n, addr }), tip), fee: MIN_FEE_PROPOSE, burn: 0n });
  return [...(mine[i].own ? [] : [set(name, me.toLowerCase())]), ...mine.slice(0, i).filter(n => n.own).map(n => set(n.name, ZERO_ADDR))];
}
// A reservation, as the network's own records say: read straight from `node` (every CairnX record
// from a little before the commit up to now, replayed by cairnx-core), not from a name server,
// which may not list a name until its registration is finished. Enough for a name that was free:
// any rival that could win had to commit within REG_COMMIT_MAX_BLOCKS before ours.
export async function reservation(node: string, name: string, commitHeight: number, tip: number): Promise<any> {
  const { eventOf, parseTx, hex } = await import("./main");
  const from = Math.max(0, commitHeight - REG_COMMIT_MAX_BLOCKS - 2);
  const r = await fetch(`${node.replace(/\/$/, "")}/events/${encodeURIComponent(CAIRNX)}/${from}/${Math.min(2000, tip - from + 1)}`, { signal: AbortSignal.timeout(30_000) });
  const j = r.ok ? await r.json() : null;
  if (!j?.ok) throw new Error("NODE_EVENTS_UNAVAILABLE");
  const events = (j.events as any[]).map(e => { try { return eventOf(e.txid, parseTx(hex(e.tx_raw)), e.height, e.pos); } catch { return null; } }).filter(Boolean);
  // (the name's own record, or none: see readName)
  const names = resolve(events as any, tip).names as Record<string, any>;
  return Object.prototype.hasOwnProperty.call(names, name) ? names[name] : undefined;
}

// the block a transaction of this key's landed in, once it has
export async function txHeight(node: string, address: Hex, txid: string): Promise<number | null> {
  const acts = await connect({ node }).api.activity(address, 60);
  const t = acts.find(x => x.txid.toLowerCase() === txid.toLowerCase());
  return t && t.height > 0 ? t.height : null;
}

// Keeping a site, with Doorway's own key (the kit's keepRecord)
export function keepAsk(cid: string, years: number, tip: number, r: Rules | null = null): Ask {
  return keepRecord(cid, years, tip, r);
}

// Every site someone keeps, read through `node`: its address -> the block it's kept until, the tip,
// and when that is as a date
const apis = new Map<string, any>();
export async function kept(node: string): Promise<{ tip: number; until: Map<string, number> }> {
  let api = apis.get(node);
  if (!api) apis.set(node, api = connect({ node }).api);
  return keptSites(api);
}
