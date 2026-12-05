// Letters: private correspondence kept by the network itself, and nothing else. Every part of a
// letter is a record on Compute Substrate, so as long as the network runs, a key can read back
// every letter it ever sent or got, from the records alone.
//
// A convention (nothing here is consensus), in two topics:
//
//   csd.letterbox  four records that open a key's letterbox: its two letter keys (X25519, and
//                  ML-KEM-768 for the day classical keys can be broken), split across records
//                  because a record holds 512 bytes. A letterbox is what lets strangers write to you.
//
//   csd.letters    two kinds of record:
//     opening      four records that start a conversation between two keys: an X25519 exchange
//                  and an ML-KEM-768 encapsulation to the other's letterbox, which together give
//                  both a shared secret (and a copy of that secret sealed for the writer, so the
//                  writer can recover it from the records too). Once per pair, either way round.
//     note         one record per part of a letter, sealed with the conversation's secret: about
//                  330 characters each, every one padded to the same size. A reply is just notes.
//
// A group is a secret shared by several keys, and its members: whoever starts it sends each member
// an invitation as a note in their own two-person conversation (flagged as one, so it's never shown
// as a letter), carrying the group's secret, its title and its members. A group's messages are notes
// sealed with its secret, and count only when a member wrote them; members are those its starter
// invited, so nobody else can add themselves.
//
// Nothing in a record says who it's to. A recipient recognises an opening by a tag only its key
// can compute, and a note by a tag only the two in the conversation can compute. Who wrote a record
// is public (the network records its writer), and so is when; who it's for and what it says aren't.
// Letters can't be unsent, and a key that leaks later opens every letter it could read.
//
// Where the letter keys come from, and why there are two kinds of letterbox and opening.
//
// At first (lb2, lo2) the letter keys were derived from Doorway's signing key. That key's public
// half is on the network with every record it signs, so whoever can one day work a signing key out
// of its public half gets the letter keys with it, ML-KEM's included, and every letter that key
// could read. The tag on an opening came from the X25519 exchange alone, so the same person could
// also tell who each conversation was with.
//
// Now (lb3, lo3) the letter keys come from a secret of their own: 32 random bytes Doorway keeps
// beside the signing key, which no public value leads to. And an opening's tag comes from both
// shared secrets, so finding one's own openings takes the ML-KEM key too. Notes are as they were:
// what seals them is the conversation's secret, and that is what changed.
//
// Old letterboxes and openings are still read, with the old keys, so nothing written before is
// lost. They stay as exposed as they were: a record can't be taken back. A conversation is opened
// the new way when both sides have a new letterbox, and written to from then on.
//
// A backup is the signing key and the secret together (wallet.ts), so it restores letters too.
import { x25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { keyFromPrivate, hexToBytes, bytesToHex, concat, utf8, sha256d, hash160, deserializeTx, EPOCH_LEN, MIN_FEE_PROPOSE, MIN_SEND, buildAppTx, buildSplitTx, type Hex, type Utxo, type AppPayload, type CsdKey } from "../../../kit/src/core";
import { connect } from "../../../kit/src/index";
import { live, liveDoors } from "../../../kit/src/live";
import { authorsAt } from "./authors";

export const LETTERBOX = "csd.letterbox";
export const LETTERS = "csd.letters";
// letters began here: nothing earlier is read
export const LETTERS_FROM = 149_000;
const URI_MAX = 512;
const CHUNK = 490;            // base64url characters of data per multi-part record, under 512 with its header
const NOTE_PLAIN = 343;       // bytes of plaintext per note: a note's uri is then within 512
const NOTE_HEAD = 17;         // message id 8, part 1, parts 1, time 6, flags 1
export const NOTE_TEXT = NOTE_PLAIN - NOTE_HEAD;

const b64u = (b: Uint8Array) => { let s = ""; for (const x of b) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const unb64u = (s: string) => { const t = s.replace(/-/g, "+").replace(/_/g, "/"); return Uint8Array.from(atob(t + "=".repeat((4 - t.length % 4) % 4)), c => c.charCodeAt(0)); };
const info = (s: string, v: 2 | 3 = 2) => utf8(`csd.letters/v${v} ${s}`);
const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);
const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const low = (a: string) => a.toLowerCase() as Hex;

async function gcm(key: Uint8Array, nonce: Uint8Array, data: Uint8Array, open: boolean): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", key as BufferSource, "AES-GCM", false, [open ? "decrypt" : "encrypt"]);
  const out = await (open ? crypto.subtle.decrypt : crypto.subtle.encrypt).call(crypto.subtle, { name: "AES-GCM", iv: nonce as BufferSource }, k, data as BufferSource);
  return new Uint8Array(out);
}

// ── Keys ───────────────────────────────────────────────────────────────────────────────────────
export type LetterKeys = { x: { secret: Uint8Array; public: Uint8Array }; kem: { secretKey: Uint8Array; publicKey: Uint8Array }; self: Uint8Array };
// `v`: 3 for a letterbox whose keys come from the secret, 2 for one from before
export type Letterbox = { x25519: Uint8Array; mlkem: Uint8Array; v: 2 | 3 };
// Who is reading or writing: Doorway's signing key, and its secret (none in a Doorway from before
// there was one). A bare key is taken as a key with no secret.
export type Me = { key: Hex; secret?: Hex | null };
const meOf = (m: Hex | Me): Me => typeof m === "string" ? { key: m } : m;
const addrOf = (m: Me) => low(keyFromPrivate(hexToBytes(m.key)).addr20);

const keysFrom = (root: Hex, v: 2 | 3): LetterKeys => {
  const seed = hkdf(sha256, hexToBytes(root), utf8("csd.letters"), info("keys", v), 128);
  const xs = seed.slice(0, 32);
  return { x: { secret: xs, public: x25519.getPublicKey(xs) }, kem: ml_kem768.keygen(seed.slice(32, 96)), self: seed.slice(96, 128) };
};
// The letter keys from before, derived from the signing key: for reading what was sent to them
export const letterKeys = (key: Hex): LetterKeys => keysFrom(key, 2);
// The letter keys now, derived from the secret and from nothing else
export const letterKeys3 = (secret: Hex): LetterKeys => keysFrom(secret, 3);

// ── Records: what goes in a uri ────────────────────────────────────────────────────────────────
// a multi-part record: <kind>.<group>.<part>.<parts>.<data>
function parts(kind: string, group: string, data: Uint8Array): string[] {
  const s = b64u(data), n = Math.ceil(s.length / CHUNK);
  return Array.from({ length: n }, (_, i) => `${kind}.${group}.${i}.${n}.${s.slice(i * CHUNK, (i + 1) * CHUNK)}`);
}
const PART = /^(lb2|lo2|lb3|lo3)\.([A-Za-z0-9_-]{11})\.(\d)\.(\d)\.([A-Za-z0-9_-]+)$/;

export type Rec = { id: string; proposer: Hex; uri: string; height: number; pos: number };

// the parts of each group, put back together, from records by one writer
function joined(recs: Rec[], kind: string): { proposer: Hex; group: string; data: Uint8Array; height: number; pos: number }[] {
  const groups = new Map<string, { proposer: Hex; group: string; n: number; got: Map<number, string>; height: number; pos: number }>();
  for (const r of recs) {
    const m = PART.exec(r.uri);
    if (!m || m[1] !== kind) continue;
    const k = `${r.proposer}|${m[2]}`, n = Number(m[4]);
    const g = groups.get(k) ?? { proposer: r.proposer, group: m[2], n, got: new Map(), height: 0, pos: 0 };
    if (g.n !== n) continue;
    if (!g.got.has(Number(m[3]))) g.got.set(Number(m[3]), m[5]);
    if (r.height > g.height || (r.height === g.height && r.pos > g.pos)) { g.height = r.height; g.pos = r.pos; }
    groups.set(k, g);
  }
  const out = [];
  for (const g of groups.values()) {
    if (g.got.size !== g.n) continue;
    try { out.push({ proposer: g.proposer, group: g.group, data: unb64u(Array.from({ length: g.n }, (_, i) => g.got.get(i)!).join("")), height: g.height, pos: g.pos }); } catch {}
  }
  return out;
}

// A letterbox: its records. With a secret it's the new kind, with its keys from the secret; given
// letter keys as they were (or a bare signing key), the kind from before.
export function letterboxUris(who: LetterKeys | Hex | Me): string[] {
  if (typeof who !== "string" && "x" in who) return parts("lb2", b64u(rand(8)), concat(who.x.public, who.kem.publicKey));
  const m = meOf(who), k = m.secret ? letterKeys3(m.secret) : letterKeys(m.key);
  return parts(m.secret ? "lb3" : "lb2", b64u(rand(8)), concat(k.x.public, k.kem.publicKey));
}
// Every key's letterbox, from csd.letterbox records: its newest of the new kind if it has one, else
// its newest from before
export function letterboxes(recs: Rec[]): Map<Hex, Letterbox> {
  const out = new Map<Hex, Letterbox & { at: number }>();
  for (const v of [2, 3] as const) for (const g of joined(recs, `lb${v}`)) {
    if (g.data.length !== 32 + 1184) continue;
    const at = g.height * 1e6 + g.pos, had = out.get(g.proposer);
    if (!had || had.v < v || (had.v === v && had.at < at)) out.set(g.proposer, { x25519: g.data.slice(0, 32), mlkem: g.data.slice(32), v, at });
  }
  return new Map([...out].map(([a, b]) => [a, { x25519: b.x25519, mlkem: b.mlkem, v: b.v }]));
}

// Keys with a letterbox on its way: some of its records are in blocks, not yet all
export function letterboxesComing(recs: Rec[]): Set<Hex> {
  const done = letterboxes(recs), out = new Set<Hex>();
  for (const r of recs) if (/^lb[23]\./.test(r.uri) && !done.has(r.proposer)) out.add(r.proposer);
  return out;
}

// A conversation between two keys: who started it, who it's with, and the secret they share
// `v`: 3 for a conversation opened the new way (its secret hangs on the two secrets, not on a signing key)
export type Conversation = { id: string; a: Hex; b: Hex; secret: Uint8Array; height: number; v?: 3; group?: { title: string; members: Hex[]; by: Hex; prev?: string } };

const secretOf = (xs: Uint8Array, ks: Uint8Array, group: string, a: Hex, b: Hex, v: 2 | 3 = 2) =>
  hkdf(sha256, concat(xs, ks), utf8(group), info(`conversation ${low(a)} ${low(b)}`, v), 32);
// The tag that lets the one it's for recognise an opening. Before: from the X25519 secret alone.
// Now: from both shared secrets, so it takes the ML-KEM key to compute as well.
const openingTag = (xs: Uint8Array, ks: Uint8Array, v: 2 | 3) =>
  v === 3 ? hkdf(sha256, concat(xs, ks), undefined, info("opening tag", 3), 9) : hkdf(sha256, xs, undefined, info("opening tag"), 9);

// Starting a conversation with `to`: its records, and the conversation (for the notes that follow).
// The new way when their letterbox is the new kind; to a letterbox from before, as before.
export async function openingUris(who: Hex | Me, to: Hex, box: Letterbox): Promise<{ uris: string[]; conversation: Conversation }> {
  const m = meOf(who), me = addrOf(m), group = b64u(rand(8));
  if (box.v === 3 && !m.secret) throw new Error("That letterbox is a newer kind than this Doorway can write to.");
  const v = box.v === 3 ? 3 : 2, k = v === 3 ? letterKeys3(m.secret!) : letterKeys(m.key);
  const es = x25519.utils.randomPrivateKey(), eph = x25519.getPublicKey(es);
  const xs = x25519.getSharedSecret(es, box.x25519);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(box.mlkem);
  const secret = secretOf(xs, sharedSecret, group, me, low(to), v);
  // the secret, and who it's with, sealed for the writer: recoverable from the records with the
  // writer's own letter keys alone
  const n = rand(12), mine = concat(n, await gcm(k.self, n, concat(secret, hexToBytes(low(to))), false));
  // eph 32 | tag 9 | sealed for the writer 80 | ML-KEM ciphertext 1088
  return { uris: parts(`lo${v}`, group, concat(eph, openingTag(xs, sharedSecret, v), mine, cipherText)), conversation: { id: group, a: me, b: low(to), secret, height: 0, ...(v === 3 ? { v: 3 as const } : {}) } };
}

// What an opening someone else wrote turned out to be for these letter keys: a conversation's
// secret, or nothing. Kept, because the new kind takes an ML-KEM decapsulation to tell, for every
// opening on the network, each time the letters are read.
const tried = new Map<string, Uint8Array | null>();

// The conversations this key is in, from csd.letters records: those it started (its own sealed
// copy of the secret) and those started with it (its keys, then its tag), of both kinds
export async function conversations(who: Hex | Me, recs: Rec[]): Promise<Conversation[]> {
  const m = meOf(who), me = addrOf(m), out: Conversation[] = [];
  for (const v of [2, 3] as const) {
    if (v === 3 && !m.secret) continue;
    const k = v === 3 ? letterKeys3(m.secret!) : letterKeys(m.key), mark = b64u(k.x.public);
    for (const g of joined(recs, `lo${v}`)) {
      if (g.data.length !== 32 + 9 + 80 + 1088) continue;
      const eph = g.data.slice(0, 32), tag = g.data.slice(32, 41), mine = g.data.slice(41, 121), ct = g.data.slice(121);
      const more = v === 3 ? { v: 3 as const } : {};
      try {
        if (g.proposer === me) {
          const opened = await gcm(k.self, mine.slice(0, 12), mine.slice(12), true);
          out.push({ id: g.group, a: me, b: low(bytesToHex(opened.slice(32, 52))), secret: opened.slice(0, 32), height: g.height, ...more });
          continue;
        }
        const at = `${mark}|${g.proposer}|${g.group}|${b64u(sha256(g.data))}`;
        let secret = tried.get(at);
        if (secret === undefined) {
          secret = null;
          const xs = x25519.getSharedSecret(k.x.secret, eph);
          if (v === 2) { if (eq(openingTag(xs, xs, 2), tag)) secret = secretOf(xs, ml_kem768.decapsulate(ct, k.kem.secretKey), g.group, g.proposer, me); }
          else { const ks = ml_kem768.decapsulate(ct, k.kem.secretKey); if (eq(openingTag(xs, ks, 3), tag)) secret = secretOf(xs, ks, g.group, g.proposer, me, 3); }
          if (tried.size > 50_000) tried.clear();
          tried.set(at, secret);
        }
        if (secret) out.push({ id: g.group, a: g.proposer, b: me, secret, height: g.height, ...more });
      } catch {}
    }
  }
  return out;
}

// The conversation to write to `addr` in, among those this key is in. One opened the new way if
// there is one. None, so that a new one is opened, when the only ones are from before and both
// sides now have a new letterbox (`box` is theirs). Otherwise the oldest.
export function pairWith(who: Hex | Me, convs: Conversation[], addr: Hex, box?: Letterbox): Conversation | undefined {
  const a = low(addr), all = convs.filter(c => !c.group && (c.a === a || c.b === a)).sort((x, y) => x.height - y.height);
  return all.find(c => c.v === 3) ?? (meOf(who).secret && box?.v === 3 ? undefined : all[0]);
}

// ── Notes ──────────────────────────────────────────────────────────────────────────────────────
// `name` is the name the writer says is theirs, sealed in the letter with the rest; it's only a
// claim until the reader checks that the name's holder is the key that wrote it (Doorway does)
export type Letter = { id: string; conversation: string; from: Hex; to: Hex; at: number; subject: string; body: string; re?: string; name?: string; height: number; group?: string };

const noteKey = (c: Conversation) => hkdf(sha256, c.secret, undefined, info("note"), 32);
const noteTag = (c: Conversation, nonce: Uint8Array) => hkdf(sha256, c.secret, nonce, info("note tag"), 9);
const NOTE = /^ln2\.([A-Za-z0-9_-]{12})\.([A-Za-z0-9_-]+)$/;

// What makes a letter this letter: its id and when it was written. Made once, so the records and
// the copy said at once (below, Live) are the same letter.
export type Stamp = { id: Uint8Array; at: number };
export const newStamp = (): Stamp => ({ id: rand(8), at: Date.now() });
export type Writing = { subject: string; body: string; re?: string; name?: string; invite?: boolean };

// A letter as its notes, before they're sealed: each NOTE_PLAIN bytes, about 330 characters
function notePlains(letter: Writing, stamp: Stamp): Uint8Array[] {
  const re = letter.re && /^[0-9a-f]{16}$/.test(letter.re) ? hexToBytes(`0x${letter.re}`) : null;
  const clean = (t: string) => t.replace(/[\u0000\u001f]/g, " ");
  const name = letter.name && /^[a-z0-9-]{1,32}$/.test(letter.name) ? letter.name : "";
  const text = utf8(`${name ? name + "\u001e" : ""}${clean(letter.subject).replace(/\u001e/g, " ")}\u001f${letter.body.replace(/\u0000/g, "")}`);
  const room0 = NOTE_TEXT - (re ? 8 : 0);
  const chunks: Uint8Array[] = [text.slice(0, room0)];
  for (let o = room0; o < text.length; o += NOTE_TEXT) chunks.push(text.slice(o, o + NOTE_TEXT));
  if (chunks.length > 99) throw new Error("That letter is too long.");
  const { id, at } = stamp, out: Uint8Array[] = [];
  for (let i = 0; i < chunks.length; i++) {
    const plain = new Uint8Array(NOTE_PLAIN);
    plain.set(id, 0); plain[8] = i; plain[9] = chunks.length;
    for (let j = 0, t = at; j < 6; j++, t = Math.floor(t / 256)) plain[10 + j] = t % 256;
    plain[16] = i === 0 ? (re ? 1 : 0) | (name ? 2 : 0) | (letter.invite ? 4 : 0) : 0;
    let o = NOTE_HEAD;
    if (i === 0 && re) { plain.set(re, o); o += 8; }
    plain.set(chunks[i], o);
    out.push(plain);
  }
  return out;
}

// A letter in a conversation: one record per ~330 characters
export async function noteUris(c: Conversation, letter: Writing, stamp: Stamp = newStamp()): Promise<string[]> {
  const k = noteKey(c), out: string[] = [];
  for (const plain of notePlains(letter, stamp)) {
    const nonce = rand(12);
    const sealed = concat(nonce, await gcm(k, nonce, plain, false));
    out.push(`ln2.${b64u(noteTag(c, nonce))}.${b64u(sealed)}`);
  }
  return out;
}

// The letters in these conversations, from csd.letters records, put together from their parts.
// A note counts only when its writer is one of the conversation's two keys.
export async function letters(convs: Conversation[], recs: Rec[]): Promise<Letter[]> {
  return (await notes(convs, recs)).filter(l => !l.invite).map(({ invite, ...l }) => l);
}
type Msgs = Map<string, { c: Conversation; from: Hex; n: number; at: number; re?: string; named: boolean; invite: boolean; got: Map<number, Uint8Array>; height: number }>;
// One opened note, taken into the letters being put together: counted only when its writer is in
// the conversation, and fits what's already there of the same letter
function takeNote(msgs: Msgs, c: Conversation, from: Hex, plain: Uint8Array, height: number): void {
  if (c.group ? !c.group.members.includes(from) : from !== c.a && from !== c.b) return;
  if (plain.length < NOTE_HEAD) return;
  const id = `${c.id}.${bytesToHex(plain.slice(0, 8)).slice(2)}`;
  const i = plain[8], n = plain[9];
  let at = 0; for (let j = 5; j >= 0; j--) at = at * 256 + plain[10 + j];
  const g = msgs.get(id) ?? { c, from, n, at, re: undefined as string | undefined, named: false, invite: false, got: new Map<number, Uint8Array>(), height };
  if (g.from !== from || g.n !== n || i >= n) return;
  let o = NOTE_HEAD;
  if (i === 0 && plain[16] & 1) { g.re = bytesToHex(plain.slice(o, o + 8)).slice(2); o += 8; }
  if (i === 0 && plain[16] & 2) g.named = true;
  if (i === 0 && plain[16] & 4) g.invite = true;
  let end = plain.length; while (end > o && plain[end - 1] === 0) end--;
  g.got.set(i, plain.slice(o, end));
  g.height = Math.max(g.height, height);
  msgs.set(id, g);
}
async function notes(convs: Conversation[], recs: Rec[]): Promise<(Letter & { invite: boolean })[]> {
  const keys = convs.map(c => ({ c, k: noteKey(c) }));
  const msgs: Msgs = new Map();
  for (const r of recs) {
    const m = NOTE.exec(r.uri);
    if (!m) continue;
    let sealed: Uint8Array, tag: Uint8Array;
    try { sealed = unb64u(m[2]); tag = unb64u(m[1]); } catch { continue; }
    if (sealed.length < 12 + 16) continue;
    const nonce = sealed.slice(0, 12);
    for (const { c, k } of keys) {
      if (!eq(noteTag(c, nonce), tag)) continue;
      let plain: Uint8Array;
      try { plain = await gcm(k, nonce, sealed.slice(12), true); } catch { break; }
      takeNote(msgs, c, r.proposer, plain, r.height);
      break;
    }
  }
  return whole(msgs);
}
// the letters all of whose notes are there
function whole(msgs: Msgs): (Letter & { invite: boolean })[] {
  const out: (Letter & { invite: boolean })[] = [];
  for (const [id, g] of msgs) {
    if (g.got.size !== g.n) continue;
    let text = new TextDecoder().decode(concat(...Array.from({ length: g.n }, (_, i) => g.got.get(i)!)));
    let name: string | undefined;
    if (g.named) { const e = text.indexOf("\u001e"); if (e > 0 && /^[a-z0-9-]{1,32}$/.test(text.slice(0, e))) name = text.slice(0, e); if (e >= 0) text = text.slice(e + 1); }
    const cut = text.indexOf("\u001f");
    const other = g.from === g.c.a ? g.c.b : g.c.a;
    out.push({ id, conversation: g.c.id, from: g.from, to: g.c.group ? g.from : other, at: g.at, subject: cut < 0 ? "" : text.slice(0, cut), body: cut < 0 ? text : text.slice(cut + 1), ...(g.re ? { re: g.re } : {}), ...(name ? { name } : {}), ...(g.c.group ? { group: g.c.id } : {}), invite: g.invite, height: g.height });
  }
  return out.sort((a, b) => b.at - a.at);
}
// ── Live: a letter shown at once, while its records settle ────────────────────────────────────
// A record takes a block to land. So that a letter reaches whoever has Doorway open in about a
// second, the same letter is also said on the doors' live channel (kit/src/live.ts), which passes
// things along for a few seconds and keeps nothing. The record is still the letter: the live copy
// is shown as not yet kept, and is the same letter (same id) once its records are read.
//
// It gives away nothing the records don't, and less:
//   - One channel for everyone's letters, LIVE_TOPIC. Everyone listens to all of it and opens only
//     what's theirs, exactly as with the records, so a door can't tell who a piece is for, or that
//     two people are in a conversation.
//   - Every piece is sealed with the conversation's secret, under a key and tag of its own, with a
//     fresh nonce: it shares no bytes with the records, so it can't be matched to them.
//   - It's said with a key made for that one letter and thrown away. Who really wrote it is inside
//     the seal: their own key's signature over what's said, bound to this conversation, so nobody
//     in a group can speak as someone else, and it means nothing anywhere else.
//   - Every piece is the same size, LIVE_TEXT_MAX characters.
// What a door still sees is an internet address sending or listening, as it does when a record is
// sent or read through it. A letter too long for LIVE_PIECES_MAX pieces isn't said live at all.
export const LIVE_TOPIC = "csd.letters.live";
const LIVE_RAW = 192;                    // bytes in a piece: 256 characters of base64url
const LIVE_ROOM = LIVE_RAW - 8;          // of them the letter's: after bundle 6, piece 1, pieces 1
export const LIVE_PIECES_MAX = 24;
export const LIVE_FRESH_MS = 10 * 60_000; // a live copy older or newer than this by its own time isn't shown
const liveKey = (c: Conversation) => hkdf(sha256, c.secret, undefined, info("live"), 32);
const liveTag = (c: Conversation, nonce: Uint8Array) => hkdf(sha256, c.secret, nonce, info("live tag"), 9);
// what the writer's signature signs: this conversation (its id, and a value only its members can
// compute) and exactly these notes. Tagged, so it can never be a transaction's or a live message's.
function liveDigest(c: Conversation, body: Uint8Array): Uint8Array {
  const t = sha256(utf8("CSD_LETTER_LIVE_V1"));
  return sha256d(sha256(concat(t, t, hkdf(sha256, c.secret, undefined, info("live bind"), 32), sha256(utf8(c.id)), sha256(body))));
}
const trimmed = (plain: Uint8Array) => { let end = plain.length; while (end > NOTE_HEAD && plain[end - 1] === 0) end--; return plain.slice(0, end); };
// a key for saying one letter live, and nothing else
export const liveSpeaker = (): CsdKey => keyFromPrivate(rand(32));

// The pieces to say for a letter: each LIVE_TEXT_MAX characters. None when it's too long to say live.
export async function liveSaid(c: Conversation, who: Hex | Me, letter: Writing, stamp: Stamp): Promise<string[]> {
  const notes = notePlains(letter, stamp).map(trimmed);
  const body = concat(Uint8Array.of(notes.length), ...notes.flatMap(n => [Uint8Array.of(n.length & 255, n.length >> 8), n]));
  const sig = secp256k1.sign(liveDigest(c, body), hexToBytes(meOf(who).key), { lowS: true });
  const nonce = rand(12);
  const sealed = concat(liveTag(c, nonce), nonce, await gcm(liveKey(c), nonce, concat(sig.toCompactRawBytes(), Uint8Array.of(sig.recovery), body), false));
  const wire = concat(Uint8Array.of(sealed.length & 255, sealed.length >> 8), sealed);
  const n = Math.ceil(wire.length / LIVE_ROOM);
  if (n > LIVE_PIECES_MAX) return [];
  const bundle = rand(6);
  return Array.from({ length: n }, (_, i) => {
    const piece = rand(LIVE_RAW); // (what's left of the last piece stays random)
    piece.set(bundle, 0); piece[6] = i; piece[7] = n;
    piece.set(wire.slice(i * LIVE_ROOM, (i + 1) * LIVE_ROOM), 8);
    return b64u(piece);
  });
}

// Hearing: pieces are put back together as they come, and a whole one is opened if it's for one of
// `convs`. Gives the letters it held, as `letters` would from their records (never an invitation,
// and never one whose own time is far from now). Pieces of a letter that never completes are let go.
export function liveReader() {
  const partial = new Map<string, { n: number; got: Map<number, Uint8Array>; at: number }>();
  return async function hear(text: string, convs: Conversation[], now = Date.now()): Promise<Letter[]> {
    if (text.length !== 256) return [];
    let piece: Uint8Array; try { piece = unb64u(text); } catch { return []; }
    if (piece.length !== LIVE_RAW) return [];
    const id = b64u(piece.slice(0, 6)), i = piece[6], n = piece[7];
    if (!n || n > LIVE_PIECES_MAX || i >= n) return [];
    for (const [k, p] of partial) if (now - p.at > 30_000) partial.delete(k);
    if (partial.size > 2000 && !partial.has(id)) return [];
    const p = partial.get(id) ?? { n, got: new Map<number, Uint8Array>(), at: now };
    if (p.n !== n) return [];
    p.got.set(i, piece.slice(8)); partial.set(id, p);
    if (p.got.size !== n) return [];
    partial.delete(id);
    const wire = concat(...Array.from({ length: n }, (_, j) => p.got.get(j)!));
    const len = wire[0] | (wire[1] << 8);
    if (len < 9 + 12 + 16 + 65 + 1 || 2 + len > wire.length) return [];
    const tag = wire.slice(2, 11), nonce = wire.slice(11, 23), sealed = wire.slice(23, 2 + len);
    // (a conversation that opens it but whose members didn't write it is passed over: the next is tried)
    next: for (const c of convs) {
      if (!eq(liveTag(c, nonce), tag)) continue;
      let open: Uint8Array;
      try { open = await gcm(liveKey(c), nonce, sealed, true); } catch { continue; }
      const body = open.slice(65);
      let from: Hex;
      try { from = low(bytesToHex(hash160(secp256k1.Signature.fromCompact(open.slice(0, 64)).addRecoveryBit(open[64]).recoverPublicKey(liveDigest(c, body)).toRawBytes(true)))); } catch { continue; }
      const msgs: Msgs = new Map();
      let o = 1;
      for (let k = 0; k < body[0]; k++) {
        if (o + 2 > body.length) continue next;
        const l = body[o] | (body[o + 1] << 8); o += 2;
        if (l < NOTE_HEAD || l > NOTE_PLAIN || o + l > body.length) continue next;
        takeNote(msgs, c, from, body.slice(o, o + l), 0);
        o += l;
      }
      const got = whole(msgs);
      if (!got.length) continue;
      return got.filter(l => !l.invite && Math.abs(now - l.at) <= LIVE_FRESH_MS).map(({ invite, ...l }) => l);
    }
    return [];
  };
}
// the doors that pass live things along, and the channel itself (kit/src/live.ts)
export const liveDoorsFor = (node: string, also: string[] = []) => liveDoors(connect({ node }), { also });
export { live };

// ── The diary ─────────────────────────────────────────────────────────────────────────────────
// Entries only their writer can read: notes (as above) in a conversation with themselves. They sit
// among letters, the same size and shape, so nobody can tell a diary entry from a letter; with only
// the backup and the records, every entry comes back.
//
// The diary's secret came from the signing key at first (info "csd.letters/v2 diary", salt
// "csd.letters", 32 bytes), which left it open to whoever works that key out of its public half.
// With a secret, it comes from the secret (info "csd.letters/v3 diary"). `diary` is the one to
// write in; `diaries` are the ones to read: that one, and the one from before.
const diaryOf = (m: Me, v: 2 | 3): Conversation =>
  ({ id: "diary", a: addrOf(m), b: addrOf(m), secret: hkdf(sha256, hexToBytes(v === 3 ? m.secret! : m.key), utf8("csd.letters"), info("diary", v), 32), height: 0, ...(v === 3 ? { v: 3 as const } : {}) });
export function diary(who: Hex | Me): Conversation {
  const m = meOf(who);
  return diaryOf(m, m.secret ? 3 : 2);
}
export function diaries(who: Hex | Me): Conversation[] {
  const m = meOf(who);
  return m.secret ? [diaryOf(m, 3), diaryOf(m, 2)] : [diaryOf(m, 2)];
}

// ── Groups ─────────────────────────────────────────────────────────────────────────────────────
export const GROUP_MAX = 12;
const GROUP_ID = /^[A-Za-z0-9_-]{11}$/;

// A new group: its id and secret (members are given them by invitations). `prev`: the group this
// one continues from, when it carries on without someone (nobody is ever taken out of a group: what
// they read, they read; a group carries on as a new one instead)
export function newGroup(who: Hex | Me, title: string, members: Hex[], prev?: string): Conversation {
  const me = addrOf(meOf(who));
  const all = [...new Set([me, ...members.map(low)])];
  if (all.length < 2) throw new Error("A group needs someone besides you.");
  if (all.length > GROUP_MAX) throw new Error(`A group holds up to ${GROUP_MAX} people.`);
  return { id: b64u(rand(8)), a: me, b: me, secret: rand(32), height: 0, group: { title: title.replace(/[\u0000-\u001f|]/g, " ").trim().slice(0, 60), members: all, by: me, ...(prev && GROUP_ID.test(prev) ? { prev } : {}) } };
}

// The invitation to `g`, as a note in a two-person conversation with one of its members
export const inviteUris = (pair: Conversation, g: Conversation, name?: string) =>
  noteUris(pair, { subject: "", body: `G1|${g.id}|${b64u(g.secret)}|${g.group!.title}|${g.group!.members.join(",")}${g.group!.prev ? `|${g.group!.prev}` : ""}`, name, invite: true });

// The groups this key is in, from the invitations in its two-person conversations. A group is its
// starter's: members are the union of the lists in invitations its starter wrote, and an invitation
// from anyone else (to a group they didn't start) is ignored.
export async function groups(pairs: Conversation[], recs: Rec[]): Promise<Conversation[]> {
  const found = new Map<string, Conversation>();
  const all = (await notes(pairs, recs)).filter(l => l.invite).sort((a, b) => a.height - b.height);
  for (const l of all) {
    const m = /^G1\|([A-Za-z0-9_-]{11})\|([A-Za-z0-9_-]{43})\|([^|]*)\|((?:0x[0-9a-f]{40},?)+)(?:\|([A-Za-z0-9_-]{11}))?$/.exec(l.body);
    if (!m || !GROUP_ID.test(m[1])) continue;
    let secret: Uint8Array; try { secret = unb64u(m[2]); } catch { continue; }
    if (secret.length !== 32) continue;
    const members = m[4].split(",").filter(Boolean).map(low);
    if (!members.includes(l.from)) continue;
    const had = found.get(m[1]);
    if (!had) { found.set(m[1], { id: m[1], a: l.from, b: l.from, secret, height: l.height, group: { title: m[3], members: members.slice(0, GROUP_MAX), by: l.from, ...(m[5] ? { prev: m[5] } : {}) } }); continue; }
    if (had.group!.by !== l.from || !eq(had.secret, secret)) continue;
    had.group!.members = [...new Set([...had.group!.members, ...members])].slice(0, GROUP_MAX);
    if (m[3]) had.group!.title = m[3];
  }
  return [...found.values()];
}

// a letter's short id, as a reply refers to it
export const shortId = (l: Letter) => l.id.split(".")[1];

// ── On the network ─────────────────────────────────────────────────────────────────────────────
async function getJson(url: string, ms = 60_000): Promise<any> {
  const r = await fetch(url, { signal: AbortSignal.timeout(ms) });
  if (!r.ok) throw new Error(`NODE_${r.status}`);
  return r.json();
}

// A topic's records from `from` to the tip, each checked: its transaction decodes, and its
// signature is the one the network takes for its writer (so a node or door passing them on can
// leave records out, but can't forge one). Who the writer is: authors.ts.
export async function records(node: string, topic: string, from: number, tip: number): Promise<Rec[]> {
  const who = await authorsAt(node);
  if (who.readTo < tip) throw new Error("This node can't list records (it needs a newer version).");
  const out: Rec[] = [], froms: number[] = [];
  for (let f = from; f <= tip; f += 2000) froms.push(f);
  for (let i = 0; i < froms.length; i += 6) {
    const got = await Promise.all(froms.slice(i, i + 6).map(f => getJson(`${node}/events/${encodeURIComponent(topic)}/${f}/2000`)));
    for (const j of got) {
      if (!j?.ok) throw new Error("This node can't list records (it needs a newer version).");
      for (const e of j.events ?? []) {
        try {
          const tx = deserializeTx(hexToBytes(String(e.tx_raw).replace(/^(0x)?/, "0x") as Hex));
          if (tx.app.kind !== "propose" || tx.app.domain !== topic) continue;
          const at = { height: Number(e.height), pos: Number(e.pos ?? 0), author: e.author };
          if (at.height > who.readTo) continue;
          const by = who.of(tx, at);
          if (!by) continue;
          out.push({ id: String(e.txid).toLowerCase(), proposer: low(by), uri: tx.app.uri, height: at.height, pos: at.pos });
        } catch {}
      }
    }
  }
  return out;
}

import { signerFor, priced, postPrice } from "./wallet";
export type Ask = { app: AppPayload; fee: bigint };
export const recordAsk = (topic: string, uri: string, tip: number): Ask => {
  if (utf8(uri).length > URI_MAX) throw new Error("RECORD_TOO_LONG");
  return { app: { kind: "propose", domain: topic, uri, payloadHash: sha256d(utf8(uri)), expiresEpoch: BigInt(Math.floor(tip / EPOCH_LEN)) + 10_000_000n }, fee: MIN_FEE_PROPOSE };
};

// What writing these records costs, in CSD (each record's fee; the coins made for them come back)
export const costOf = (n: number, r: Parameters<typeof postPrice>[0] = null) => n * postPrice(r);

// Several records, written as quickly as the network allows. The first also splits off a coin for
// each of the others, so they all go in the next block (a key can't spend change before it's in a
// block, so one record after another would take a block each). `step` says how it's going.
export async function writeAll(node: string, key: Hex, asked: Ask[], step: (s: string) => void = () => {}, sent?: (f: { txid: string; inputs: string[]; change: number; at: number }) => void, secret?: Hex | null): Promise<string[]> {
  // (the key that signs in the next block and what each record pays under its rules: wallet.ts)
  const net = connect({ node }), { k, r } = await signerFor(node, key, secret);
  const asks = asked.map(a => priced(a, r));
  const each = asks.slice(1).reduce((m, a) => (a.fee > m ? a.fee : m), 0n) + MIN_SEND;
  const need = asks.reduce((s, a) => s + a.fee, 0n) + MIN_SEND * BigInt(asks.length);
  const utxos: Utxo[] = await net.api.utxos(k.addr20);
  if (utxos.reduce((s, u) => s + u.value, 0n) < need) throw new Error(`Not enough CSD at ${k.addr20}: this needs ${Number(need) / 1e8} CSD.`);
  const note = (tx: any, txid: string) => sent?.({ txid, inputs: tx.inputs.map((i: any) => `${String(i.txid).toLowerCase()}:${i.vout}`), change: Number(tx.outputs.filter((o: any) => low(o.addr20) === low(k.addr20)).reduce((s: bigint, o: any) => s + o.value, 0n)) / 1e8, at: Date.now() });
  const ids: string[] = [];
  // the first record, and a coin for each of the rest
  const first = asks.length > 1
    ? buildSplitTx(utxos, k, asks.slice(1).map(() => ({ to: k.addr20, value: each })), asks[0].fee, asks[0].app, r)
    : buildAppTx(utxos, k, asks[0].app, asks[0].fee, r);
  const firstId = (await net.api.submit(first)).toLowerCase();
  note(first, firstId); ids.push(firstId);
  if (asks.length === 1) return ids;
  step(`On its way: the rest follows in a minute or two…`);
  // the coins it made, once they're in a block
  let coins: Utxo[] = [];
  for (let t = 0; t < 40; t++) {
    coins = (await net.api.utxos(k.addr20)).filter(u => u.txid.toLowerCase() === firstId && u.value === each);
    if (coins.length >= asks.length - 1) break;
    await new Promise(r => setTimeout(r, 15_000));
  }
  if (coins.length < asks.length - 1) throw new Error("It's on its way, and the rest is slow to follow. Doorway finishes sending it by itself.");
  for (let i = 1; i < asks.length; i++) {
    const tx = buildAppTx([coins[i - 1]], k, asks[i].app, asks[i].fee, r);
    const id = (await net.api.submit(tx)).toLowerCase();
    note(tx, id); ids.push(id);
    step(`Sent ${i + 1} of ${asks.length}…`);
  }
  return ids;
}
