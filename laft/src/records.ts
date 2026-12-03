// Cartridges and scores as records. A record holds 512 bytes at most; longer ones run on to more pages.
//
//   cartridge:  5c1|<title>|<parent id or ->|<pages>|<code…>        under the topic "laft.programs"
//   more code:  5c1+|<id of the first page>|<page>|<…code>
//   a score:    5s1|<cartridge id>|<seed block>|<frames>|<score>|<inputs…>   under "laft.scores"
//   more inputs: 5s1+|<id of the first page>|<page>|<…inputs>
//
// A cartridge's id is its first page's record id. The code is the rest of the record after the fourth
// "|", so code can use | itself. Inputs are the buttons held on each frame, as changes: a run of
// characters for how many frames since the last change (base 64, "_" meaning "and 63 more"), then one
// for the six buttons now held.
//
//   a message:  5m1|[12,7,"hi"]        under the topic "laft.m.<the first 16 hex of the cartridge's id>"
//
// A message to a shared program is a short list of numbers and strings: what its m() is called with.
// Numbers are written plainly (no exponents, six decimals at most), so every machine reads the same.
// (Cartridges are kept under a topic named after the machine they're written for, "laft.programs.<the
// machine's fingerprint>": the page knows that name, the machine can't know its own. See engine.ts.)
import { replay } from "./machine.ts";
import type { Val, Resolve } from "./lang.ts";
export const SCORES = "laft.scores";
export const MAX = 512, MAX_PAGES = 8;
// a record, as the network lists it: who wrote it, and the block it's in (one still on its way has none yet)
export type Row = { id: string; text: string; by: string; height: number; time: number; pending: boolean };
// the order everything is read in: by block, then by record id; what hasn't landed comes last
export const inOrder = (rows: Row[]) => rows.slice().sort((a, b) => (a.pending ? 1 : 0) - (b.pending ? 1 : 0) || a.height - b.height || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
// put a record back together from its pages: each page is the first one its writer wrote for that place.
// `whole`: the block its last page landed in, which is when it was all there
function assemble(rs: Row[], tag: "5c1+" | "5s1+", head: Row, pages: number, first: string): { text: string; whole: number } | null {
  let text = first, whole = head.height;
  for (let i = 1; i < pages; i++) {
    const p = rs.find(r => { if (r.by !== head.by) return false; const m = readMore(r.text, tag); return !!m && m.head === head.id && m.page === i; });
    if (!p) return null;
    text += readMore(p.text, tag)!.text; whole = Math.max(whole, p.height);
  }
  return { text, whole };
}
const ABC = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const bytes = (s: string) => new TextEncoder().encode(s).length;
export const byteLen = bytes;
export const cleanTitle = (s: string) => s.replace(/[|\n\r]/g, " ").replace(/\s+/g, " ").trim().slice(0, 24) || "untitled";

// split text into pieces that fit, never cutting a character in two
function pieces(s: string, first: number, rest: number) {
  const out: string[] = []; let cur = "", room = first;
  for (const ch of s) { const b = bytes(ch); if (bytes(cur) + b > room) { out.push(cur); cur = ""; room = rest; } cur += ch; }
  out.push(cur); return out;
}
// ---- cartridges ----
export type CartHead = { title: string; parent: string | null; pages: number; code: string };
export function cartPages(c: { title: string; parent: string | null; code: string }) {
  const head = (n: number) => `5c1|${cleanTitle(c.title)}|${c.parent ?? "-"}|${n}|`;
  const more = (i: number) => `5c1+|0x${"0".repeat(64)}|${i}|`;
  const chunks = pieces(c.code, MAX - bytes(head(9)), MAX - bytes(more(9)));
  return { first: head(chunks.length) + chunks[0], rest: chunks.slice(1), more: (id: string, i: number) => `5c1+|${id}|${i}|${chunks[i]}` };
}
export function readCartHead(t: string): CartHead | null {
  const m = /^5c1\|([^|]*)\|([^|]*)\|(\d)\|/.exec(t); if (!m) return null;
  const pages = Number(m[3]); if (pages < 1 || pages > MAX_PAGES) return null;
  return { title: cleanTitle(m[1]), parent: m[2] === "-" ? null : m[2], pages, code: t.slice(m[0].length) };
}
export function readMore(t: string, tag: "5c1+" | "5s1+") {
  const m = new RegExp(`^${tag.replace("+", "\\+")}\\|([^|]+)\\|(\\d)\\|`).exec(t); if (!m) return null;
  return { head: m[1].toLowerCase(), page: Number(m[2]), text: t.slice(m[0].length) };
}
// every cartridge among a topic's records, whole ones only, oldest first
export type CartRecord = { id: string; title: string; parent: string | null; code: string; by: string; height: number; pending: boolean; pages: number; whole: number };
export function cartsOf(rows: Row[]): CartRecord[] {
  const rs = inOrder(rows), out: CartRecord[] = [];
  for (const r of rs) {
    const h = readCartHead(r.text); if (!h) continue;
    const a = assemble(rs, "5c1+", r, h.pages, h.code); if (a === null) continue;
    out.push({ id: r.id, title: h.title, parent: h.parent, code: a.text, by: r.by, height: r.height, pending: r.pending, pages: h.pages, whole: a.whole });
  }
  return out;
}
// What `use x="3fa91c20b7e4"` means in a cartridge: the first cartridge ever to be whole on the network
// whose id starts with those letters (eight at least), and only if it was whole before the block the
// cartridge using it landed in. So it means one thing from the day a cartridge is published and for
// good: nothing published afterwards, and no late page of something older, can change it.
// (`from`: the id of the cartridge doing the using. One that isn't on the network, a draft, may use
// anything that is.)
export const USE_LETTERS = 8;
export function usesOf(carts: CartRecord[]): Resolve {
  const byId = new Map(carts.map(c => [c.id, c])), found = new Map<string, CartRecord | null>();
  return (ref, from) => {
    const r = String(ref).toLowerCase().replace(/^0x/, ""); if (!/^[0-9a-f]+$/.test(r) || r.length < USE_LETTERS || r.length > 64) return null;
    let d = found.get(r);
    if (d === undefined) {
      d = null;
      for (const c of carts) if (!c.pending && c.id.replace(/^0x/, "").startsWith(r) && (!d || c.whole < d.whole || (c.whole === d.whole && c.id < d.id))) d = c;
      found.set(r, d);
    }
    if (!d) return null;
    const me = typeof from === "string" ? byId.get(from) : undefined;
    if (me && !(d.whole < me.height)) return null;
    return { code: d.code, key: d.id, title: d.title, by: d.by, at: d.height };
  };
}
// ---- scores ----
export const MAX_FRAMES = 30 * 60 * 10;     // a scored run lasts ten minutes at most
export const FRESH = 90;                    // its dice come from a block no more than this far before it's written
export type Claim = { cart: string; seedBlock: number; frames: number; score: number; inputs: number[] };
// What a score's record claims, if it's one that could count. `fresh`: hold it to dice from just before
// it was written (so nobody can hunt for lucky ones).
export function scoreClaim(rows: Row[], r: Row, fresh: boolean): Claim | null {
  const h = readScoreHead(r.text); if (!h || h.frames > MAX_FRAMES || h.frames < 1) return null;
  if (fresh && !r.pending && (h.seedBlock > r.height || h.seedBlock < r.height - FRESH)) return null;
  const a = assemble(rows, "5s1+", r, h.pages, h.inputs); if (a === null) return null;
  const inputs = decodeInputs(a.text, h.frames); if (!inputs) return null;
  return { cart: h.cart, seedBlock: h.seedBlock, frames: h.frames, score: h.score, inputs };
}
// Does it hold? The cartridge is played again with those buttons and those dice (the seed block's hash,
// in lower-case hex): it has to end on that frame with exactly that score.
export function scoreHolds(code: string, seed: string, c: Claim, use?: Resolve): boolean {
  try { const p = replay(code, seed, c.inputs, c.frames, use, c.cart); return p.ended && p.frames === c.frames && p.score === c.score; }
  catch { return false; }                    // (a cartridge that doesn't run has no scores)
}
export function encodeInputs(frames: number[]) {
  let out = "", last = 0, pos = 0;
  for (let i = 0; i < frames.length; i++) {
    if (frames[i] === last) continue;
    let gap = i - pos + 1;
    while (gap > 63) { out += "_"; pos += 63; gap -= 63; }
    out += ABC[gap - 1] + ABC[frames[i] & 63]; pos = i + 1; last = frames[i];
  }
  return out;
}
// "_": 63 more frames as they were. Otherwise a pair: how many frames on (1..63), then the buttons from then
export function decodeInputs(s: string, total: number): number[] | null {
  const out: number[] = []; let last = 0, i = 0;
  while (i < s.length) {
    if (s[i] === "_") { for (let k = 0; k < 63; k++) out.push(last); i++; }
    else {
      const g = ABC.indexOf(s[i]), b = ABC.indexOf(s[i + 1] ?? "");
      if (g < 0 || g > 62 || b < 0) return null;
      for (let k = 0; k < g; k++) out.push(last);
      last = b; out.push(last); i += 2;
    }
    if (out.length > total) return null;
  }
  while (out.length < total) out.push(last);
  return out;
}
export function scorePages(s: { cart: string; seedBlock: number; frames: number; score: number; inputs: number[] }) {
  const head = (n: number) => `5s1|${s.cart}|${s.seedBlock}|${s.frames}|${s.score}|${n}|`;
  const more = (i: number) => `5s1+|0x${"0".repeat(64)}|${i}|`;
  const chunks = pieces(encodeInputs(s.inputs), MAX - bytes(head(9)), MAX - bytes(more(9)));
  return { first: head(chunks.length) + chunks[0], rest: chunks.slice(1), more: (id: string, i: number) => `5s1+|${id}|${i}|${chunks[i]}` };
}
export function readScoreHead(t: string) {
  const m = /^5s1\|([^|]+)\|(\d+)\|(\d+)\|(-?[0-9.]+)\|(\d)\|/.exec(t); if (!m) return null;
  return { cart: m[1].toLowerCase(), seedBlock: Number(m[2]), frames: Number(m[3]), score: Number(m[4]), pages: Number(m[5]), inputs: t.slice(m[0].length) };
}
// ---- messages to shared programs ----
export const MSG_VALUES = 8, MSG_STRING = 120;
export const msgTopic = (cart: string) => `laft.m.${cart.toLowerCase().replace(/^0x/, "").replace(/[^a-z0-9-]/g, "").slice(0, 16)}`;
const plain = (n: number) => { const r = Math.round(n * 1e6) / 1e6; return Number.isFinite(r) && Math.abs(r) < 1e14 ? (r === 0 ? 0 : r) : null; };
const NUM = /^-?\d{1,14}(\.\d{1,6})?$/;
// what will be sent for these values (rounded as the record holds them), or null if it can't be sent
export function msgValues(args: (number | string)[]): (number | string)[] | null {
  if (args.length > MSG_VALUES) return null;
  const out: (number | string)[] = [];
  for (const a of args) {
    if (typeof a === "string") { if (a.length > MSG_STRING) return null; out.push(a); continue; }
    const r = plain(a); if (r === null || !NUM.test(String(r))) return null; out.push(r);
  }
  return bytes(msgText(out)) <= MAX ? out : null;
}
export const msgText = (vals: (number | string)[]) => `5m1|[${vals.map(v => typeof v === "string" ? JSON.stringify(v) : String(v)).join(",")}]`;
export function readMsg(t: string): (number | string)[] | null {
  if (!t.startsWith("5m1|[") || !t.endsWith("]") || bytes(t) > MAX) return null;
  const out: (number | string)[] = [], body = t.slice(5, -1); let i = 0;
  while (i < body.length) {
    if (out.length >= MSG_VALUES) return null;
    if (body[i] === '"') {
      const m = /^"(?:[^"\\\u0000-\u001f]|\\.)*"/.exec(body.slice(i)); if (!m) return null;
      let v: unknown; try { v = JSON.parse(m[0]); } catch { return null; }
      if (typeof v !== "string" || v.length > MSG_STRING) return null;
      out.push(v); i += m[0].length;
    } else {
      const m = /^[^,]+/.exec(body.slice(i)); if (!m || !NUM.test(m[0])) return null;
      out.push(Number(m[0])); i += m[0].length;
    }
    if (i < body.length) { if (body[i] !== "," || i === body.length - 1) return null; i++; }
  }
  return out;
}
// every message among a program's topic's records, in the order every machine runs them, and how many
// more are still on their way. A message counts from the block after the program's own.
export type Msg = { id: string; height: number; time: number; by: string; args: Val[] };
export function messagesOf(rows: Row[], birth: number): { msgs: Msg[]; landing: number } {
  const msgs: Msg[] = []; let landing = 0;
  for (const r of inOrder(rows)) {
    const args = readMsg(r.text); if (!args) continue;
    if (r.pending) { landing++; continue; }
    if (r.height > birth) msgs.push({ id: r.id, height: r.height, time: r.time, by: r.by, args });
  }
  return { msgs, landing };
}
