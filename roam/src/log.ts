// What a save writes: your inputs since the last save, as compact as they go, and where you ended
// up. Each input is the ticks since the one before (5 bits a character, more characters when it's
// longer) and what it was:
//   0..8          a direction held (0: let go)
//   A             act on what's in front
//   M x x y y     walk to a tile
//   O i i         go and act on something (a creature, a tree, an herb)
//   S             save (at a campfire)
//   C w           make something (w: 0 blade, 1 tools, 2 armour, 3 a tonic, 4 cook the catch)
//   G w n n       give n of what you carry to the camp (w: 0 logs, 1 ore, 2 herbs, 3 hides, 4 fish)
// in the 64 characters a record can hold safely.
//
// That's the first way a save was written, and it's read for good. Saves are now written a second,
// denser way (dense.ts): the same inputs, each written against the game as it stood, which is how
// they're read back too. A save says which way it's written; one that can't be written the second way
// is written the first.
import type { Ev, Player } from "./sim";
import { packPlayer, unpackPlayer, RULES } from "./sim";
import { unpackDense } from "./dense";
import { unpackLook } from "./look";

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const val = (c: string) => B64.indexOf(c);
function varint(n: number) { let s = ""; do { const lo = n & 31; n >>>= 5; s += B64[lo | (n ? 32 : 0)]; } while (n); return s; }
const two = (n: number) => B64[(n >> 6) & 63] + B64[n & 63];

export function encode(evs: Ev[]): string {
  let out = "", last = 0;
  for (const e of evs) {
    out += varint(e.t - last); last = e.t;
    if (e.k === "dir") out += String(e.d);
    else if (e.k === "act") out += "A";
    else if (e.k === "to") out += "M" + two(e.x) + two(e.y);
    else if (e.k === "on") out += "O" + two(e.id);
    else if (e.k === "make") out += "C" + Math.min(4, e.what);
    else if (e.k === "give") out += "G" + Math.min(4, e.what) + two(Math.min(4095, e.n));
    else out += "S";
  }
  return out;
}
export function decode(s: string): Ev[] | null {
  const out: Ev[] = [];
  let i = 0, t = 0;
  const take = () => { const v = val(s[i++] ?? "?"); if (v < 0) throw 0; return v; };
  try {
    while (i < s.length) {
      let n = 0, sh = 0, c: number;
      do { c = take(); n += (c & 31) * 2 ** sh; sh += 5; } while (c & 32 && sh < 35);
      t += n;
      const k = s[i++];
      if (k >= "0" && k <= "8") out.push({ t, k: "dir", d: +k });
      else if (k === "A") out.push({ t, k: "act" });
      else if (k === "M") { const x = take() * 64 + take(), y = take() * 64 + take(); out.push({ t, k: "to", x, y }); }
      else if (k === "O") out.push({ t, k: "on", id: take() * 64 + take() });
      else if (k === "S") out.push({ t, k: "save" });
      else if (k === "C") { const w = s[i++]; if (!(w >= "0" && w <= "4")) return null; out.push({ t, k: "make", what: +w }); }
      else if (k === "G") { const w = s[i++]; if (!(w >= "0" && w <= "4")) return null; out.push({ t, k: "give", what: +w, n: take() * 64 + take() }); }
      else return null;
    }
  } catch { return null; }
  return out;
}

// A save, as records. A record holds 512 bytes; a save that needs more takes more records, each
// "roam <save> <i>/<n> <part>", the parts together being:
//   <block>.<before>~<player>~<inputs>            the block whose hash this stretch's dice came from, the save
//                                                 it follows on from (none: your first), where you ended up, and
//                                                 your inputs since that save
//   <block>.<before>~<player>~<inputs>~<note>     the same, with a note to pin up at the fire you saved at
// A note rides in the save it's written with, so leaving one costs nothing more.
// After <before> may come the rules the stretch was played under (.<rules>; none: the first), and after
// those the way the traveller and the inputs are written (.2: the second way, dense.ts; none or .1: the first),
// and after that how the traveller has chosen to look (.<look>, look.ts; none: as they always did). The look
// is for whoever draws them; it's no part of what makes a save count.
// (PER_RECORD: how much of a save goes in each record. With "roam", a save's twelve-character name and
// up to "99/99", that fills the 512 bytes. It was 440 at first; a save is read whatever size its parts are.)
export const PER_RECORD = 488, PER_RECORD_WAS = 440, NOTE_MAX = 120;
// a note as anyone typed it, made fit to keep: one line, no control characters, not too long
export const tidyNote = (t: string) => [...t.replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim()].slice(0, NOTE_MAX).join("");
const b64 = (t: string) => btoa(String.fromCharCode(...new TextEncoder().encode(t))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64 = (t: string) => { try { return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0))); } catch { return null; } };
// (`rules`: which rules the stretch was played under. The first rules go unnamed, as every save made
// under them was; any later ones follow the save it comes after: <block>.<before>.<rules>)
export const saveText = (block: number, before: string, you: Player, evs: Ev[], note = "", rules = RULES, look?: number) => `${block.toString(36)}.${before}${rules > 1 || look !== undefined ? `.${rules.toString(36)}` : ""}${look !== undefined ? `.1.${look.toString(36)}` : ""}~${packPlayer(you)}~${encode(evs)}${tidyNote(note) ? `~${b64(tidyNote(note))}` : ""}`;
// the second way, given the inputs already written that way (dense.ts: write) and the traveller (packDense)
export const saveDense = (block: number, before: string, you: string, inputs: string, note = "", rules = RULES, look?: number) => `${block.toString(36)}.${before}.${rules.toString(36)}.2${look !== undefined ? `.${look.toString(36)}` : ""}~${you}~${inputs}${tidyNote(note) ? `~${b64(tidyNote(note))}` : ""}`;
// (`per`: how much goes in each record. A longer name, or a hundred records and more, and each takes a little less, to stay inside 512 bytes)
export function toRecords(tag: string, text: string, per = PER_RECORD): string[] {
  const count = () => Math.max(1, Math.ceil(text.length / per));
  while (per > 64 && 5 + tag.length + 1 + 2 * String(count()).length + 1 + 1 + per > 512) per -= 2;
  const parts: string[] = [];
  for (let i = 0; i < text.length; i += per) parts.push(text.slice(i, i + per));
  if (!parts.length) parts.push("");
  return parts.map((p, i) => `roam ${tag} ${i + 1}/${parts.length} ${p}`);
}
// A save, read from its records. `evs`: its inputs, when it's written the first way. Written the second
// way they can only be read by playing them (dense.ts: read), so they're handed back as written, in `dense`
// (`look`: how they've chosen to look, if the save says and it reads)
export type Save = { tag: string; block: number; before: string; rules: number; you: Player; evs: Ev[] | null; dense: string | null; note: string; look?: number };
export function fromRecords(texts: string[]): Save | null {
  const parts = texts.map(t => /^roam (\w{1,16}) (\d+)\/(\d+) ([A-Za-z0-9_~.-]*)$/.exec(t)).filter(Boolean) as RegExpExecArray[];
  if (!parts.length) return null;
  const n = +parts[0][3], tag = parts[0][1];
  const got = new Map<number, string>();
  for (const m of parts) if (m[1] === tag && +m[3] === n) got.set(+m[2], m[4]);
  if (got.size !== n) return null;
  const text = [...Array(n)].map((_, i) => got.get(i + 1) ?? "").join("");
  const [h, p, e, nt] = text.split("~"), head = /^([0-9a-z]{1,10})\.([0-9a-f]{0,16})(?:\.([1-9a-z][0-9a-z]?)(?:\.([12])(?:\.([0-9a-z]{1,4}))?)?)?$/.exec(h ?? ""), second = head?.[4] === "2";
  const look = head?.[5] !== undefined && unpackLook(parseInt(head[5], 36)) ? parseInt(head[5], 36) : undefined;
  const you = !p ? null : second ? unpackDense(p) : unpackPlayer(p), evs = e === undefined || second ? null : decode(e), dense = second && e !== undefined && /^[A-Za-z0-9_-]+$/.test(e) ? e : null;
  return head && you && (evs || dense !== null) ? { tag, block: parseInt(head[1], 36), before: head[2], rules: head[3] ? parseInt(head[3], 36) : 1, you, evs, dense, note: nt ? tidyNote(unb64(nt) ?? "") : "", ...(look !== undefined ? { look } : {}) } : null;
}
