// Who else is on the island right now. A save is what's kept: where someone rested, and everything
// they did to get there. This is what isn't kept: where they're standing this second, which way
// they're facing, what they're busy with, what they're wearing. Each traveller says it a time or two a
// second while they're out, through the doors' live channel (kit/src/live.ts), signed with their own
// key; whoever else is there draws them from it; and a few seconds later nobody holds it any more.
//
// It's only for looking at. Nothing in the rules reads it, a save counts or doesn't exactly as it did,
// and what someone says of themselves here is taken for no more than that: a figure on the grass.
import * as S from "./sim";
import { unpackLook } from "./look";

export const HERE = "roam.here";
// idle, walking, sat by a fire, chopping, mining, fishing, fighting, picking, struck down
export type Stance = "i" | "w" | "s" | "c" | "m" | "f" | "x" | "p" | "d";
// where (as the picture has it: east and south of the island's middle, in tiles), which way they face,
// what they're doing, what they carry and wear (as a save says it), which skills they've mastered (a
// bit each), and how they've chosen to look
export type Here = { x: number; z: number; h: number; st: Stance; gear: number[]; hat: number; rare: number; mast: number; look?: number };

export const tellHere = (h: Here) => `f1,${h.x.toFixed(2)},${h.z.toFixed(2)},${h.h.toFixed(2)},${h.st},${h.gear.join("")},${h.hat},${h.rare},${h.mast},${h.look ?? ""}`;
// what someone said of themselves, if it makes sense: all of it in range, and somewhere a traveller could be standing
export function readHere(text: string): Here | null {
  const p = text.split(",");
  if (p.length !== 10 || p[0] !== "f1" || !/^-?\d{1,3}(\.\d{1,2})?$/.test(p[1]) || !/^-?\d{1,3}(\.\d{1,2})?$/.test(p[2]) || !/^-?\d(\.\d{1,2})?$/.test(p[3]) || !/^[iwscmfxpd]$/.test(p[4]) || !/^[0-4]{3}$/.test(p[5])) return null;
  if (![p[6], p[7], p[8]].every(n => /^\d{1,4}$/.test(n)) || !/^\d{0,4}$/.test(p[9])) return null;
  const x = +p[1], z = +p[2], rare = +p[7], mast = +p[8], look = p[9] === "" ? undefined : +p[9];
  if (rare >= 1 << S.RARES.length || mast >= 1 << S.SKILLS.length || (look !== undefined && !unpackLook(look))) return null;
  const tx = Math.floor(x + S.W / 2), ty = Math.floor(z + S.H / 2);
  if (tx < 0 || ty < 0 || tx >= S.W || ty >= S.H) return null;
  const t = S.theWorld().tiles[ty * S.W + tx];
  if (t === S.T.Water || t === S.T.Rock) return null;
  return { x, z, h: +p[3], st: p[4] as Stance, gear: [...p[5]].map(Number), hat: +p[6], rare, mast, ...(look !== undefined ? { look } : {}) };
}
// which skills are mastered, a bit each; and back to something a cape can be chosen from
export const mastered = (xp: number[]) => xp.reduce((m, v, i) => m | (S.levelOf(v) >= 99 ? 1 << i : 0), 0);
export const xpOf = (mast: number) => S.SKILLS.map((_, i) => mast >> i & 1 ? S.xpFor(99) : 0);

// ── said aloud ──
// Besides where they stand, a traveller can say a line to whoever's near, or wave. Both go the way the
// rest goes (the same topic, the same key) and are kept no longer. A line is short, and only shown to
// someone standing within earshot of whoever said it, over their head, for a few seconds: nothing is
// said to the whole island, and there's nowhere it's written down. (Every listener's page is handed
// it all the same, near or far: it's the page that doesn't show what's out of earshot. So it's talk in
// the open, not a whisper.)
export const SAID_MAX = 80;     // characters in a line
export const EARSHOT = 13;      // tiles a voice carries
const enc = new TextEncoder();
// a line as it's said: one line, nothing unprintable or that turns the writing round, no towers of accents
// (the joiners some writing needs between its letters, and some pictures between their parts, are left be)
export function tidySaid(t: string): string {
  const s = [...t.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " ").replace(/[\u200b\u202a-\u202e\u2060-\u206f\ufeff]+/g, "").replace(/(\p{M}{2})\p{M}+/gu, "$1").replace(/\s+/g, " ").trim()].slice(0, SAID_MAX);
  // (and short enough to send, whatever it's written in)
  while (enc.encode(s.join("")).length > 240) s.pop();
  return s.join("").trim();
}
export const tellSaid = (text: string) => `s1,${tidySaid(text)}`;
export const WAVE = "w1";
export function readAloud(text: string): { say: string } | { wave: true } | null {
  if (text === WAVE) return { wave: true };
  if (!text.startsWith("s1,")) return null;
  const say = tidySaid(text.slice(3));
  return say ? { say } : null;
}

// ── one traveller, one place ──
// The same traveller open twice (two windows, a phone and a computer) is two pages each saying where
// they stand, and whoever's watching would see one figure thrown back and forth between the two. So
// each page says once, as it comes, when it was opened (`h1`, with a word of its own to tell it from
// the other); a page that hears one opened after it steps aside and says nothing while that one's
// about, and one that hears an older one says its own again so the older hears it. The one opened last
// is the one that's seen.
export const tellSince = (since: number, word: string) => `h1,${Math.floor(since)},${word}`;
export function readSince(text: string): { since: number; word: string } | null {
  const m = /^h1,(\d{10,16}),([0-9a-z]{4,12})$/.exec(text);
  return m ? { since: +m[1], word: m[2] } : null;
}
// of two pages of the same traveller, is the other the later? (opened later; or, opened in the same instant, by its word)
export const isLater = (mine: { since: number; word: string }, theirs: { since: number; word: string }) => theirs.since > mine.since || (theirs.since === mine.since && theirs.word > mine.word);
