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
