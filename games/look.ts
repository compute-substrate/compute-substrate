// How someone looks, the same in both games: a coat and hat in colours from their key, and what they
// wear, worked out from what's on record. A relic someone brought up from the deep goes where it's
// worn (the rarest they have for each place); reaching 99 in a skill gives its cape, on the back.
// Nothing here can be bought or sold: anyone can see where every piece came from.
import { slotOf, colorOf, rarityOf, relicName, isBottom, type Slot } from "../deep/src/dungeon";

export type Piece = { id: string; name: string; color: string; cape?: string; trim?: string[] };
export type Look = { coat: [number, number, number]; hat: [number, number, number]; wear: Partial<Record<Slot, Piece>> };
export const CAPES: Record<string, string> = { fishing: "#e8c26a", woodcutting: "#7cc25a", cooking: "#e0763a" };

const hue = (s: string, salt: number) => { let h = salt; for (const c of s.toLowerCase()) h = (h * 31 + c.charCodeAt(0)) >>> 0; return h; };
function hsl(h: number, s: number, l: number): [number, number, number] {
  const k = (n: number) => (n + h / 30) % 12, a = s * Math.min(l, 1 - l);
  const f = (n: number) => l - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1)));
  return [Math.round(f(0) * 255), Math.round(f(8) * 255), Math.round(f(4) * 255)];
}
const RANK: Record<string, number> = { one: 6, legendary: 5, rare: 4, scarce: 3, uncommon: 2, common: 1 };

// owned: relic id -> when it came up; skills: each skill's level
export function lookOf(who: string, owned: [string, number][], skills: Record<string, number>, hats: { id: string; name: string; at: number }[] = []): Look {
  const coat = hsl(hue(who, 7) % 360, 0.5, 0.52), hat = hsl(hue(who, 13) % 360, 0.28, 0.32);
  const wear: Look["wear"] = {};
  const best = new Map<Slot, { id: string; name: string; score: number; at: number }>();
  for (const [id, at] of owned) {
    const name = relicName(id), slot = slotOf(name);
    if (!slot) continue;
    const score = isBottom(id) ? 9 : RANK[rarityOf(name)] ?? 1, had = best.get(slot);
    if (!had || score > had.score || (score === had.score && at < had.at)) best.set(slot, { id, name, score, at });
  }
  // a winter hat, fished up at Stillwater: as rare as a rare relic; the oldest one, if there are a few
  for (const h of hats) { const had = best.get("head"); if (!had || 4 > had.score || (had.score === 4 && h.at < had.at)) best.set("head", { id: h.id, name: h.name, score: 4, at: h.at }); }
  for (const [slot, b] of best) wear[slot] = { id: b.id, name: b.name, color: b.name.startsWith("winter hat") ? "#c8302c" : colorOf(b.name) };
  // one 99: that skill's cape; two: a white mastery cape; all three: the Fathom cape, the deep's
  // dark blue with every skill's colour along its hem
  const mastered = Object.keys(CAPES).filter(k => (skills[k] ?? 0) >= 99);
  if (mastered.length === 1) wear.back = { id: `cape:${mastered[0]}`, name: `${mastered[0]} cape`, color: CAPES[mastered[0]], cape: CAPES[mastered[0]] };
  else if (mastered.length === 2) wear.back = { id: "cape:mastery", name: "mastery cape", color: "#f3ecf6", cape: "#f3ecf6" };
  else if (mastered.length >= 3) wear.back = { id: "cape:fathom", name: "Fathom cape", color: "#1f3a5a", cape: "#1f3a5a", trim: Object.values(CAPES) };
  return { coat, hat, wear };
}

// "the frost crown, from the first deep" and so on, for whoever looks closer
export const wornSaid = (l: Look) => Object.values(l.wear).map(p => p!.cape ? `the ${p!.name}` : `the ${p!.name}`);
