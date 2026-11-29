// The coast's records, and how anyone checks them. Nothing here trusts anybody.
//
//   coast.sit    "sit <x> <y>" or         you sit down at a spot for an hour (or up to MAX_HOURS).
//                "sit <x> <y> <hours>"    Every block after the one this lands in is a cast, until
//                                         the time is up or you sit down somewhere else. Your spot is
//                                         fixed before any of those blocks exist, so you can't pick
//                                         the lucky spot after seeing a block.
//   coast.say    "<words>"                something said to everyone at the water (a line, at most
//                                         SAY_MAX characters). Shown over whoever said it while they're
//                                         sitting, and in the talk under the water.
//   coast.chop   "chop <x> <y>" or         you start chopping a tree for an hour (or up to MAX_HOURS):
//                "chop <x> <y> <hours>"   a log every few blocks, by the tree. Logs aren't chance, so
//                                         nothing needs fetching to count them; they're what torches
//                                         are made of in Lamplight. Chopping and sitting are both
//                                         where you are: starting one ends the other.
//   coast.keep   "keep <sit id> <h>,<h>…" you keep what bit at those blocks (up to MAX_KEEP at once),
//                                         written by whoever sat, within KEEP_WITHIN blocks of the
//                                         sitting ending. "… cook <h>,<h>…" after it (or "cook <sit
//                                         id> <h>,<h>…" on its own) cooks those on the fire instead,
//                                         in the same post: food for Lamplight. A fish is kept or
//                                         cooked, once. Whether one burns is decided by the block the
//                                         post lands in, and your cooking level.
//
// Fishing level: every cast is experience, and every fish kept is more, by how rare it is. Some
// waters need a level to fish (a sitting there before you have it doesn't count). A catch is worked
// out again from the block's fingerprint, the sitting and the spot, so it can't be faked; kept fish
// are numbered per species in the order they landed ("the 3rd golden char ever").
import { build, castable, waterOf, SHALLOWS, REEDS, LEDGE, OPEN, type World, type TreeKind } from "./world";
import { roll, rarity, type Catch, FISH } from "./fish";
import { eventOf, hourStart } from "../../games/events";

export const SIT = "coast.sit", KEEP = "coast.keep", SAY = "coast.say", CHOP = "coast.chop";
// something said to everyone at the water: plain words, a line at most
export const SAY_MAX = 140;
export const parseSay = (text: string) => { const t = text.replace(/\s+/g, " ").trim(); return t && [...t].length <= SAY_MAX ? t : null; };
export const SIT_BLOCKS = 30, MAX_HOURS = 8, KEEP_WITHIN = 360, MAX_KEEP = 40;
export const world: World = build();

export type Rec = { id: string; text: string; height: number; time: number; author?: string; pending?: boolean };
export type Block = { hash: string; time: number };

// ── fishing level ──
// Every skill is balanced to about the same time to 99: around five months of sitting most of the
// day (kept fish make fishing a little quicker for whoever keeps them). Deeper water pays more per
// cast, better trees more per log, rarer fish more on the fire.
export const XP_WATER: Record<number, number> = { [SHALLOWS]: 60, [REEDS]: 80, [LEDGE]: 100, [OPEN]: 120 };
export const xpPerCast = (spot: { x: number; y: number }) => XP_WATER[waterOf(world, spot.x, spot.y)] ?? 60;
export const XP_KEEP: Record<string, number> = { common: 250, uncommon: 600, scarce: 1500, rare: 5000, legendary: 20000, junk: 0 };
export const WATER_LEVEL: Record<number, number> = { [SHALLOWS]: 1, [REEDS]: 10, [LEDGE]: 25, [OPEN]: 40 };
// the experience a level starts at (the old familiar curve: quick at first, then very slow; 99 is 13 million)
const XP_TABLE = (() => { const t = [0, 0]; let p = 0; for (let l = 1; l < 99; l++) { p += Math.floor(l + 300 * Math.pow(2, l / 7)); t.push(Math.floor(p / 4)); } return t; })();
export const xpForLevel = (l: number) => XP_TABLE[Math.max(1, Math.min(99, l))];
export const levelFor = (xp: number) => { let l = 1; while (l < 99 && xp >= XP_TABLE[l + 1]) l++; return l; };
export const levelNeeded = (x: number, y: number) => WATER_LEVEL[waterOf(world, x, y)] ?? 1;

// ── the records' text ──
export const sitText = (x: number, y: number, hours = 1) => hours > 1 ? `sit ${x} ${y} ${hours}` : `sit ${x} ${y}`;
export const keepText = (sit: string, heights: number[]) => `keep ${sit.toLowerCase()} ${[...new Set(heights)].sort((a, b) => a - b).join(",")}`;
export function parseSit(text: string): { x: number; y: number; hours: number } | null {
  const m = /^sit (\d{1,2}) (\d{1,2})(?: ([2-8]))?$/.exec(text);
  if (!m) return null;
  const x = +m[1], y = +m[2];
  return castable(world, x, y) ? { x, y, hours: m[3] ? +m[3] : 1 } : null;
}
export const chopText = (x: number, y: number, hours = 1) => hours > 1 ? `chop ${x} ${y} ${hours}` : `chop ${x} ${y}`;
export function parseChop(text: string): { x: number; y: number; hours: number; tree: TreeKind } | null {
  const m = /^chop (\d{1,2}) (\d{1,2})(?: ([2-8]))?$/.exec(text);
  const tree = m && world.tree(+m[1], +m[2]);
  return m && tree ? { x: +m[1], y: +m[2], hours: m[3] ? +m[3] : 1, tree } : null;
}
const hs = (t?: string) => t ? [...new Set(t.split(",").map(Number))] : [];
// Carrying on: a keep can end with " then sit x y [h]" or " then chop x y [h]". One record keeps (and
// cooks) the last haul and starts the next sitting, so staying on costs one record, not two. It lands
// as both: a keep, and a sitting (or chopping) whose id is the record's own.
export const THEN = " then ";
const keepPart = (t: string) => { const i = t.indexOf(THEN); return i < 0 ? t : t.slice(0, i); };
const nextPart = (t: string) => { const i = t.indexOf(THEN); return i < 0 ? null : t.slice(i + THEN.length); };
export const andThen = (keep: string, next: string) => `${keep}${THEN}${next}`;
export function unfold(keeps: Rec[]): { sits: Rec[]; chops: Rec[] } {
  const sits: Rec[] = [], chops: Rec[] = [];
  for (const k of keeps) {
    const n = nextPart(k.text);
    if (!n || !parseKeep(k.text)) continue;
    if (parseSit(n)) sits.push({ ...k, text: n }); else if (parseChop(n)) chops.push({ ...k, text: n });
  }
  return { sits, chops };
}
const once = (rs: Rec[]) => [...new Map(rs.map(r => [r.id.toLowerCase(), r])).values()];
export function parseKeep(full: string): { sit: string; heights: number[]; cook: number[] } | null {
  const text = keepPart(full);
  const m = /^(?:keep (0x[0-9a-f]{64}) (\d{1,10}(?:,\d{1,10}){0,39})(?: cook (\d{1,10}(?:,\d{1,10}){0,39}))?|cook (0x[0-9a-f]{64}) (\d{1,10}(?:,\d{1,10}){0,39}))$/.exec(text);
  if (!m) return null;
  const heights = hs(m[2]), cook = hs(m[3] ?? m[5]).filter(h => !heights.includes(h));
  return heights.length + cook.length <= MAX_KEEP ? { sit: m[1] ?? m[4], heights, cook } : null;
}
export const cookText = (sit: string, keep: number[], cook: number[]) => {
  const k = [...new Set(keep)].sort((a, b) => a - b), c = [...new Set(cook)].filter(h => !k.includes(h)).sort((a, b) => a - b);
  return k.length ? `keep ${sit.toLowerCase()} ${k.join(",")}${c.length ? ` cook ${c.join(",")}` : ""}` : `cook ${sit.toLowerCase()} ${c.join(",")}`;
};
// cooking: experience for each fish that cooks (none for a burnt one), by how rare it is; and how
// likely a fish is to burn, less as your cooking level grows (never, from level 70)
export const XP_COOK: Record<string, number> = { common: 220, uncommon: 500, scarce: 1150, rare: 2900, legendary: 8600, junk: 0 };
export const burnChance = (cookingLevel: number) => Math.max(0, 0.45 - cookingLevel * 0.0065);
export async function burns(landedHash: string, sit: string, h: number, cookingLevel: number) {
  const b = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`cook|${landedHash.toLowerCase().replace(/^0x/, "")}|${sit.toLowerCase()}|${h}`)));
  return ((b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]) >>> 0) / 4294967296 < burnChance(cookingLevel);
}
// what a cooked fish is worth below: strength it gives back when eaten, by its size
export const healOf = (cm: number) => Math.max(3, Math.min(9, 2 + Math.floor(cm / 12)));

// The 32 bytes a cast is decided by
export async function castBytes(blockHash: string, sit: string, x: number, y: number): Promise<Uint8Array> {
  const data = new TextEncoder().encode(`coast|${blockHash.toLowerCase().replace(/^0x/, "")}|${sit.toLowerCase()}|${x}|${y}`);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

export type Sitting = { id: string; by: string; height: number; spot: { x: number; y: number }; hours: number; end: number; valid: boolean; pending?: boolean };
// What a sitting got at a block (null: nothing bit). The hour's first block says whether a shoal is in.
export async function castAt(s: { id: string; height: number; spot: { x: number; y: number }; end: number }, height: number, block: Block, hourBlock?: Block): Promise<Catch | null> {
  if (height <= s.height || height > s.end) return null;
  const shoal = hourBlock ? (await eventOf(hourBlock.hash)) === "shoal" : false;
  return roll(await castBytes(block.hash, s.id, s.spot.x, s.spot.y), waterOf(world, s.spot.x, s.spot.y), block.time, shoal);
}
export const castWith = async (s: Parameters<typeof castAt>[0], h: number, block: (h: number) => Promise<Block>) => castAt(s, h, await block(h), await block(hourStart(h)));

export type Chopping = { id: string; by: string; height: number; spot: { x: number; y: number }; tree: TreeKind; hours: number; end: number; valid: boolean };
// logs a chopping has given by a block: one every few blocks, by the tree
export const logsBy = (c: { height: number; end: number; tree: TreeKind }, at: number) => Math.floor(Math.max(0, Math.min(c.end, at) - c.height) / c.tree.every);
// did a log come at this block?
export const logAt = (c: { height: number; end: number; tree: TreeKind }, h: number) => h > c.height && h <= c.end && (h - c.height) % c.tree.every === 0;
export type Cooked = { id: string; by: string; sit: string; height: number; landed: number; catch: Catch; burnt: boolean; heal: number };
export type Kept = { id: string; by: string; sit: string; height: number; at: number; spot: { x: number; y: number }; catch: Catch; nth: number; landed: number };
export type Coast = {
  sittings: Sitting[]; kept: Kept[]; xpOf: (who: string, at?: number) => number; fishers: string[];
  choppings: Chopping[]; wcXpOf: (who: string, at?: number) => number; logsOf: (who: string, at?: number) => number; choppers: string[];
  cooked: Cooked[]; cookXpOf: (who: string, at?: number) => number; cooks: string[];
  // fish cooked by someone by a height (not burnt), in the order they were cooked
  foodOf: (who: string, at?: number) => Cooked[];
};

// Every sitting and every kept fish that checks out, and everyone's experience, worked out in the
// order things landed
export async function coast(sits: Rec[], keeps: Rec[], block: (h: number) => Promise<Block>, tip: number, chops: Rec[] = []): Promise<Coast> {
  const u = unfold(keeps); sits = once([...sits, ...u.sits]); chops = once([...chops, ...u.chops]);
  const all: Sitting[] = [], wood: Chopping[] = [];
  for (const s of sits) { const p = !s.pending && s.author ? parseSit(s.text) : null; if (p) all.push({ id: s.id.toLowerCase(), by: s.author!.toLowerCase(), height: s.height, spot: { x: p.x, y: p.y }, hours: p.hours, end: s.height + p.hours * SIT_BLOCKS, valid: false }); }
  for (const c of chops) { const p = !c.pending && c.author ? parseChop(c.text) : null; if (p) wood.push({ id: c.id.toLowerCase(), by: c.author!.toLowerCase(), height: c.height, spot: { x: p.x, y: p.y }, tree: p.tree, hours: p.hours, end: c.height + p.hours * SIT_BLOCKS, valid: false }); }
  all.sort((a, b) => a.height - b.height || a.id.localeCompare(b.id));
  wood.sort((a, b) => a.height - b.height || a.id.localeCompare(b.id));
  // sitting down or starting to chop somewhere new ends where you were
  const lastBy = new Map<string, { end: number }>();
  for (const s of [...all, ...wood].sort((a, b) => a.height - b.height || a.id.localeCompare(b.id))) { const prev = lastBy.get(s.by); if (prev) prev.end = Math.min(prev.end, s.height); lastBy.set(s.by, s); }
  // woodcutting: logs need no blocks, so it's all worked out here, in order (a tree you haven't the
  // level for at the time doesn't count)
  const wcXpOf = (who: string, at = tip) => { let xp = 0; for (const c of wood) if (c.valid && c.by === who && c.height < at) xp += logsBy(c, at) * c.tree.xp; return xp; };
  for (const c of wood) c.valid = levelFor(wcXpOf(c.by, c.height)) >= c.tree.level;
  const logsOf = (who: string, at = tip) => { let n = 0; for (const c of wood) if (c.valid && c.by === who) n += logsBy(c, at); return n; };
  const byId = new Map(all.map(s => [s.id, s]));
  const keptXp: { by: string; height: number; xp: number }[] = [];
  const xpOf = (who: string, at = tip) => {
    let xp = 0;
    for (const s of all) if (s.valid && s.by === who) xp += Math.max(0, Math.min(s.end, at) - s.height) * xpPerCast(s.spot);
    for (const k of keptXp) if (k.by === who && k.height <= at) xp += k.xp;
    return xp;
  };
  type Ev = { h: number; kind: 0 | 1; s?: Sitting; k?: Rec };
  const events: Ev[] = [...all.map((s): Ev => ({ h: s.height, kind: 0, s })), ...keeps.filter(k => !k.pending && k.author).map((k): Ev => ({ h: k.height, kind: 1, k }))]
    .sort((a, b) => a.h - b.h || a.kind - b.kind || (a.s?.id ?? a.k!.id).localeCompare(b.s?.id ?? b.k!.id));
  const kept: Kept[] = [], cooked: Cooked[] = [], seen = new Set<string>();
  const cookXpOf = (who: string, at = tip) => { let xp = 0; for (const c of cooked) if (c.by === who && c.landed <= at && !c.burnt) xp += XP_COOK[rarity(c.catch.species)]; return xp; };
  for (const e of events) {
    if (e.s) { e.s.valid = levelFor(xpOf(e.s.by, e.h)) >= levelNeeded(e.s.spot.x, e.s.spot.y); continue; }
    const k = e.k!, p = parseKeep(k.text), s = p && byId.get(p.sit);
    if (!p || !s || !s.valid || s.by !== k.author!.toLowerCase() || k.height > s.end + KEEP_WITHIN) continue;
    // cooking first, at the level you had before this post
    const lvl = levelFor(cookXpOf(s.by, k.height - 1)), landedAt = p.cook.length ? await block(k.height).catch(() => null) : null;
    for (const h of p.cook) {
      if (!landedAt || h <= s.height || h > s.end || k.height <= h || seen.has(`${s.id}:${h}`)) continue;
      const b = await block(h).catch(() => null), hb = await block(hourStart(h)).catch(() => null);
      if (!b || !hb) continue;
      const c = await castAt(s, h, b, hb);
      if (!c || c.species.junk || c.species.hat) continue; // a hat doesn't go on the fire
      seen.add(`${s.id}:${h}`);
      cooked.push({ id: k.id, by: s.by, sit: s.id, height: h, landed: k.height, catch: c, burnt: await burns(landedAt.hash, s.id, h, lvl), heal: healOf(c.cm) });
    }
    for (const h of p.heights) {
      if (h <= s.height || h > s.end || k.height <= h || seen.has(`${s.id}:${h}`)) continue;
      const b = await block(h).catch(() => null), hb = await block(hourStart(h)).catch(() => null);
      if (!b || !hb) continue;
      const c = await castAt(s, h, b, hb);
      if (!c || c.species.junk) continue;
      seen.add(`${s.id}:${h}`);
      kept.push({ id: k.id, by: s.by, sit: s.id, height: h, at: b.time, spot: s.spot, catch: c, nth: 0, landed: k.height });
      keptXp.push({ by: s.by, height: k.height, xp: XP_KEEP[rarity(c.species)] });
    }
  }
  const counts = new Map<string, number>();
  for (const k of kept) { const n = (counts.get(k.catch.species.name) ?? 0) + 1; counts.set(k.catch.species.name, n); k.nth = n; }
  const foodOf = (who: string, at = tip) => cooked.filter(c => c.by === who && !c.burnt && c.landed <= at);
  return { sittings: all, kept, xpOf, fishers: [...new Set(all.filter(s => s.valid).map(s => s.by))], choppings: wood, wcXpOf, logsOf, choppers: [...new Set(wood.filter(c => c.valid).map(c => c.by))], cooked, cookXpOf, cooks: [...new Set(cooked.map(c => c.by))], foodOf };
}

// The boards: the first of each species and the biggest of each, and the biggest of all
export function boards(kept: Kept[]) {
  const first = new Map<string, Kept>(), biggest = new Map<string, Kept>();
  for (const k of kept) {
    const n = k.catch.species.name;
    if (!first.has(n)) first.set(n, k);
    if (!biggest.has(n) || k.catch.cm > biggest.get(n)!.catch.cm) biggest.set(n, k);
  }
  const species = FISH.filter(s => !s.junk).map(s => ({ species: s, first: first.get(s.name) ?? null, biggest: biggest.get(s.name) ?? null, count: kept.filter(k => k.catch.species.name === s.name).length }));
  return { species, overall: [...kept].filter(k => !k.catch.species.hat).sort((a, b) => b.catch.cm - a.catch.cm).slice(0, 20) };
}

export const ordinal = (n: number) => `${n}${n % 100 >= 11 && n % 100 <= 13 ? "th" : ["th", "st", "nd", "rd"][n % 10] ?? "th"}`;
