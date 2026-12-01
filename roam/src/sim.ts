// Roam: a prototype of a bigger game that saves to the network the way Fathom does. You walk freely,
// in real time, fight, chop and gather, and save at a campfire. The world is drawn from a seed; a
// session's creatures and their dice come from the block after your last save. Only your inputs
// and where you ended up are written down, and anyone can play them again to check.
//
// Everything here is integers and a fixed tick (20 a second), so the same inputs give the same
// world on every computer, to the last step.
import { isWinter, winterOf } from "../../games/season";
import { wallAt, onGround } from "./precinct";
export const TPS = 20;                 // ticks a second
export const U = 256;                  // sub-units in a tile
export const W = 96, H = 96;           // the world, in tiles

// ── dice ──
// sfc32: small, fast, and the same everywhere (32-bit integer arithmetic only)
export type Rng = { a: number; b: number; c: number; d: number };
export function rngOf(hex: string): Rng {
  const h = hex.replace(/^0x/, "").padEnd(32, "0");
  const r = { a: parseInt(h.slice(0, 8), 16) | 0, b: parseInt(h.slice(8, 16), 16) | 0, c: parseInt(h.slice(16, 24), 16) | 0, d: parseInt(h.slice(24, 32), 16) | 0 };
  for (let i = 0; i < 12; i++) next(r);
  return r;
}
export function next(r: Rng): number {
  const t = (((r.a + r.b) | 0) + r.d) | 0;
  r.d = (r.d + 1) | 0; r.a = r.b ^ (r.b >>> 9); r.b = (r.c + (r.c << 3)) | 0; r.c = (r.c << 21) | (r.c >>> 11); r.c = (r.c + t) | 0;
  return t >>> 0;
}
export const roll = (r: Rng, n: number) => next(r) % n;          // 0..n-1
const isqrt = (n: number) => Math.floor(Math.sqrt(n));          // sqrt is exact in IEEE 754, so this is too

// ── the world: the same for everyone, always ──
export const enum T { Water, Sand, Grass, Forest, Rock }
export type Tree = { x: number; y: number; big: boolean };
// a vein of ore, in the rock, worked from the open ground beside it (`fx`, `fy`: which way that is)
export type Vein = { x: number; y: number; fx: number; fy: number; rich: boolean };
export type World = { tiles: Uint8Array; trees: Tree[]; treeAt: Int16Array; herbs: { x: number; y: number }[]; veins: Vein[]; veinAt: Int16Array; spots: Vein[]; camps: Camp[]; plot: Uint8Array; shade: Uint8Array; wet: Uint8Array };
// a camp: its fire, and two places kept clear beside it for what travellers may build there (a shelter
// on one tile, a cabin on four: the corner nearest the top left). Nothing walks over them.
export type Camp = { x: number; y: number; tent: [number, number] | null; cabin: [number, number] | null };
const WORLD_SEED = "5e1f0a7c3b9d4e2f8a6c1b0d9e7f3a52";
let world: World | null = null;
export function theWorld(): World {
  if (world) return world;
  const r = rngOf(WORLD_SEED);
  // value noise, two scales, in 0..255
  const grid = (step: number) => { const gw = Math.floor(W / step) + 2, g = new Uint8Array(gw * gw); for (let i = 0; i < g.length; i++) g[i] = roll(r, 256); return { g, gw, step }; };
  const at = (n: ReturnType<typeof grid>, x: number, y: number) => {
    const gx = Math.floor(x / n.step), gy = Math.floor(y / n.step), fx = x % n.step, fy = y % n.step, s = n.step;
    const v = (i: number, j: number) => n.g[(gy + j) * n.gw + gx + i];
    const top = v(0, 0) * (s - fx) + v(1, 0) * fx, bot = v(0, 1) * (s - fx) + v(1, 1) * fx;
    return Math.floor((top * (s - fy) + bot * fy) / (s * s));
  };
  const big = grid(16), small = grid(5), wet = grid(12);
  const tiles = new Uint8Array(W * H), shade = new Uint8Array(W * H), wetness = new Uint8Array(W * H);
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    // an island: lower toward the edges
    const dx = Math.abs(x - W / 2), dy = Math.abs(y - H / 2), edge = Math.max(dx, dy);
    const e = Math.floor((at(big, x, y) * 3 + at(small, x, y)) / 4) + 70 - Math.max(0, edge - 30) * 6;
    const m = at(wet, x, y);
    tiles[y * W + x] = e < 92 ? T.Water : e < 104 ? T.Sand : e > 218 ? T.Rock : m > 140 ? T.Forest : T.Grass;
    shade[y * W + x] = Math.max(0, Math.min(255, e)); wetness[y * W + x] = m;
  }
  // campfires: near five spots, on the closest open grass
  const camps: Camp[] = [];
  for (const [cx, cy] of [[48, 48], [26, 30], [70, 28], [28, 68], [68, 70]]) {
    let best: { x: number; y: number } | null = null, bd = 1e9;
    for (let y = 2; y < H - 2; y++) for (let x = 2; x < W - 2; x++) {
      if (tiles[y * W + x] !== T.Grass) continue;
      let open = true; for (let j = -1; j <= 1; j++) for (let i = -1; i <= 1; i++) if (tiles[(y + j) * W + x + i] < T.Grass || tiles[(y + j) * W + x + i] === T.Rock) open = false;
      const d = (x - cx) ** 2 + (y - cy) ** 2;
      if (open && d < bd) { bd = d; best = { x, y }; }
    }
    if (best) camps.push({ ...best, tent: null, cabin: null });
  }
  // round each fire, a clearing; and in it the two plots, wherever the ground allows
  const nearCamp = (x: number, y: number) => camps.some(c => Math.abs(c.x - x) <= 4 && Math.abs(c.y - y) <= 4);
  const plot = new Uint8Array(W * H), soft = (x: number, y: number) => (tiles[y * W + x] === T.Grass || tiles[y * W + x] === T.Forest) && !plot[y * W + x];
  for (const c of camps) {
    const cab = ([[-1, -4], [0, -4], [-2, -4], [1, -4], [-4, -1], [-4, 0], [3, -1], [3, 0], [-1, 3], [0, 3]] as const).find(([i, j]) => [0, 1].every(a => [0, 1].every(b => soft(c.x + i + a, c.y + j + b))));
    if (cab) { c.cabin = [c.x + cab[0], c.y + cab[1]]; for (const a of [0, 1]) for (const b of [0, 1]) plot[(c.cabin[1] + b) * W + c.cabin[0] + a] = 1; }
    const tn = ([[-3, 1], [-3, 0], [3, 1], [3, 0], [-3, 2], [3, 2], [-2, 3], [2, 3]] as const).find(([i, j]) => soft(c.x + i, c.y + j));
    if (tn) { c.tent = [c.x + tn[0], c.y + tn[1]]; plot[c.tent[1] * W + c.tent[0]] = 1; }
  }
  const trees: Tree[] = [], treeAt = new Int16Array(W * H).fill(-1), herbs: World["herbs"] = [];
  for (let y = 1; y < H - 1; y++) for (let x = 1; x < W - 1; x++) {
    const t = tiles[y * W + x];
    if (nearCamp(x, y)) continue;
    const p = roll(r, 1000);
    if ((t === T.Forest && p < 330) || (t === T.Grass && p < 35)) { treeAt[y * W + x] = trees.length; trees.push({ x, y, big: roll(r, 4) === 0 }); }
    else if ((t === T.Forest || t === T.Grass) && p > 985) herbs.push({ x, y });
  }
  // ore: here and there along the foot of the rock, where there's open ground to stand on (its own
  // dice, so the trees and herbs fall where they always did)
  const r2 = rngOf(WORLD_SEED.split("").reverse().join("")), veins: Vein[] = [], veinAt = new Int16Array(W * H).fill(-1);
  const walk = (x: number, y: number) => x > 0 && y > 0 && x < W - 1 && y < H - 1 && (tiles[y * W + x] === T.Grass || tiles[y * W + x] === T.Forest || tiles[y * W + x] === T.Sand) && treeAt[y * W + x] < 0;
  for (let y = 2; y < H - 2; y++) for (let x = 2; x < W - 2; x++) {
    if (tiles[y * W + x] !== T.Rock) continue;
    const side = ([[0, 1], [1, 0], [-1, 0], [0, -1]] as const).find(([i, j]) => walk(x + i, y + j));
    if (!side || roll(r2, 100) >= 22) continue;
    if (veins.some(v => Math.abs(v.x - x) + Math.abs(v.y - y) < 3)) continue;
    veinAt[y * W + x] = veins.length; veins.push({ x, y, fx: side[0], fy: side[1], rich: roll(r2, 5) === 0 });
  }
  // places to fish: water at the edge of the sand, here and there (stood at from the sand beside it)
  const r3 = rngOf(WORLD_SEED.slice(11) + WORLD_SEED.slice(0, 11)), spots: Vein[] = [];
  for (let y = 2; y < H - 2; y++) for (let x = 2; x < W - 2; x++) {
    if (tiles[y * W + x] !== T.Water) continue;
    const side = ([[0, 1], [1, 0], [-1, 0], [0, -1]] as const).find(([i, j]) => tiles[(y + j) * W + x + i] === T.Sand);
    if (!side || roll(r3, 100) >= 34) continue;
    if (spots.some(v => Math.abs(v.x - x) + Math.abs(v.y - y) < 4)) continue;
    spots.push({ x, y, fx: side[0], fy: side[1], rich: false });
  }
  return world = { tiles, trees, treeAt, herbs, veins, veinAt, spots, camps, plot, shade, wet: wetness };
}

// ── you, as written down at each save ──
//   xp: Combat, Woodcutting, Mining, Gathering, Fishing, Cooking.
//   gear: how good your blade, tools and armour are (0..4)
//   hat: the winter whose hat you fished up (the year it began; 0: none). The first one is the one you keep
//   rare: which of the rare things you've found (RARES, one bit each)
//   gave: what you've given to each camp, in all (a log 1; an herb, a fish or a piece of ore 2; a hide 3)
export type Player = { camp: number; hp: number; xp: [number, number, number, number, number, number]; logs: number; ore: number; herbs: number; hides: number; fish: number; tonics: number; meals: number; gear: [number, number, number]; gave: number[]; kills: number; hat: number; rare: number; moss: number; mossN: number };
export const SKILLS = ["Combat", "Woodcutting", "Mining", "Gathering", "Fishing", "Cooking"] as const;
export const NEW_PLAYER: Player = { camp: 0, hp: 10, xp: [0, 0, 0, 0, 0, 0], logs: 0, ore: 0, herbs: 0, hides: 0, fish: 0, tonics: 0, meals: 0, gear: [0, 0, 0], gave: [0, 0, 0, 0, 0], kills: 0, hat: 0, rare: 0, moss: 0, mossN: 0 };
// levels: the same curve as Fathom (and RuneScape)
const XP_AT: number[] = (() => { const t = [0, 0]; let p = 0; for (let l = 1; l < 99; l++) { p += Math.floor(l + 300 * 2 ** (l / 7)); t.push(Math.floor(p / 4)); } return t; })();
export const levelOf = (xp: number) => { let l = 1; while (l < 99 && xp >= XP_AT[l + 1]) l++; return l; };
export const xpFor = (l: number) => XP_AT[l];
export const maxHp = (p: Player) => 10 + (levelOf(p.xp[0]) >> 1) + 4 * p.gear[2];
// (24 numbers; a 25th only for someone with a hat, a 26th only for someone who's found something
// rare, and a 27th only for someone who's sent Old Mossback back to sleep: how many times, and on which
// of his visits last (in one number: the times, by 8192, and the visit). Saves from before there were
// any of these read as they always did)
export const packPlayer = (p: Player) => [p.camp, p.hp, ...p.xp, p.logs, p.ore, p.herbs, p.hides, p.fish, p.tonics, p.meals, ...p.gear, ...p.gave, p.kills, ...(p.mossN ? [p.hat, p.rare, p.mossN * 8192 + p.moss] : p.rare ? [p.hat, p.rare] : p.hat ? [p.hat] : [])].map(n => n.toString(36)).join(".");
export function unpackPlayer(s: string): Player | null {
  const v = s.split(".").map(x => parseInt(x, 36));
  if (v.length < 24 || v.length > 27 || v.some(n => !Number.isSafeInteger(n) || n < 0) || v.slice(15, 18).some(g => g > TOP) || (v[25] ?? 0) >= 1 << RARES.length) return null;
  return { camp: v[0], hp: v[1], xp: [v[2], v[3], v[4], v[5], v[6], v[7]], logs: v[8], ore: v[9], herbs: v[10], hides: v[11], fish: v[12], tonics: v[13], meals: v[14], gear: [v[15], v[16], v[17]], gave: v.slice(18, 23), kills: v[23], hat: v[24] ?? 0, rare: v[25] ?? 0, moss: (v[26] ?? 0) >= 8192 ? v[26] % 8192 : 0, mossN: Math.floor((v[26] ?? 0) / 8192) };
}

// ── what's made at a fire, and what's given to one ──
// Three things you carry get better, a step at a time, from what you've gathered: a blade (hits harder
// and truer), tools (an axe and a pick: quicker work), armour (softer blows, more heart). And tonics,
// from herbs: you drink one by yourself when a fight's going badly. And what you've caught, cooked: a
// meal is eaten by itself as you go, when you're hurt, and mends you a little at a time.
export const TOP = 4, TONIC_MOST = 6;
export const GEAR = [
  { name: "blade", steps: ["Worn blade", "Copper blade", "Iron blade", "Steel blade", "Moonsteel blade"], cost: [{ ore: 8, logs: 4 }, { ore: 24, logs: 10 }, { ore: 60, logs: 24 }, { ore: 140, logs: 50 }] },
  { name: "tools", steps: ["Worn tools", "Copper tools", "Iron tools", "Steel tools", "Moonsteel tools"], cost: [{ ore: 6, logs: 6 }, { ore: 20, logs: 14 }, { ore: 50, logs: 30 }, { ore: 120, logs: 60 }] },
  { name: "armour", steps: ["Traveller's cloth", "Hide vest", "Hide coat", "Studded coat", "Bearskin mantle"], cost: [{ hides: 5 }, { hides: 14 }, { hides: 34, ore: 16 }, { hides: 80, ore: 40 }] },
] as { name: string; steps: string[]; cost: Cost[] }[];
export type Cost = { logs?: number; ore?: number; herbs?: number; hides?: number; fish?: number };
export const TONIC: Cost = { herbs: 2 };
export const STUFF = ["logs", "ore", "herbs", "hides", "fish"] as const;
export const WORTH = [1, 2, 2, 3, 2];   // what one of each is worth to a camp
// what making something costs now (null: it's as good as it gets, or you can't carry more)
// (4: cooking, which takes every fish you carry)
export const costOf = (p: Player, what: number): Cost | null => what === 4 ? (p.fish ? { fish: p.fish } : null) : what === 3 ? (p.tonics < TONIC_MOST ? TONIC : null) : p.gear[what] < TOP ? GEAR[what].cost[p.gear[what]] : null;
export const canPay = (p: Player, c: Cost | null) => !!c && STUFF.every(k => p[k] >= (c[k] ?? 0));
// how long a stroke of the axe or the pick takes (ticks): better tools, quicker work
export const strokeOf = (p: Player) => 36 - 5 * p.gear[1];
// the camps, by name (in the order the world makes them): the middle, the wet woods to the north-west,
// the open grass to the north-east, the woods among rocks to the south-west, the stony south-east
export const CAMP_NAMES = ["Heartfire", "Fernhollow", "Longmeadow", "Mossgate", "Stonewatch"];
export const CAMP_HAS = ["a fire and a log to sit on", "a woodpile", "a shelter", "lanterns", "a cabin"];
// a camp grows as what's been given to it (by everyone) adds up
export const CAMP_AT = [0, 60, 250, 800, 2500];
export const campStage = (given: number) => { let k = 0; while (k < CAMP_AT.length - 1 && given >= CAMP_AT[k + 1]) k++; return k; };

// ── inputs: all the sim ever hears from you ──
// a direction held (0 none, 1..8 N, NE, E, SE, S, SW, W, NW), a place to walk to, something to go
// and act on (a creature, a tree, an herb, a vein, a place to fish), act on what's in front, save (at a
// campfire), make something (0 blade, 1 tools, 2 armour, 3 a tonic, 4 cook your catch) or give some of
// what you carry to the camp you're at (0 logs, 1 ore, 2 herbs, 3 hides, 4 fish)
export type Ev = { t: number } & ({ k: "dir"; d: number } | { k: "to"; x: number; y: number } | { k: "on"; id: number } | { k: "act" } | { k: "save" } | { k: "make"; what: number } | { k: "give"; what: number; n: number });

// ── a session: from one save to the next ──
export type Kind = "slime" | "wolf" | "bear" | "troll";
export const KINDS: Record<Kind, { hp: number; hit: number; speed: number; reach: number; xp: number; hide: number; sense: number }> = {
  slime: { hp: 6, hit: 2, speed: 14, reach: 190, xp: 24, hide: 0, sense: 4 },
  wolf: { hp: 18, hit: 5, speed: 30, reach: 210, xp: 70, hide: 1, sense: 6 },
  bear: { hp: 64, hit: 11, speed: 22, reach: 240, xp: 260, hide: 3, sense: 5 },
  troll: { hp: 1200, hit: 16, speed: 0, reach: 600, xp: 5000, hide: 0, sense: 0 },   // (Old Mossback: see MOSS)
};
// (`wind`, `next`, `lull`: Old Mossback's alone. Ticks until the slam he's winding up for lands (0: he isn't);
// ticks until he next winds up; and how long he's been left alone with a fight unfinished)
export type Foe = { id: number; kind: Kind; x: number; y: number; hp: number; home: [number, number]; dir: number; wait: number; cool: number; dead: number; wind?: number; next?: number; lull?: number };
// what just happened, for whoever's drawing it (`id`: the creature it's about)
export type Fx = { t: number; kind: "hit" | "miss" | "hurt" | "dodge" | "log" | "herb" | "kill" | "level" | "chop" | "swing" | "fall" | "heal" | "mine" | "ore" | "spent" | "made" | "gave" | "drink" | "cast" | "fish" | "gone" | "cooked" | "eat" | "hat" | "needs" | "rare" | "wind" | "slam" | "swat" | "shrug" | "bested"; x: number; y: number; n?: number; text?: string; id?: number };
export type Task = { kind: "fight" | "chop" | "pick" | "mine" | "fish"; id: number } | null;
export type Session = {
  tick: number; rng: Rng; you: Player; x: number; y: number; px: number; py: number; face: number; dir: number;
  path: [number, number][]; task: Task; cool: number; work: number; regen: number; stuck: number;
  foes: Foe[]; logsLeft: Int8Array; treeBack: Int32Array; herbBack: Int32Array; oreLeft: Int8Array; veinBack: Int32Array; fishLeft: Int8Array; spotBack: Int32Array; sip: number; fed: number; winter: number; rules: number; dry: number; was: Task; slain: [number, number, number]; fx: Fx[]; saved: boolean; deaths: number;
  // (fourth rules) `at`: the clock when the stretch began, in seconds (the time of the block its dice came from).
  // `dodge`: you stepped away from Old Mossback as he wound up, and will go back at him once it's landed
  at: number; dodge: boolean;
};
// the ids `on` names: creatures first, then trees, then herbs, then veins, then places to fish
export const idOf = { foe: (i: number) => i, tree: (s: Session, i: number) => s.foes.length + i, herb: (s: Session, i: number) => s.foes.length + theWorld().trees.length + i, vein: (s: Session, i: number) => s.foes.length + theWorld().trees.length + theWorld().herbs.length + i, spot: (s: Session, i: number) => s.foes.length + theWorld().trees.length + theWorld().herbs.length + theWorld().veins.length + i };

const SPEED = 40, SPEED_D = 28, BODY = 70, REACH = 300;
// `winter`: the winter this stretch is played in (the year it began), or 0. It's winter if the block the
// stretch's dice came from says so by its own clock; then, once in a long while, a catch is a hat.
export const HAT_IN = 600;
// The rules, by number. A stretch is played, and played again by anyone checking it, under the rules its
// save names (chain.ts says which may be named when), so the rules can be added to without a save
// already made ever reading differently.
//   1  as first played
//   2  nothing fiercer than a slime lives within a good walk of Heartfire, where everyone begins; and
//      work is never luckless for long: a log, a piece of ore or a fish at the latest on the sixth try
//   3  goals, and an even pace. Old trees and rich veins want level 15. What a catch, a pick or a strike
//      turns out to be gets better as you do (FINDS), and a cooked fish teaches more the better you cook
//      (DISHES), so every skill is about as long a road as woodcutting and combat were already. And five
//      rare things turn up, once in a long while, to those doing the work (RARES). And when something
//      sets on you at your work and you see it off, you go back to what you were doing. And the way from
//      Heartfire down to the nearest water is as quiet as the ground round the fire, so a newcomer can
//      get to the sea to fish. And a slime never starts a fight: it only fights back
//   4  Old Mossback (below). And the stretch knows what time it began, where before it knew only
//      whether it was winter: `when`, given to `start`, is that time from here on
//   5  the even pace the third rules meant and missed. They were set by watching someone who walked
//      straight at the nearest thing and took a second over every choice; someone who picks their way
//      well mined eight times as fast as they chopped, and fished and fought twice as fast. Now what a
//      fish, an herb, a piece of ore and a dish teach is set (TEACH) so that each skill, done as well as
//      it can be, keeps woodcutting's pace at every level; and a blow teaches 2 for each point of harm
//      where it taught 4, and a kill half what it did. Woodcutting, and Old Mossback, are as they were
//   6  the cathedral (precinct.ts says where). Its walls, its piers and the masons' lodge are in the
//      way, as trees are, from the footings up: what's in the way is the design, whatever has been
//      built of it so far, so a stretch meets the same walls whenever it's played again. No tree or
//      herb grows on its ground, and nothing wild is at home there. Nothing else is touched: there's
//      nothing to be got at it, in the rules' eyes
export const RULES = 6;
const FOR_GOOD = 0x7fffffff;

// ── Old Mossback (fourth rules). A troll, asleep at the foot of the mountain north-east of Heartfire six
// days in seven: a mossy hillock with a birch on it, three tiles by three that nobody walks through. On
// the seventh, a Saturday by the island's clock, he's up from midnight to midnight, and whoever likes can
// have at him. He never starts it. He's slow and very strong: he swats at whoever's in reach, and every
// so often raises both fists and, two seconds later, brings them down on everything near him; step back
// out of the way in those two seconds (anywhere will do) and you walk back in by yourself once they've
// landed. Leave him be, or fall, and he shakes off whatever was done to him. Wear him right down and he
// sits and is a hill again, for you, until his next visit: once a visit, however many times you rest.
// What's earned isn't chanced on: a rune the first time, a sapling off his back the fifth. Blows landed
// on him teach nothing by themselves (a thing that stands still and can be hit all day would be a way to
// train); seeing him off teaches a good deal, once.
// What everyone at the mound sees is their own troll. Nobody's save leans on anyone else's.
//   hp, hit: KINDS.troll. reach: how near you have to be to strike him (and he you). slam: how near is
//   too near when the fists land. wind: ticks of warning. every: ticks between slams (and a few more, by
//   the dice). swat: ticks between swats. rest: ticks he takes to straighten up after a slam.
//   slamHit: what the fists do, before armour (three off for each step of it). xp: for seeing him off
export const MOSS = { x: 62, y: 43, face: -2.73, reach: 600, slam: 800, wind: 40, every: 200, swat: 26, rest: 34, slamHit: 34, leave: 12 };
const WEEK = 7 * 86400, SATURDAY = 2 * 86400;   // (the first of January 1970 was a Thursday)
// which of his visits a moment falls in (or comes before), and whether he's about at that moment
export const visitOf = (time: number) => Math.floor((time - SATURDAY) / WEEK);
export const visiting = (time: number) => (((time - SATURDAY) % WEEK) + WEEK) % WEEK < 86400;
// the island's clock in a stretch: when it began, and the seconds played since (0 before the fourth rules, which don't keep one)
export const clockOf = (s: Session) => s.at + Math.floor(s.tick / TPS);
// is he up, for you, now? (it's his day, and it's a visit later than the last one you sent him back to sleep on:
// so once a visit, and a stretch whose dice come from an older block than your last one's can't have an earlier visit over again)
export const mossUp = (s: Session) => s.rules >= 4 && visiting(clockOf(s)) && visitOf(clockOf(s)) > s.you.moss;
export const mossOf = (s: Session): Foe | null => s.rules >= 4 ? s.foes[s.foes.length - 1] : null;
const lairAt = (tx: number, ty: number) => Math.abs(tx - MOSS.x) <= 1 && Math.abs(ty - MOSS.y) <= 1;
function mossFresh(f: Foe) { f.hp = KINDS.troll.hp; f.wind = 0; f.next = MOSS.every; f.lull = 0; f.cool = 0; }
// his turn, each tick
function mossStep(s: Session, f: Foe) {
  const you = s.you, fighting = s.task?.kind === "fight" && s.task.id === f.id;
  if (f.dead) return;
  if (!mossUp(s)) { if (fighting) { s.task = null; s.path = []; } if (f.hp < KINDS.troll.hp || f.wind) mossFresh(f); s.dodge = false; return; }
  const dx = s.x - f.x, dy = s.y - f.y, d2 = dx * dx + dy * dy, roused = fighting || f.hp < KINDS.troll.hp || f.wind! > 0;
  if (!roused) return;
  // left alone long enough, or from far enough off, he shakes it off
  if (!fighting && !s.dodge) { if (++f.lull! > TPS * 8 || d2 > (MOSS.leave * U) ** 2) { mossFresh(f); s.fx.push({ t: s.tick, kind: "shrug", x: f.x, y: f.y, id: f.id }); return; } } else f.lull = 0;
  if (f.wind! > 0) {
    if (--f.wind! > 0) return;
    // the fists land
    const hit = d2 <= MOSS.slam * MOSS.slam; let dmg = 0;
    if (hit) { dmg = Math.max(8, MOSS.slamHit - 3 * you.gear[2] + roll(s.rng, 6)); you.hp -= dmg; s.fx.push({ t: s.tick, kind: "hurt", x: s.x, y: s.y, n: dmg, id: f.id }); }
    s.fx.push({ t: s.tick, kind: "slam", x: f.x, y: f.y, id: f.id, n: hit ? 1 : 0 });
    f.cool = MOSS.rest;
    // stepped out of the way: back at him
    if (s.dodge) { s.dodge = false; if (you.hp > 0 && !s.task) { s.task = { kind: "fight", id: f.id }; s.dir = 0; s.work = 0; s.stuck = 0; s.path = wayTo(s, s.task); } }
    return;
  }
  if (--f.next! <= 0) { f.wind = MOSS.wind; f.next = MOSS.every + roll(s.rng, 60); s.fx.push({ t: s.tick, kind: "wind", x: f.x, y: f.y, id: f.id }); return; }
  if (f.cool > 0) { f.cool--; return; }
  if (d2 <= MOSS.reach * MOSS.reach) {
    f.cool = MOSS.swat;
    s.fx.push({ t: s.tick, kind: "swat", x: f.x, y: f.y, id: f.id });
    if (roll(s.rng, 100) < 55) { const dmg = Math.max(1, 2 + roll(s.rng, KINDS.troll.hit) - you.gear[2]); you.hp -= dmg; s.fx.push({ t: s.tick, kind: "hurt", x: s.x, y: s.y, n: dmg, id: f.id }); }
    else s.fx.push({ t: s.tick, kind: "dodge", x: s.x, y: s.y, id: f.id });
  }
}
// worn right down: he sits, and what's earned is earned
function mossBested(s: Session, f: Foe) {
  const you = s.you;
  f.dead = s.tick; f.hp = 0; f.wind = 0; s.task = null; s.was = null; s.dodge = false; s.path = [];
  you.moss = visitOf(clockOf(s)); you.mossN++;
  const got = you.mossN === 1 ? FOUND : you.mossN === 5 ? FOUND + 1 : -1;
  if (got >= 0) you.rare |= 1 << got;
  gain(s, 0, KINDS.troll.xp);
  s.fx.push({ t: s.tick, kind: "bested", x: f.x, y: f.y, id: f.id, n: got });
}
const TAME = 24, DRY = 6, WAY = 11;
// the nearest place to stand and fish from each camp (the first camp's is where its quiet way leads)
let seas: [number, number][] | null = null;
export function seaOf(camp: number): [number, number] {
  const w = theWorld();
  seas ??= w.camps.map(c => { let best: [number, number] = [c.x, c.y], bd = Infinity; for (const v of w.spots) { const x = v.x + v.fx, y = v.y + v.fy, d = (x - c.x) ** 2 + (y - c.y) ** 2; if (d < bd) { bd = d; best = [x, y]; } } return best; });
  return seas[camp];
}
// Is a tile near the way from Heartfire down to its sea? The way is the one you'd be walked along if you
// tapped that water from the fire (worked out once, on the island as it starts out: nothing felled).
let way: [number, number][] | null = null;
function onTheWay(s: Session, px: number, py: number) {
  if (!way) {
    // (as the island was before anything was added to it, and with every tree standing: the way is the same
    // whichever rules ask first, and whatever the stretch that asks has felled or found felled)
    const w = theWorld(), c = w.camps[0], [sx, sy] = seaOf(0), spot = w.spots.findIndex(v => v.x + v.fx === sx && v.y + v.fy === sy), at = [s.x, s.y], asked = s.rules, felled = s.treeBack;
    s.rules = Math.min(asked, 3); s.treeBack = new Int32Array(felled.length); s.x = c.x * U + U / 2; s.y = (c.y + 1) * U + U / 2; way = [[c.x, c.y + 1], ...wayTo(s, { kind: "fish", id: spot }), [sx, sy]]; [s.x, s.y] = at; s.rules = asked; s.treeBack = felled;
  }
  for (const [x, y] of way) if ((x - px) ** 2 + (y - py) ** 2 < WAY * WAY) return true;
  return false;
}
// what old trees and rich veins ask of you (from the third rules)
export const NEEDS = 15;
// What a catch, a pick or a strike turns out to be: each kind from a level on, and what it taught under
// the third and fourth rules (from the fifth: TEACH, below). Of the kinds your level allows, it's the
// best 45 times in 100, the next 30, then 15, 7 and 3 (and whatever's left over, the plainest).
export const FINDS = {
  fish: [[1, 30, "minnow"], [20, 70, "trout"], [40, 115, "pike"], [60, 180, "salmon"], [80, 220, "sturgeon"]],
  herb: [[1, 22, "yarrow"], [20, 50, "feverfew"], [40, 70, "goldenroot"], [60, 95, "moonwort"], [80, 130, "starbloom"]],
  ore: [[1, 70, "copper"], [20, 150, "iron"], [40, 205, "silver"], [60, 280, "gold"], [80, 380, "moonsteel"]],
} as Record<"fish" | "herb" | "ore", [number, number, string][]>;
const ODDS = [45, 75, 90, 97, 100];
// What each of those teaches from the fifth rules on, in the same order (and a dish: cooked, burnt). Set
// against woodcutting, which nothing here changes: with these, an hour of any of them at its best (the
// walk between, the wait for things to come back, the work) is within a few parts in a hundred of an
// hour's chopping, at level 1 as at 99. A rich vein still gives half as much again.
// (Why these and not rounder ones: fishing has no tool to quicken it, so its catch has to climb where
// an axe's stroke does; herbs are all walking, so theirs climbs most; ore has the same stroke and the
// same luck as wood, so it hardly climbs at all.)
export const TEACH = { fish: [25, 55, 65, 80, 95], herb: [12, 36, 46, 72, 100], ore: [20, 28, 32, 36, 40], dish: [[28, 7], [46, 12], [54, 14], [68, 17], [92, 23]] };
const teaches = (s: Session, what: "fish" | "herb" | "ore", k: number) => s.rules >= 5 ? TEACH[what][k] : FINDS[what][k][1];
// what a fish is cooked into, by how well you cook: from a level on, what one taught under the third and fourth rules, and what a burnt one did
export const DISHES: [number, number, number, string][] = [[1, 30, 8, "grilled fish"], [20, 48, 12, "smoked fish"], [40, 72, 18, "fish stew"], [60, 110, 28, "fish pie"], [80, 150, 38, "a feast"]];
export const tierOf = (table: { 0: number }[], level: number) => { let k = 0; while (k < table.length - 1 && level >= table[k + 1][0]) k++; return k; };
// The rare things: what each is, what it comes of, and how seldom (one in so many logs, pieces of ore,
// picks, catches, wolves). Found once and kept; worn from then on.
export const RARES = [
  { name: "Golden feather", of: "woodcutting", in: 4500 },
  { name: "Miner's lamp", of: "mining", in: 1000 },
  { name: "Four-leaf clover", of: "gathering", in: 2200 },
  { name: "Old crown", of: "fishing", in: 2000 },
  { name: "Wolf pelt", of: "wolves", in: 750 },
  // (these two aren't chanced on: they're Old Mossback's, for the first time you send him back to sleep, and the fifth)
  { name: "Mossback's rune", of: "Old Mossback", in: 0 },
  { name: "Mossback's sapling", of: "Old Mossback", in: 0 },
] as const;
export const FOUND = 5;   // how many of the rare things are found by chance, doing the work (the first so many)
// (`when`: from the fourth rules, the time of the block the stretch's dice came from, in seconds: what season
// it is and whether it's Old Mossback's day are both read off it. Before them, as it always was: the winter
// the stretch is played in (the year it began), or 0)
export function start(you: Player, seed: string, when = 0, rules = RULES): Session {
  const w = theWorld(), rng = rngOf(seed), c = w.camps[Math.min(you.camp, w.camps.length - 1)];
  const winter = rules >= 4 ? (isWinter(when) ? winterOf(when) : 0) : when;
  const s: Session = {
    tick: 0, rng, you: { ...structuredClone(you), moss: you.moss ?? 0, mossN: you.mossN ?? 0 }, x: c.x * U + U / 2, y: (c.y + 1) * U + U / 2, px: 0, py: 0, face: 4, dir: 0,
    path: [], task: null, cool: 0, work: 0, regen: 0, stuck: 0, foes: [], logsLeft: new Int8Array(w.trees.length), treeBack: new Int32Array(w.trees.length), herbBack: new Int32Array(w.herbs.length), oreLeft: new Int8Array(w.veins.length), veinBack: new Int32Array(w.veins.length), fishLeft: new Int8Array(w.spots.length), spotBack: new Int32Array(w.spots.length), sip: 0, fed: 0, winter, rules, dry: 0, was: null, slain: [0, 0, 0], fx: [], saved: false, deaths: 0, at: rules >= 4 ? when : 0, dodge: false,
  };
  s.px = s.x; s.py = s.y;
  for (let i = 0; i < w.trees.length; i++) s.logsLeft[i] = (w.trees[i].big ? 6 : 3) + roll(rng, 3);
  for (let i = 0; i < w.veins.length; i++) s.oreLeft[i] = (w.veins[i].rich ? 9 : 4) + roll(rng, 3);
  for (let i = 0; i < w.spots.length; i++) s.fishLeft[i] = 5 + roll(rng, 5);
  // (sixth rules) the cathedral's ground is cleared: what grew there is felled and picked, and doesn't come back
  if (rules >= 6) {
    w.trees.forEach((t, i) => { if (onGround(t.x, t.y)) s.treeBack[i] = FOR_GOOD; });
    w.herbs.forEach((h, i) => { if (onGround(h.x, h.y)) s.herbBack[i] = FOR_GOOD; });
  }
  // creatures: scattered away from the fires, fiercer further out
  for (let n = 0; n < 56; n++) {
    let x = 0, y = 0;
    for (let k = 0; k < 40; k++) {
      x = 2 + roll(rng, W - 4); y = 2 + roll(rng, H - 4);
      if (open(x, y) && w.tiles[y * W + x] !== T.Sand && !w.camps.some(c => Math.abs(c.x - x) + Math.abs(c.y - y) < 9) && !(rules >= 4 && lairAt(x, y)) && !(rules >= 6 && onGround(x, y))) break;
    }
    const far = Math.abs(x - W / 2) + Math.abs(y - H / 2), p = roll(rng, 100), tame = (rules >= 2 && Math.abs(x - w.camps[0].x) + Math.abs(y - w.camps[0].y) < TAME) || (rules >= 3 && onTheWay(s, x, y));
    const kind: Kind = tame ? "slime" : far > 34 && p < 30 ? "bear" : far > 18 && p < 60 ? "wolf" : p < 25 ? "wolf" : "slime";
    s.foes.push({ id: n, kind, x: x * U + U / 2, y: y * U + U / 2, hp: KINDS[kind].hp, home: [x, y], dir: 0, wait: roll(rng, 60), cool: 0, dead: 0 });
  }
  // (fourth rules) and Old Mossback, where he always is: the last of them
  if (rules >= 4) s.foes.push({ id: s.foes.length, kind: "troll", x: MOSS.x * U + U / 2, y: MOSS.y * U + U / 2, hp: KINDS.troll.hp, home: [MOSS.x, MOSS.y], dir: 0, wait: 0, cool: 0, dead: 0, wind: 0, next: MOSS.every, lull: 0 });
  s.you.hp = Math.min(s.you.hp, maxHp(s.you)) || maxHp(s.you);
  return s;
}

const tileOf = (v: number) => Math.floor(v / U);
function open(tx: number, ty: number) {
  if (tx < 0 || ty < 0 || tx >= W || ty >= H) return false;
  const w = theWorld(), t = w.tiles[ty * W + tx];
  return t !== T.Water && t !== T.Rock && w.treeAt[ty * W + tx] < 0 && !w.plot[ty * W + tx];
}
const solid = (s: Session, tx: number, ty: number) => {
  if (s.rules >= 4 && lairAt(tx, ty)) return true;   // (nobody walks through Old Mossback, asleep or up)
  if (s.rules >= 6 && wallAt(tx, ty)) return true;   // (nor through the cathedral's walls)
  if (!open(tx, ty)) {
    // a felled tree is a stump you can walk over until it grows back
    const i = tx >= 0 && ty >= 0 && tx < W && ty < H ? theWorld().treeAt[ty * W + tx] : -1;
    return !(i >= 0 && s.treeBack[i] > s.tick);
  }
  return false;
};
const blocked = (s: Session, x: number, y: number, r = BODY) =>
  solid(s, tileOf(x - r), tileOf(y - r)) || solid(s, tileOf(x + r), tileOf(y - r)) || solid(s, tileOf(x - r), tileOf(y + r)) || solid(s, tileOf(x + r), tileOf(y + r));
function moveBy(s: Session, o: { x: number; y: number }, dx: number, dy: number, r = BODY) {
  // caught inside something (a tree grown back around a creature): nothing holds it until it's out
  const caught = blocked(s, o.x, o.y, r);
  let moved = false;
  if (dx && (caught || !blocked(s, o.x + dx, o.y, r))) { o.x += dx; moved = true; }
  if (dy && (caught || !blocked(s, o.x, o.y + dy, r))) { o.y += dy; moved = true; }
  return moved;
}
const DIRS: [number, number][] = [[0, 0], [0, -1], [1, -1], [1, 0], [1, 1], [0, 1], [-1, 1], [-1, 0], [-1, -1]];
const faceOf = (dx: number, dy: number) => { let best = 4, bd = -1e9; for (let i = 1; i <= 8; i++) { const v = DIRS[i][0] * dx + DIRS[i][1] * dy; const n = DIRS[i][0] && DIRS[i][1] ? v * 181 >> 8 : v; if (n > bd) { bd = n; best = i; } } return best; };
// a step of `speed` toward (tx, ty); true when there
function toward(s: Session, o: { x: number; y: number }, tx: number, ty: number, speed: number, r = BODY) {
  const dx = tx - o.x, dy = ty - o.y, d = isqrt(dx * dx + dy * dy);
  if (d <= speed) { moveBy(s, o, dx, dy, r); return true; }
  return !moveBy(s, o, Math.trunc(dx * speed / d), Math.trunc(dy * speed / d), r) && d < U;
}

// the way to a tile, around water, rock and trees (breadth first, so the same way every time)
export function pathTo(s: Session, gx: number, gy: number): [number, number][] {
  const sx = tileOf(s.x), sy = tileOf(s.y), prev = new Int32Array(W * H).fill(-1), q = [sy * W + sx];
  prev[sy * W + sx] = sy * W + sx;
  // walk to the nearest open tile to the goal if the goal itself is solid
  // (from the sixth rules, shut is what's in the way now: a wall is, and a stump isn't)
  const shut = s.rules >= 6 ? solid(s, gx, gy) : !open(gx, gy);
  const goalOk = (i: number) => (i % W === gx && Math.floor(i / W) === gy) || (shut && Math.abs(i % W - gx) <= 1 && Math.abs(Math.floor(i / W) - gy) <= 1);
  for (let h = 0; h < q.length; h++) {
    const i = q[h];
    if (goalOk(i)) { const out: [number, number][] = []; for (let j = i; j !== sy * W + sx; j = prev[j]) out.push([j % W, Math.floor(j / W)]); return out.reverse(); }
    const x = i % W, y = Math.floor(i / W);
    for (let d = 1; d <= 8; d++) {
      const nx = x + DIRS[d][0], ny = y + DIRS[d][1], n = ny * W + nx;
      if (nx < 0 || ny < 0 || nx >= W || ny >= H || prev[n] >= 0 || solid(s, nx, ny)) continue;
      if (DIRS[d][0] && DIRS[d][1] && (solid(s, x + DIRS[d][0], y) || solid(s, x, y + DIRS[d][1]))) continue;
      prev[n] = i; q.push(n);
    }
  }
  return [];
}

function gain(s: Session, skill: 0 | 1 | 2 | 3 | 4 | 5, xp: number) {
  const before = levelOf(s.you.xp[skill]);
  s.you.xp[skill] += xp;
  const after = levelOf(s.you.xp[skill]);
  if (after > before) s.fx.push({ t: s.tick, kind: "level", x: s.x, y: s.y, n: after, text: `${SKILLS[skill]} ${after}` });
}
const near = (s: Session, x: number, y: number, r: number) => { const dx = x - s.x, dy = y - s.y; return dx * dx + dy * dy <= r * r; };
// what's right in front of you to act on, nearest first: a creature, a tree, an herb
function inFront(s: Session): Task {
  let best: Task = null, bd = 1e12;
  const consider = (t: Task, x: number, y: number) => { const d = (x - s.x) ** 2 + (y - s.y) ** 2; if (d < REACH * REACH * 1.6 && d < bd) { bd = d; best = t; } };
  for (const f of s.foes) if (!f.dead && (f.kind !== "troll" || mossUp(s))) consider({ kind: "fight", id: f.id }, f.x, f.y);
  const w = theWorld(), tx = tileOf(s.x), ty = tileOf(s.y);
  for (let j = -2; j <= 2; j++) for (let i = -2; i <= 2; i++) {
    const x = tx + i, y = ty + j; if (x < 0 || y < 0 || x >= W || y >= H) continue;
    const ti = w.treeAt[y * W + x]; if (ti >= 0 && s.treeBack[ti] <= s.tick) consider({ kind: "chop", id: ti }, x * U + U / 2, y * U + U / 2);
  }
  w.herbs.forEach((h, i) => { if (s.herbBack[i] <= s.tick && Math.abs(h.x - tx) <= 2 && Math.abs(h.y - ty) <= 2) consider({ kind: "pick", id: i }, h.x * U + U / 2, h.y * U + U / 2); });
  return best;
}
function taskOf(s: Session, id: number): Task {
  const w = theWorld();
  if (id < s.foes.length) return s.foes[id].dead || (s.foes[id].kind === "troll" && !mossUp(s)) ? null : { kind: "fight", id };
  if (id < s.foes.length + w.trees.length) return { kind: "chop", id: id - s.foes.length };
  if (id < s.foes.length + w.trees.length + w.herbs.length) return { kind: "pick", id: id - s.foes.length - w.trees.length };
  if (id < s.foes.length + w.trees.length + w.herbs.length + w.veins.length) return { kind: "mine", id: id - s.foes.length - w.trees.length - w.herbs.length };
  if (id < s.foes.length + w.trees.length + w.herbs.length + w.veins.length + w.spots.length) return { kind: "fish", id: id - s.foes.length - w.trees.length - w.herbs.length - w.veins.length };
  return null;
}
// where a task is, and how close you have to be to do it
export function targetOf(s: Session, t: NonNullable<Task>): [number, number, number] {
  const w = theWorld();
  if (t.kind === "fight") return [s.foes[t.id].x, s.foes[t.id].y, KINDS[s.foes[t.id].kind].reach];
  if (t.kind === "chop") return [w.trees[t.id].x * U + U / 2, w.trees[t.id].y * U + U / 2, 380];
  if (t.kind === "mine") return [w.veins[t.id].x * U + U / 2, w.veins[t.id].y * U + U / 2, 380];
  if (t.kind === "fish") return [w.spots[t.id].x * U + U / 2, w.spots[t.id].y * U + U / 2, 380];
  return [w.herbs[t.id].x * U + U / 2, w.herbs[t.id].y * U + U / 2, 260];
}
// the way to a task, around whatever's between (none if you're already there, or there's no way)
const wayTo = (s: Session, t: Task): [number, number][] => { if (!t) return []; const [gx, gy, reach] = targetOf(s, t); return near(s, gx, gy, reach) ? [] : pathTo(s, tileOf(gx), tileOf(gy)); };
export const atCamp = (s: Session) => theWorld().camps.findIndex(c => near(s, c.x * U + U / 2, c.y * U + U / 2, 2 * U));

// one tick: what you said this tick, then everything moves
// A try at a log, a piece of ore or a fish: the dice as ever (one throw, come what may), and from the
// second rules on, never more than five misses in a row
function lucky(s: Session, chance: number) {
  const hit = roll(s.rng, 100) < chance;
  if (s.rules < 2) return hit;
  if (hit || ++s.dry >= DRY) { s.dry = 0; return true; }
  return false;
}
// which of a table's kinds this one is (third rules; before them, always the plainest)
function found(s: Session, table: [number, number, string][], level: number) {
  if (s.rules < 3) return 0;
  const top = tierOf(table, level), r = roll(s.rng, 100);
  for (let k = 0; k <= top; k++) if (r < ODDS[k]) return top - k;
  return 0;
}
// once in a long while, doing the work, something rare (third rules)
function rare(s: Session, which: number) {
  if (s.rules < 3 || which >= FOUND || roll(s.rng, RARES[which].in) !== 0) return;
  if (!(s.you.rare & (1 << which))) { s.you.rare |= 1 << which; s.fx.push({ t: s.tick, kind: "rare", x: s.x, y: s.y, n: which }); }
}
// an old tree or a rich vein asks for some skill first (third rules): without it, the tap comes to nothing but a word
function able(s: Session, t: Task): Task {
  if (!t || s.rules < 3) return t;
  const w = theWorld(), skill: number = t.kind === "chop" && w.trees[t.id].big ? 1 : t.kind === "mine" && w.veins[t.id].rich ? 2 : -1;
  if (skill < 0 || levelOf(s.you.xp[skill]) >= NEEDS) return t;
  s.fx.push({ t: s.tick, kind: "needs", x: s.x, y: s.y, n: NEEDS, text: SKILLS[skill] });
  return null;
}
export function step(s: Session, evs: Ev[]) {
  const w = theWorld(), you = s.you;
  s.px = s.x; s.py = s.y;
  // a stump doesn't grow back while you're standing on it
  if (s.tick) for (let ty = tileOf(s.y - BODY); ty <= tileOf(s.y + BODY); ty++) for (let tx = tileOf(s.x - BODY); tx <= tileOf(s.x + BODY); tx++) {
    const i = tx >= 0 && ty >= 0 && tx < W && ty < H ? w.treeAt[ty * W + tx] : -1;
    if (i >= 0 && s.treeBack[i] === s.tick) s.treeBack[i] = s.tick + TPS * 2;
  }
  for (const e of evs) {
    // (anything you ask for yourself is what you're doing now: whatever a fight broke off is forgotten)
    if (e.k !== "save" && e.k !== "make" && e.k !== "give") {
      s.was = null;
      // (fourth rules) walking off while Old Mossback has his fists up is stepping out of the way: you'll go back at him. Anything else you ask for is what you want instead
      if (s.rules >= 4) { const m = mossOf(s)!; s.dodge = (e.k === "to" || (e.k === "dir" && e.d !== 0)) && m.wind! > 0 && (s.dodge || (s.task?.kind === "fight" && s.task.id === m.id)); }
    }
    if (e.k === "dir") { s.dir = e.d; if (e.d) { s.path = []; s.task = null; } }
    else if (e.k === "to") { s.dir = 0; s.task = null; s.stuck = 0; s.path = pathTo(s, e.x, e.y); }
    else if (e.k === "on") { s.dir = 0; s.task = able(s, taskOf(s, e.id)); s.work = 0; s.stuck = 0; s.path = s.task ? wayTo(s, s.task) : []; }
    else if (e.k === "act") { s.task = able(s, inFront(s)); s.path = []; s.work = 0; }
    else if (e.k === "save") { const c = atCamp(s); if (c >= 0) { you.camp = c; s.saved = true; } }
    else if (e.k === "make") {
      // at a fire, and only if you carry what it takes
      const c = costOf(you, e.what);
      if (atCamp(s) >= 0 && e.what === 4 && you.fish > 0) {
        // the whole catch, over the fire: some of it burns, less as you learn
        let done = 0; const burn = Math.max(4, 36 - 2 * levelOf(you.xp[5]));
        for (let i = 0; i < you.fish; i++) if (roll(s.rng, 100) >= burn) done++;
        // (before the third rules: 22 for one cooked, 6 for one burnt, however well you cooked. From the fifth: TEACH)
        const burnt = you.fish - done, tier = tierOf(DISHES, levelOf(you.xp[5])), dish = s.rules >= 5 ? TEACH.dish[tier] : s.rules >= 3 ? [DISHES[tier][1], DISHES[tier][2]] : [22, 6]; you.fish = 0; you.meals += done; gain(s, 5, done * dish[0] + burnt * dish[1]);
        s.fx.push({ t: s.tick, kind: "cooked", x: s.x, y: s.y, n: done, text: String(burnt) });
      } else if (atCamp(s) >= 0 && e.what >= 0 && e.what <= 3 && canPay(you, c)) {
        for (const k of STUFF) you[k] -= c![k] ?? 0;
        if (e.what === 3) { you.tonics++; gain(s, 3, 12); } else { const before = maxHp(you); you.gear[e.what]++; you.hp += maxHp(you) - before; }
        s.fx.push({ t: s.tick, kind: "made", x: s.x, y: s.y, n: e.what });
      }
    }
    else if (e.k === "give") {
      const c = atCamp(s), k = STUFF[e.what], n = k ? Math.min(e.n, 4095, you[k]) : 0;   // (4095: the most one give can say)
      if (c >= 0 && k && n > 0) { you[k] -= n; you.gave[c] += n * WORTH[e.what]; s.fx.push({ t: s.tick, kind: "gave", x: s.x, y: s.y, n: n * WORTH[e.what] }); }
    }
  }
  // on the way to something: stop walking once it's in reach, and if it moves, look for the way again
  if (s.task && !s.dir) {
    const [gx, gy, reach] = targetOf(s, s.task);
    if (s.path.length && near(s, gx, gy, reach)) s.path = [];
    else if (s.task.kind === "fight" && s.tick % 12 === 0 && !near(s, gx, gy, 2 * U)) s.path = pathTo(s, tileOf(gx), tileOf(gy));
  }
  // you move: a held direction, else along a path, else toward what you're doing
  if (s.dir) {
    const [dx, dy] = DIRS[s.dir], sp = dx && dy ? SPEED_D : SPEED;
    moveBy(s, s, dx * sp, dy * sp); s.face = s.dir;
  } else if (s.path.length) {
    const [tx, ty] = s.path[0];
    s.face = faceOf(tx * U + U / 2 - s.x, ty * U + U / 2 - s.y);
    if (toward(s, s, tx * U + U / 2, ty * U + U / 2, SPEED)) s.path.shift();
    // held up on the way (a tree's grown back across it): look for another way to where you were going, and stop if there's none
    if (s.x !== s.px || s.y !== s.py) s.stuck = 0;
    else if (s.path.length && ++s.stuck > 8) { const [gx, gy] = s.path[s.path.length - 1]; s.path = s.stuck > 60 ? [] : pathTo(s, gx, gy); if (!s.path.length) s.stuck = 0; }
  } else if (s.task) {
    const t = s.task;
    const [gx, gy, reach] = targetOf(s, t);
    s.face = faceOf(gx - s.x, gy - s.y);
    if (!near(s, gx, gy, reach)) {
      // the last steps, straight at it; held up, look for a way round, and give up if there isn't one
      toward(s, s, gx, gy, SPEED);
      if (s.x !== s.px || s.y !== s.py) s.stuck = 0;
      else if (++s.stuck > 8) { s.path = pathTo(s, tileOf(gx), tileOf(gy)); if (!s.path.length || s.stuck > 60) { s.task = null; s.path = []; s.stuck = 0; } }
    }
    else if (t.kind === "fight") {
      const f = s.foes[t.id];
      if (f.dead) s.task = null;
      else if (s.cool <= 0) {
        s.cool = 14;
        const lvl = levelOf(you.xp[0]);
        s.fx.push({ t: s.tick, kind: "swing", x: s.x, y: s.y, n: s.face });
        if (roll(s.rng, 100) < 62 + Math.min(30, (lvl >> 1) + 4 * you.gear[0])) {
          const dmg = 1 + you.gear[0] + roll(s.rng, 3 + Math.floor(lvl / 5) + 2 * you.gear[0]);
          f.hp -= dmg; if (f.kind !== "troll") gain(s, 0, dmg * (s.rules >= 5 ? 2 : 4));
          s.fx.push({ t: s.tick, kind: "hit", x: f.x, y: f.y, n: dmg, id: f.id });
          if (f.hp <= 0 && f.kind === "troll") mossBested(s, f);
          else if (f.hp <= 0) {
            f.dead = s.tick; gain(s, 0, s.rules >= 5 ? KINDS[f.kind].xp >> 1 : KINDS[f.kind].xp); you.kills++; you.hides += KINDS[f.kind].hide; s.task = null;
            // (how many of each this stretch: slimes, wolves, bears. Not kept in the save; anyone playing it again can count)
            s.slain[f.kind === "slime" ? 0 : f.kind === "wolf" ? 1 : 2]++;
            if (f.kind === "wolf") rare(s, 4);
            // seen off: back to what it broke in on (third rules)
            if (s.was) { s.task = s.was; s.was = null; s.work = 0; s.stuck = 0; s.path = wayTo(s, s.task); }
            s.fx.push({ t: s.tick, kind: "kill", x: f.x, y: f.y, id: f.id, text: KINDS[f.kind].hide ? `+${KINDS[f.kind].hide} hide` : undefined });
          }
        } else s.fx.push({ t: s.tick, kind: "miss", x: f.x, y: f.y, id: f.id });
      }
    } else if (t.kind === "chop") {
      if (s.treeBack[t.id] > s.tick) s.task = null;
      else if (++s.work % strokeOf(you) === 0) {
        s.fx.push({ t: s.tick, kind: "chop", x: w.trees[t.id].x * U + U / 2, y: w.trees[t.id].y * U + U / 2 });
        const lvl = levelOf(you.xp[1]);
        if (lucky(s, 18 + (lvl >> 1))) {
          you.logs++; gain(s, 1, w.trees[t.id].big ? 30 : 18);
          s.fx.push({ t: s.tick, kind: "log", x: s.x, y: s.y, text: "+1 log" });
          rare(s, 0);
          if (--s.logsLeft[t.id] <= 0) {
            s.treeBack[t.id] = s.tick + TPS * 90; s.logsLeft[t.id] = (w.trees[t.id].big ? 6 : 3) + roll(s.rng, 3); s.task = null;
            s.fx.push({ t: s.tick, kind: "fall", x: w.trees[t.id].x * U + U / 2, y: w.trees[t.id].y * U + U / 2 });
          }
        }
      }
    } else if (t.kind === "mine") {
      if (s.veinBack[t.id] > s.tick) s.task = null;
      else if (++s.work % strokeOf(you) === 0) {
        const v = w.veins[t.id];
        s.fx.push({ t: s.tick, kind: "mine", x: v.x * U + U / 2 + v.fx * 110, y: v.y * U + U / 2 + v.fy * 110 });
        if (lucky(s, 20 + (levelOf(you.xp[2]) >> 1))) {
          const k = found(s, FINDS.ore, levelOf(you.xp[2]));
          you.ore++; gain(s, 2, s.rules >= 3 ? (teaches(s, "ore", k) * (v.rich ? 3 : 2)) >> 1 : v.rich ? 34 : 20);
          s.fx.push({ t: s.tick, kind: "ore", x: s.x, y: s.y, n: k });
          rare(s, 1);
          if (--s.oreLeft[t.id] <= 0) { s.veinBack[t.id] = s.tick + TPS * 150; s.oreLeft[t.id] = (v.rich ? 9 : 4) + roll(s.rng, 3); s.task = null; s.fx.push({ t: s.tick, kind: "spent", x: v.x * U + U / 2, y: v.y * U + U / 2 }); }
        }
      }
    } else if (t.kind === "fish") {
      if (s.spotBack[t.id] > s.tick) s.task = null;
      else if (++s.work % 46 === 0) {
        const v = w.spots[t.id];
        s.fx.push({ t: s.tick, kind: "cast", x: v.x * U + U / 2, y: v.y * U + U / 2 });
        if (lucky(s, 22 + (levelOf(you.xp[4]) >> 1))) {
          const k = found(s, FINDS.fish, levelOf(you.xp[4]));
          you.fish++; gain(s, 4, s.rules >= 3 ? teaches(s, "fish", k) : 26);
          s.fx.push({ t: s.tick, kind: "fish", x: v.x * U + U / 2, y: v.y * U + U / 2, n: k });
          rare(s, 3);
          // in winter, once in a long while, what comes up is a hat
          if (s.winter && roll(s.rng, HAT_IN) === 0) { if (!you.hat) you.hat = s.winter; s.fx.push({ t: s.tick, kind: "hat", x: s.x, y: s.y, n: s.winter }); }
          // after a few, they've gone elsewhere for a while
          if (--s.fishLeft[t.id] <= 0) { s.spotBack[t.id] = s.tick + TPS * 100; s.fishLeft[t.id] = 5 + roll(s.rng, 5); s.task = null; s.fx.push({ t: s.tick, kind: "gone", x: v.x * U + U / 2, y: v.y * U + U / 2 }); }
        }
      }
    } else {
      if (s.herbBack[t.id] <= s.tick) {
        // the better you know them, the likelier there's a second worth taking
        const n = 1 + (roll(s.rng, 100) < Math.min(60, levelOf(you.xp[3])) ? 1 : 0);
        const k = found(s, FINDS.herb, levelOf(you.xp[3]));
        s.herbBack[t.id] = s.tick + TPS * 120; you.herbs += n; gain(s, 3, s.rules >= 3 ? teaches(s, "herb", k) : 18 + roll(s.rng, 10));
        s.fx.push({ t: s.tick, kind: "herb", x: s.x, y: s.y, n, text: s.rules >= 3 ? FINDS.herb[k][2] : undefined });
        rare(s, 2);
      }
      s.task = null;
    }
  }
  if (s.cool > 0) s.cool--;
  // creatures: those near you wake and move; those far off stand still (so they cost nothing)
  for (const f of s.foes) {
    if (f.kind === "troll") { mossStep(s, f); continue; }
    if (f.dead) { if (s.tick - f.dead > TPS * 150 && !near(s, f.home[0] * U, f.home[1] * U, 12 * U)) { f.dead = 0; f.hp = KINDS[f.kind].hp; f.x = f.home[0] * U + U / 2; f.y = f.home[1] * U + U / 2; } continue; }
    const dx = s.x - f.x, dy = s.y - f.y, far = Math.abs(dx) + Math.abs(dy);
    if (far > 18 * U) continue;
    const k = KINDS[f.kind];
    if (f.cool > 0) f.cool--;
    const fighting = s.task?.kind === "fight" && s.task.id === f.id;
    // by a fire nothing hunts you; nor on the sand, unless it's you that started it
    const safe = atCamp(s) >= 0 || (w.tiles[tileOf(s.y) * W + tileOf(s.x)] === T.Sand && s.task?.kind !== "fight");
    // (from the third rules a slime never starts it: it only fights back)
    if (!safe && ((far < k.sense * U && (f.kind !== "slime" || s.rules < 3)) || fighting)) {
      if (dx * dx + dy * dy > (k.reach - 40) ** 2) toward(s, f, s.x, s.y, k.speed, 60);
      else if (f.cool <= 0) {
        f.cool = 22;
        if (roll(s.rng, 100) < 55) {
          const dmg = Math.max(1, 1 + roll(s.rng, k.hit) - you.gear[2]);
          you.hp -= dmg; s.fx.push({ t: s.tick, kind: "hurt", x: s.x, y: s.y, n: dmg, id: f.id });
        } else s.fx.push({ t: s.tick, kind: "dodge", x: s.x, y: s.y, id: f.id });
        // you fight back by yourself, unless you're busy with another fight or walking away
        if (s.task?.kind !== "fight" && (s.task || !s.path.length) && !s.dir) { if (s.rules >= 3) s.was = s.task; s.task = { kind: "fight", id: f.id }; s.path = []; s.work = 0; s.stuck = 0; }
      }
    } else if (--f.wait <= 0) {
      f.wait = 30 + roll(s.rng, 70); f.dir = roll(s.rng, 3) === 0 ? 0 : 1 + roll(s.rng, 8);
      // never wander far from home
      if (Math.abs(tileOf(f.x) - f.home[0]) + Math.abs(tileOf(f.y) - f.home[1]) > 5) f.dir = faceOf(f.home[0] * U - f.x, f.home[1] * U - f.y);
    } else if (f.dir) { const [ddx, ddy] = DIRS[f.dir]; if (!moveBy(s, f, ddx * (k.speed >> 1), ddy * (k.speed >> 1), 60)) f.dir = 0; }
  }
  // you heal slowly, and fully by a fire
  if (atCamp(s) >= 0) { if (you.hp < maxHp(you) && s.tick % 10 === 0) { you.hp++; if (you.hp === maxHp(you)) s.fx.push({ t: s.tick, kind: "heal", x: s.x, y: s.y }); } }
  else if (++s.regen >= TPS * 6) { s.regen = 0; if (you.hp < maxHp(you)) you.hp++; }
  // a fight going badly: you drink a tonic, if you've one (and haven't just had one)
  if (s.sip > 0) s.sip--;
  if (you.hp > 0 && you.tonics > 0 && !s.sip && atCamp(s) < 0 && you.hp * 100 <= maxHp(you) * 35) {
    you.tonics--; s.sip = TPS * 4; you.hp = Math.min(maxHp(you), you.hp + Math.max(6, (maxHp(you) * 45 / 100) | 0));
    s.fx.push({ t: s.tick, kind: "drink", x: s.x, y: s.y });
  }
  // hurt, and carrying a meal: you eat as you go, and it mends you a little at a time
  if (s.fed > 0) { if (--s.fed % TPS === 0 && you.hp > 0 && you.hp < maxHp(you)) you.hp++; }
  else if (you.hp > 0 && you.meals > 0 && atCamp(s) < 0 && you.hp * 100 <= maxHp(you) * 70) { you.meals--; s.fed = TPS * (6 + (levelOf(you.xp[5]) >> 2)); s.fx.push({ t: s.tick, kind: "eat", x: s.x, y: s.y }); }
  // dying: you wake at the fire you last saved at, having dropped half of what you carried
  if (you.hp <= 0) {
    const c = w.camps[you.camp], wx = s.x, wy = s.y;
    you.hp = maxHp(you); you.logs >>= 1; you.ore >>= 1; you.herbs >>= 1; you.hides >>= 1; you.fish >>= 1; s.deaths++; s.fed = 0; s.was = null;
    if (s.rules >= 4) { const m = mossOf(s)!; s.dodge = false; if (!m.dead) mossFresh(m); }
    s.x = s.px = c.x * U + U / 2; s.y = s.py = (c.y + 1) * U + U / 2; s.path = []; s.task = null; s.dir = 0;
    s.fx.push({ t: s.tick, kind: "fall", x: wx, y: wy, text: "You died" });   // (where it happened)
  }
  if (s.fx.length > 200) s.fx.splice(0, s.fx.length - 200);
  s.tick++;
}

// play a whole segment again: from a save, with its seed and its inputs
export function replay(you: Player, seed: string, evs: Ev[], until?: number, when = 0, rules = RULES): Session {
  const s = start(you, seed, when, rules);
  const end = until ?? (evs.length ? evs[evs.length - 1].t + 1 : 0);
  let i = 0;
  while (s.tick < end) {
    const now: Ev[] = [];
    while (i < evs.length && evs[i].t === s.tick) now.push(evs[i++]);
    step(s, now);
    s.fx.length = 0;
  }
  return s;
}
