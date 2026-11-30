// What there is to work toward, said plainly: what each skill opens up and when, and the rare things
// someone has found (each with which one it was: the first found on the island, the second, ...).
import { FINDS, DISHES, NEEDS, RARES, FOUND } from "./sim";

// by skill (Combat, Woodcutting, Mining, Gathering, Fishing, Cooking): [from this level, this]
const named = (t: (number | string)[][]) => t.slice(1).map(x => [x[0] as number, x[x.length - 1] as string] as [number, string]);
export const LADDER: [number, string][][] = [
  [],
  [[NEEDS, "old trees"]],
  ([[NEEDS, "rich veins"], ...named(FINDS.ore)] as [number, string][]).sort((x, y) => x[0] - y[0]),
  named(FINDS.herb),
  named(FINDS.fish),
  named(DISHES),
];
export const nextAt = (skill: number, level: number) => LADDER[skill].find(([l]) => l > level) ?? null;
export const newAt = (skill: number, level: number) => LADDER[skill].filter(([l]) => l === level).map(x => x[1]);

// (for a look before anyone has found one: the same switch that shows the mastery capes dresses figures in these, turn about)
export const rareShown = (rare: number, n: number) => rare || ((globalThis as any).fathomShow?.capes ? [1, 2, 4, 8, 16, 32, 96, 127][n % 8] : 0);
const nth = (n: number) => `${n}${["th", "st", "nd", "rd"][n % 10 < 4 && (n % 100 < 11 || n % 100 > 13) ? n % 10 : 0]}`;
// the rare things someone carries, each with which one it was (`order`: for each, theirs was the how-manyth found, or earned; 0: not known yet)
export const raresOf = (rare: number, order: number[] = []) => RARES.map((r, i) => rare >> i & 1 ? `${r.name}${order[i] ? ` (the ${order[i] === 1 ? "first" : nth(order[i])} ${i < FOUND ? "found" : "earned"})` : ""}` : "").filter(Boolean);
