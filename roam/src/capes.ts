// Mastery capes. Everyone wears a plain cape in their own colour. Someone who has taken a skill all the
// way to 99 wears that skill's cape instead: longer, trimmed in gold, in the skill's colour, so it can't
// be taken for anything else. With more than one skill there, a pale cape hemmed in the colours of each;
// with all six, the Fathom cape. Nothing is stored for it: it's read off the levels anyone can check.
import { levelOf, SKILLS } from "./sim";

// Combat, Woodcutting, Mining, Gathering, Fishing, Cooking
export const SKILL_COLOURS = ["#b3282d", "#3f9146", "#5f7a9e", "#9a5fb4", "#2f8fb4", "#e0763a"];
export type Mastery = { id: string; name: string; colour: string; hem: string[] };
export function masteryOf(xp: number[]): Mastery | null {
  const got = xp.map((x, i) => levelOf(x) >= 99 ? i : -1).filter(i => i >= 0);
  if (!got.length) return null;
  if (got.length === 1) return { id: `s${got[0]}`, name: `${SKILLS[got[0]]} cape`, colour: SKILL_COLOURS[got[0]], hem: [] };
  if (got.length < SKILLS.length) return { id: `m${got.join("")}`, name: "Mastery cape", colour: "#efe9f2", hem: got.map(i => SKILL_COLOURS[i]) };
  return { id: "all", name: "Fathom cape", colour: "#1c3558", hem: SKILL_COLOURS };
}
// For a look at them before anyone has one: a page can ask for every figure to be shown in a mastery
// cape, turn about (it changes nothing but what that one browser draws).
const SHOW = [[0], [1], [2], [3], [4], [5], [1, 4], [0, 1, 2, 3, 4, 5]], FULL = 14_000_000;
export const capeShown = (xp: number[], n: number): Mastery | null => masteryOf(xp) ?? ((globalThis as any).fathomShow?.capes ? masteryOf([0, 1, 2, 3, 4, 5].map(i => SHOW[n % SHOW.length].includes(i) ? FULL : 0)) : null);
