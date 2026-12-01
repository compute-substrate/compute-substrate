// Where the cathedral stands on the island, and which of the island's tiles it takes. (Its design is
// cathedral/src/plan.ts; how it's built from records, cathedral/src/rules.ts.) Nothing here draws
// anything, and from the sixth rules the sim leans on it, so it's whole numbers only.
//
// The design lies on the island three stones to a tile, its long axis west to east, the way a church
// lies: the towers and the door to the west, the round end to the east. `SITE` is the tile the west
// end's middle falls on (the design's first column, on its axis), in the dell north of Heartfire.
//
// What's in the way is the design's and not the building's: a wall's tile is closed from the day its
// footing is dug, whether or not a stone stands on it yet. The rules couldn't have it otherwise (a
// stretch played again next year has to meet the same walls), and it's what a building site is.
import { COURSES, FLOOR } from "../../cathedral/src/plan";

export const PER = 3;                    // stones to a tile, each way
export const SITE = { x: 46, y: 31 };
export const LONG = 17, HALF = 5;        // tiles: 17 along the axis, 5 to either side of it
const HEAD = 5;                          // courses a walker can't pass under (a doorway's arch starts above them)
// the tile a stone of the design stands on: `col` along the axis from the west end, `row` across it
export const colOf = (z: number) => Math.floor((z - 1) / PER), rowOf = (x: number) => Math.floor((x + 1) / PER);
export const tileOfStone = (x: number, z: number): [number, number] => [SITE.x + colOf(z), SITE.y + rowOf(x)];

const walls = (() => {
  const m = new Uint8Array(LONG * (2 * HALF + 1));
  for (const c of COURSES) for (const [x, y, z] of c) if (y >= 1 && y <= HEAD) m[(rowOf(x) + HALF) * LONG + colOf(z)] = 1;
  return m;
})();
// the masons' lodge, south of the west front, on the way up from Heartfire: a bench with the model on
// it, and the cut stone stacked beside it
export const LODGE = { bench: [SITE.x, SITE.y + HALF] as [number, number], stack: [SITE.x + 1, SITE.y + HALF] as [number, number] };
const lodgeAt = (tx: number, ty: number) => ty === LODGE.bench[1] && (tx === LODGE.bench[0] || tx === LODGE.stack[0]);
// is this tile a wall's (or a pier's, or the lodge's)? Nobody walks through those
export function wallAt(tx: number, ty: number): boolean {
  const i = tx - SITE.x, j = ty - SITE.y;
  return (i >= 0 && i < LONG && j >= -HALF && j <= HALF && walls[(j + HALF) * LONG + i] === 1) || lodgeAt(tx, ty);
}
// the ground given over to it: the building and two tiles round it, and a forecourt before the west
// front, six tiles deep, so the towers and the door can be stood back from (the wood came up to
// within three). No tree or herb grows there, and nothing wild is at home on it
export const COURT = 6;
export const GROUND = { x0: SITE.x - COURT, x1: SITE.x + LONG + 1, y0: SITE.y - HALF - 2, y1: SITE.y + HALF + 2 };
export const onGround = (tx: number, ty: number) => tx >= GROUND.x0 && tx <= GROUND.x1 && ty >= GROUND.y0 && ty <= GROUND.y1;
// is this tile within its walls? (a tile with floor of its own: the nave, the bays off it, the arms, the
// round end, and the porch between the towers)
const floors = (() => {
  const m = new Uint8Array(LONG * (2 * HALF + 1));
  for (const [x, , z] of COURSES[FLOOR]) m[(rowOf(x) + HALF) * LONG + colOf(z)] = 1;
  return m;
})();
export function insideAt(tx: number, ty: number): boolean {
  const i = tx - SITE.x, j = ty - SITE.y;
  return i >= 0 && i < LONG && j >= -HALF && j <= HALF && floors[(j + HALF) * LONG + i] === 1 && walls[(j + HALF) * LONG + i] === 0;
}
