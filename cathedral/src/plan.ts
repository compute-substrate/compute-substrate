// The cathedral's design: every stone it will ever have, and the course (the level) each lies in.
// Fixed, and the same for everyone: a cross-shaped church with side aisles, a round east end, two
// west towers with spires and a slender spire over the crossing. One unit is one stone. Stones are
// laid a course at a time from the ground up, so it rises the way a real one did: first the foot of
// every wall, which draws the plan on the ground; then the walls, the roofs and the spires; and last
// of all, as it was in real ones, the floor. Where in the open course a stone goes is the dice's to
// say (rules.ts), never its giver's.
export type At = [x: number, y: number, z: number];

const NAVE = 5, AISLE = 9, WALL = 22, AISLE_WALL = 9;           // half-widths of nave and aisles (their walls), and wall heights
const Z0 = 8, Z1 = 44;                                           // the nave, west to east
const TX = 16, TZ0 = 30, TZ1 = 38, CZ = 34;                      // the transept: its reach, its walls, its middle
const TOWER = 34, TW0 = 4, TW1 = 9, TZ = 2;                      // the west towers: height, x from..to (each side), z from
const pitch = (d: number) => Math.round(d * 1.4);
// a roof's stones `d` steps in from its eaves (`top` steps to the ridge): each step stands as tall as
// the rise to the next, so a steep roof has no gaps
const roof = (y: number, base: number, d: number, top: number) => { const lo = base + pitch(d), hi = d >= top ? lo : base + pitch(d + 1) - 1; return y >= lo && y <= Math.max(lo, hi); };

function solid(x: number, y: number, z: number): boolean {
  const ax = Math.abs(x);
  // the ground course: the whole footprint, so the first stones draw the plan on the ground
  if (y === 0) {
    if (z >= Z0 && z <= Z1 && ax <= AISLE) return true;
    if (z >= TZ0 && z <= TZ1 && ax <= TX) return true;
    if (z >= TZ && z <= Z0 && ax <= TW1) return true;
    if (z > Z1 && Math.hypot(x, z - Z1) < 5.5) return true;
    return buttress(ax, y, z);
  }
  // nave walls, with tall pointed windows, and their gabled roof
  const inNave = z >= Z0 && z <= Z1, inTransept = z >= TZ0 && z <= TZ1;
  if (inNave && ax === NAVE && y <= WALL && !(inTransept && y < WALL - 6)) {
    const w = (z - Z0) % 6;
    const win = y >= 12 && y <= 19 && (w === 2 || w === 3) && !(y === 19 && w === 3);
    // (below the aisle roofs the nave wall stands on arches into the aisles)
    const arch = y <= 7 && (w >= 1 && w <= 4) && !(y === 7 && (w === 1 || w === 4));
    if (!win && !arch) return true;
  }
  if (inNave && !inTransept && ax <= NAVE && roof(y, WALL + 1, NAVE - ax, NAVE)) return true;
  // aisle walls with small windows, and their lean-to roofs up against the nave
  if (inNave && !inTransept && ax === AISLE && y <= AISLE_WALL && !(y >= 4 && y <= 7 && (z - Z0) % 6 === 3)) return true;
  if (inNave && !inTransept && ax > NAVE && ax < AISLE && y === AISLE_WALL + (AISLE - ax)) return true;
  // the transept: side walls, end walls with a great window each, and a gabled roof running across
  if (inTransept && ax > NAVE && ax <= TX) {
    const dz = Math.abs(z - CZ);
    if ((z === TZ0 || z === TZ1) && y <= WALL && !(y >= 10 && y <= 18 && (ax === 10 || ax === 11))) return true;
    if (ax === TX && y <= WALL + pitch(4 - dz) && !(dz <= 1 && y >= 8 && y <= 19 && !(y === 19 && dz === 1))) return true;
  }
  if (inTransept && ax <= TX && roof(y, WALL + 1, 4 - Math.abs(z - CZ), 4)) return true;
  // the slender spire over the crossing
  const cr = Math.max(ax, Math.abs(z - CZ)), up = y - (WALL + 7), half = up < 3 ? 2 : up < 9 ? 1 : 0;
  if (up >= 0 && up <= 17 && cr <= half && (cr === half || up === 0)) return true;
  // the round east end, with windows, under half a cone
  if (z > Z1) {
    const r = Math.hypot(x, z - Z1), a = Math.round(Math.atan2(z - Z1, x) / Math.PI * 12);
    if (r >= 4.5 && r < 5.5 && y <= 20 && !(y >= 9 && y <= 16 && a % 3 === 0 && a > 0 && a < 12)) return true;
    if (y > 20 && y <= 26 && r < 5.5 - (y - 21) && r >= 4.5 - (y - 21)) return true;
  }
  // the east wall of the nave above the round end
  if (z === Z1 && ax <= NAVE && y > 20 && y <= WALL + pitch(NAVE - ax)) return true;
  // the west front: a wall between the towers with a door and a round window, under a gable
  if (z === Z0 && ax < TW0 && y <= WALL + pitch(NAVE - ax) && !(ax <= 1 && y <= 6 && !(y === 6 && ax === 1)) && !(Math.hypot(x, y - 15) < 2.6)) return true;
  // the two west towers: hollow, with open belfries, and a spire each
  if (z >= TZ && z <= Z0 && ax >= TW0 && ax <= TW1) {
    const edge = ax === TW0 || ax === TW1 || z === TZ || z === Z0, mx = Math.abs(ax - 6.5), mz = Math.abs(z - 5);
    if (y <= TOWER && edge && !(y >= 26 && y <= 31 && (mx < 1 || mz < 1) && !(y === 31 && (mx > 0.6 || mz > 0.6) && false))) return true;
    const up = y - TOWER;
    if (up > 0 && up <= 12) { const half = 3 - (up - 1) / 4; if (Math.max(mx, mz) <= half && (Math.max(mx, mz) > half - 1 || up === 1)) return true; }
  }
  return buttress(ax, y, z);
}
// piers standing clear of the aisles, each with an arm flying up to the nave wall
function buttress(ax: number, y: number, z: number): boolean {
  if (z < Z0 + 3 || z > TZ0 - 3 || (z - Z0) % 6 !== 0) return false;
  if ((ax === AISLE + 1 || ax === AISLE + 2) && y <= 12) return true;
  if (ax > NAVE && ax <= AISLE + 1 && y === 13 + (AISLE + 1 - ax)) return true;
  return false;
}

// every stone, a course at a time; within a course, in a fixed order. The ground's stones are two
// courses: those a wall stands on come first of all, and the rest (the floor) last of all
export const COURSES: At[][] = (() => {
  const out: At[][] = [], floor: At[] = [];
  for (let y = 0; y <= 48; y++) {
    const c: At[] = [];
    for (let z = 0; z <= 52; z++) for (let x = -TX - 2; x <= TX + 2; x++) if (solid(x, y, z)) (y === 0 && !solid(x, 1, z) ? floor : c).push([x, y, z]);
    if (c.length) out.push(c);
  }
  out.push(floor);
  return out;
})();
export const FLOOR = COURSES.length - 1;   // which course the floor is: the last
export const TOTAL = COURSES.reduce((n, c) => n + c.length, 0);
// where the n-th stone past the last one goes: the square around it, paved outward ring by ring, for good
export function paving(n: number): At {
  for (let ring = 1; ; ring++) {
    const cells: At[] = [];
    for (let z = -ring - 3; z <= 55 + ring; z++) for (let x = -TX - 3 - ring; x <= TX + 3 + ring; x++) {
      const onRing = z === -ring - 3 || z === 55 + ring || x === -TX - 3 - ring || x === TX + 3 + ring;
      if (onRing) cells.push([x, 0, z]);
    }
    if (n < cells.length) return cells[n];
    n -= cells.length;
  }
}
