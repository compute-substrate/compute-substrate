// How the cathedral is built, from records alone: anyone replays the same stones to the same
// building. Nothing here is consensus; it's a convention, like every game on the network.
//
//   A stone is a record under TOPIC whose text is "s", or "s|<for whom>" (a few words: a dedication).
//   Stones count in the order the network has them (block, then record id).
//   One stone a day for each key (DAY blocks): a second one sooner doesn't count.
//   A stone goes into the open course of the design (plan.ts): the lowest one not yet full, and the
//   floor last of all. Which of that course's free places it takes is dice: the clock of the block the
//   record landed in (to the second) and that block's height, with the record's id. Neither is known
//   until the block is found, so nobody can choose their place, or wait for a particular one. All of
//   it comes with the record itself, as any node lists it: the building is worked out from its
//   records and nothing else.
//   When the last course is full the cathedral is done, and stones pave the square around it, for good.
import { sha256d } from "../../kit/src/core";
import { COURSES, TOTAL, paving, type At } from "./plan";

export const TOPIC = "cathedral.stone";
export const DAY = 720;   // blocks: about a day
const FOR = /^[\p{L}\p{M}\p{N} '’.,&-]{1,40}$/u;

export type Row = { id: string; text: string; height: number; time: number; author?: string; pending?: boolean };
export type Stone = { id: string; by: string; height: number; time: number; n: number; at: At; course: number; paved: boolean; for?: string };

// what a stone's record says: null if it isn't one
export function read(text: string): { for?: string } | null {
  if (text === "s") return {};
  const m = /^s\|(.*)$/su.exec(text);
  if (!m) return null;
  const f = m[1].replace(/\s+/g, " ").trim();
  return FOR.test(f) ? { for: f } : {};
}
export const write = (dedication?: string) => { const f = (dedication ?? "").replace(/\s+/g, " ").trim(); return f && FOR.test(f) ? `s|${f}` : "s"; };

const hexBytes = (h: string) => { const s = h.replace(/^0x/, ""); const b = new Uint8Array(s.length / 2); for (let i = 0; i < b.length; i++) b[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16); return b; };
// the dice: a number below `n` from a block's clock and height, and a record's id
export function pick(time: number, height: number, id: string, n: number): number {
  const a = new Uint8Array(12), v8 = new DataView(a.buffer); v8.setBigUint64(0, BigInt(Math.floor(time))); v8.setUint32(8, height);
  const b = hexBytes(id), d = sha256d(Uint8Array.from([...a, ...b]));
  let v = 0n; for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(d[i]);
  return Number(v % BigInt(n));
}

// Every stone in its place.
export function build(rows: Row[]): Stone[] {
  const stones = rows.filter(r => !r.pending && r.author && r.height > 0 && read(r.text))
    .sort((a, b) => a.height - b.height || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const out: Stone[] = [], last = new Map<string, number>();
  let course = 0, free = COURSES[0].slice(), n = 0;
  for (const r of stones) {
    const by = r.author!.toLowerCase(), had = last.get(by);
    if (had !== undefined && r.height - had < DAY) continue;
    last.set(by, r.height);
    const said = read(r.text)!;
    let at: At, paved = false, c = course;
    if (n < TOTAL) {
      at = free.splice(pick(r.time, r.height, r.id, free.length), 1)[0];
      if (!free.length && ++course < COURSES.length) free = COURSES[course].slice();
    } else { at = paving(n - TOTAL); paved = true; c = COURSES.length; }
    out.push({ id: r.id, by, height: r.height, time: r.time, n: n + 1, at, course: c, paved, ...(said.for ? { for: said.for } : {}) });
    n++;
  }
  return out;
}
// when this key may lay its next stone: 0 if now, else the block from which it may
export function nextFor(stones: Stone[], by: string, tip: number): number {
  const mine = stones.filter(s => s.by === by.toLowerCase());
  const lastH = mine.length ? mine[mine.length - 1].height : -Infinity;
  return tip + 1 - lastH >= DAY ? 0 : lastH + DAY;
}
// where the building stands: the course being laid, and how much of it is done
export function progress(stones: Stone[]) {
  const laid = Math.min(stones.length, TOTAL);
  let c = 0, left = laid;
  while (c < COURSES.length && left >= COURSES[c].length) { left -= COURSES[c].length; c++; }
  return { laid, total: TOTAL, done: laid >= TOTAL, course: Math.min(c, COURSES.length - 1), courses: COURSES.length, inCourse: left, courseSize: COURSES[Math.min(c, COURSES.length - 1)].length, paved: Math.max(0, stones.length - TOTAL) };
}
