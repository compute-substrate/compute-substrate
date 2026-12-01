// The cathedral's design and how it's built from records: npx tsx test.mts
import { COURSES, TOTAL, paving } from "./src/plan";
import * as R from "./src/rules";
let f = 0; const ok = (c: unknown, w: string) => { console.log(`${c ? "ok  " : "FAIL"} ${w}`); if (!c) f++; };
const key = (p: number[]) => p.join(",");

// the design
const all = COURSES.flat(), set = new Set(all.map(key));
ok(set.size === TOTAL && TOTAL > 5000 && TOTAL < 12000, `the design is ${TOTAL} stones in ${COURSES.length} courses, none twice`);
ok(COURSES.every((c, i) => c.length > 0 && c.every(p => p[1] === COURSES[i][0][1])) && COURSES.every((c, i) => i === 0 || c[0][1] > COURSES[i - 1][0][1]), "every course is one level, each above the last");
let floating = 0;
for (const [x, y, z] of all) { if (y === 0) continue; let held = false; for (let dx = -1; dx <= 1 && !held; dx++) for (let dz = -1; dz <= 1 && !held; dz++) if (set.has(key([x + dx, y - 1, z + dz]))) held = true; if (!held) floating++; }
ok(floating / TOTAL < 0.01, `almost every stone rests on one below it (${floating} don't: a ridge or a spire's tip)`);
ok(all.every(([x, y, z]) => set.has(key([-x, y, z]))), "it's the same on both sides");
const pave = Array.from({ length: 500 }, (_, i) => paving(i));
ok(new Set(pave.map(key)).size === 500 && pave.every(p => p[1] === 0 && !set.has(key(p))), "past the last stone, the square is paved outward, never on the building and never twice");

// what a stone's record says
ok(R.read("s") && !R.read("stone") && !R.read("") && R.read("s|Ada, born 2026")?.for === "Ada, born 2026", "a stone is \"s\", with or without who it's for");
ok(R.read("s|<b>x</b>")?.for === undefined && R.read("s|" + "a".repeat(41))?.for === undefined && R.write("  Ada   Lovelace ") === "s|Ada Lovelace" && R.write("http://x") === "s", "a dedication is a few plain words, or it's left off");

// building
const A = "0x" + "a1".repeat(20), B = "0x" + "b2".repeat(20);
const id = (i: number) => "0x" + i.toString(16).padStart(64, "0");
const hashOf = async (h: number) => "0x" + (h * 2654435761 >>> 0).toString(16).padStart(64, "f");
const rows: R.Row[] = [
  { id: id(1), text: "s", height: 1000, time: 1, author: A },
  { id: id(2), text: "s|for Ada", height: 1000, time: 1, author: B },
  { id: id(3), text: "s", height: 1300, time: 2, author: A },                     // A again the same day: doesn't count
  { id: id(4), text: "hello", height: 1400, time: 3, author: B },                  // not a stone
  { id: id(5), text: "s", height: 1000 + R.DAY, time: 4, author: A },              // a day later: counts
  { id: id(6), text: "s", height: 0, time: 5, author: B, pending: true },          // not in a block yet
];
const built = await R.build(rows, hashOf);
ok(built.length === 3 && built.map(s => s.id).join() === [id(1), id(2), id(5)].join() && built.map(s => s.n).join() === "1,2,3", "stones count in the network's order: one a day for each key, and only once they're in a block");
ok(built.every(s => s.at[1] === 0 && s.course === 0 && !s.paved) && new Set(built.map(s => key(s.at))).size === 3 && built[1].for === "for Ada", "the first go into the ground course, each in a place of its own");
ok(JSON.stringify(await R.build([...rows].reverse(), hashOf)) === JSON.stringify(built), "anyone replaying the same records gets the same building");
const other = await R.build(rows, async h => "0x" + ((h + 1) * 40503 >>> 0).toString(16).padStart(64, "e"));
ok(built.some((s, i) => key(s.at) !== key(other[i].at)), "where a stone goes depends on its block's fingerprint, which nobody knows beforehand");
const spots = new Set<number>(); for (let i = 0; i < 400; i++) spots.add(R.pick("0x" + "ab".repeat(32), id(i), COURSES[0].length));
ok(spots.size > 300 && R.pick("0x" + "ab".repeat(32), id(7), 1) === 0, "the dice spread stones over the whole course");
ok(R.nextFor(built, A, 1000 + R.DAY + 10) === 1000 + 2 * R.DAY && R.nextFor(built, B, 1000 + R.DAY) === 0 && R.nextFor(built, "0x" + "c3".repeat(20), 5) === 0, "a key is told when its next stone may be laid");

// a whole building, by many hands: courses fill from the ground up, then the square
const many: R.Row[] = Array.from({ length: TOTAL + 30 }, (_, i) => ({ id: id(100 + i), text: "s", height: 5000 + i, time: i, author: "0x" + (i + 1).toString(16).padStart(40, "0") }));
const whole = await R.build(many, hashOf);
let rising = true; for (let i = 1; i < TOTAL; i++) if (whole[i].at[1] < whole[i - 1].at[1]) rising = false;
ok(rising && new Set(whole.slice(0, TOTAL).map(s => key(s.at))).size === TOTAL && whole.slice(0, TOTAL).every(s => set.has(key(s.at))), "no stone is laid above a course that isn't finished, and every place in the design is filled exactly once");
ok(whole.slice(TOTAL).every(s => s.paved && s.at[1] === 0 && !set.has(key(s.at))) && R.progress(whole).done && R.progress(whole).paved === 30, "once it's finished, later stones pave the square");
const half = R.progress(whole.slice(0, COURSES[0].length + 5));
ok(half.course === 1 && half.inCourse === 5 && half.laid === COURSES[0].length + 5 && !half.done, "and anyone can see which course is being laid");
if (f) { console.log(`${f} failed`); process.exit(1); }
console.log("all cathedral checks passed");
