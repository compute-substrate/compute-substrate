// The deep: one dungeon for everyone, runs that replay exactly, relics that come up once
import { plan, play, start, step, descend, atStairs, pack, unpack, tileAt, onRope, allRelics, relicName, FW, FH, FLOOR, LAMP, DEPTH, BOTTOM, MOVES, EMPTY, type State, type Start } from "./src/dungeon.ts";
import * as R from "./src/rules.ts";
let f = 0; const ok = (c: unknown, w: string) => { console.log(`${c ? "ok  " : "FAIL"} ${w}`); if (!c) f++; };

// the world
let reachable = true;
for (let d = 1; d <= DEPTH; d++) {
  const fl = plan(d), seen = new Set([`${fl.rope.x},${fl.rope.y}`]), q = [fl.rope];
  while (q.length) { const p = q.shift()!; for (const [dx, dy] of [[1, 0], [-1, 0], [0, 1], [0, -1]]) { const x = p.x + dx, y = p.y + dy; if (fl.tiles[y * FW + x] === FLOOR && !seen.has(`${x},${y}`)) { seen.add(`${x},${y}`); q.push({ x, y }); } } }
  if ((fl.stairs && !seen.has(`${fl.stairs.x},${fl.stairs.y}`)) || fl.chests.some(c => !seen.has(`${c.x},${c.y}`))) reachable = false;
}
ok(reachable, `all ${DEPTH} floors: the stairs and every chest can be reached from the rope`);
const relics = allRelics();
ok(relics.length > 40 && new Set(relics.map(r => r.id)).size === relics.length, `${relics.length} relics in the deep, ${new Set(relics.map(r => r.name)).size} kinds`);
ok(Array.from({ length: DEPTH }, (_, i) => plan(i + 1).chests.length).every(n => n >= 1 && n <= 5), "every floor has a chest or a few, and none is crowded");
ok(relics.filter(r => r.depth >= 14).every(r => relics.filter(x => x.name === r.name).length === 1) && relics.filter(r => r.name === "bone dice").length === 4, "a few of each near the top, one of each in the deepest floors");
ok(relics.filter(r => r.id === BOTTOM).length === 1 && !plan(DEPTH).stairs && plan(DEPTH).monsters.filter(m => m.kind === "warden" && m.guard).length === 1, "one thing at the bottom, no way further down, and a warden asleep beside it");
const b = plan(DEPTH);
console.log(Array.from({ length: FH }, (_, y) => Array.from({ length: FW }, (_, x) => x === b.rope.x && y === b.rope.y ? "<" : b.chests.some(c => c.x === x && c.y === y) ? "$" : b.monsters.some(m => m.x === x && m.y === y) ? "m" : b.tiles[y * FW + x] ? "." : "#").join("")).join("\n"));

// a careful player: fights what's next to it, rests when hurt, opens chests and graves, goes down, and
// climbs out when it's hurt or deep enough
function bot(seeds: string[] | string, leaveAt: number, state: State = EMPTY, from = 1, o: Start = {}): string[] {
  const ss = typeof seeds === "string" ? Array.from({ length: DEPTH + 1 }, (_, i) => i ? `${seeds}/${i}` : seeds) : seeds;
  const r = start(ss[0], state, from, o); const parts = [""];
  const go = (m: string) => { step(r, m); parts[parts.length - 1] += m; };
  while (!r.over && r.turn < LAMP - 1) {
    if (atStairs(r) && r.floor.depth < leaveAt && ss[parts.length]) { descend(r, ss[parts.length]); parts.push(""); continue; }
    const fl = r.floor;
    if (r.hp <= 5 && r.food.length > 0) { go("q"); continue; }
    const foe = fl.monsters.find(o => o.hp > 0 && Math.abs(o.x - r.x) + Math.abs(o.y - r.y) === 1);
    // fight small things; walk away from big ones (a monster that has to follow you can't hit you)
    if (foe && !(foe.guard && !foe.awake) && (foe.hp <= 4 + r.dmg || ["rat", "bat", "goblin"].includes(foe.kind))) { go(foe.x > r.x ? "e" : foe.x < r.x ? "w" : foe.y > r.y ? "s" : "n"); continue; }
    const lampLow = LAMP - r.turn < 40 + fl.depth * 4;
    if (r.hp <= 6 && !lampLow && !fl.monsters.some(o => o.hp > 0 && o.awake && Math.abs(o.x - r.x) + Math.abs(o.y - r.y) <= 3)) { go("z"); continue; }
    const leaving = fl.depth >= leaveAt || lampLow || !fl.stairs;
    const chestsLeft = fl.things.filter(t => !t.taken && (t.kind === "chest" || t.kind === "grave" || (t.kind === "draught" && r.hp < 9) || t.kind === "whetstone"));
    if (leaving && !chestsLeft.length && onRope(r)) { go("x"); break; }
    const goals = leaving && (!chestsLeft.length || lampLow) ? [fl.rope] : [...chestsLeft, ...(fl.stairs && !leaving ? [fl.stairs] : [fl.rope])];
    if (onRope(r) && goals.length === 1 && goals[0] === fl.rope) { go("x"); break; }
    const prev = new Map<string, string>(), q = [[r.x, r.y]]; prev.set(`${r.x},${r.y}`, "");
    let found: string | null = null;
    while (q.length && !found) { const [x, y] = q.shift()!; for (const [m, dx, dy] of [["n", 0, -1], ["s", 0, 1], ["e", 1, 0], ["w", -1, 0]] as const) { const k = `${x + dx},${y + dy}`; if (prev.has(k) || tileAt(fl, x + dx, y + dy) !== FLOOR || fl.monsters.some(o => o.guard && !o.awake && o.hp > 0 && o.x === x + dx && o.y === y + dy)) continue; if (fl.stairs && fl.stairs.x === x + dx && fl.stairs.y === y + dy && !goals.includes(fl.stairs as any)) continue; prev.set(k, `${x},${y},${m}`); q.push([x + dx, y + dy]); if (goals.some(g => g.x === x + dx && g.y === y + dy)) { found = k; break; } } }
    if (!found) { go("z"); continue; }
    let k = found, first = "z";
    while (prev.get(k)) { const [px, py, m] = prev.get(k)!.split(","); first = m; k = `${px},${py}`; }
    go(first);
  }
  return parts.filter((p, i) => p || i === parts.length - 1);
}
const flat = (parts: string[]) => parts.join("");
const seedsOf = (seed: string) => Array.from({ length: DEPTH + 1 }, (_, i) => i ? `${seed}/${i}` : seed);
const depths: number[] = []; let outs = 0, dead = 0;
for (let s = 0; s < 400; s++) {
  const sd = `run${s}`, m = bot(sd, 2 + (s % 14)), r = play(seedsOf(sd), m);
  if (r.over === "out") { outs++; depths.push(r.deepest); } else dead++;
}
const hist = (xs: number[]) => Array.from({ length: DEPTH }, (_, i) => xs.filter(x => x === i + 1).length).map((n, i) => n ? `${i + 1}:${n}` : "").filter(Boolean).join(" ");
console.log(`  a careful bot, 400 runs aiming for floors 2 to 15: ${outs} came back up, ${dead} didn't. Came back from: ${hist(depths)}`);
ok(outs > 100 && dead > 50 && Math.max(...depths) < DEPTH, "coming back is common, dying is too, and nobody just walks to the bottom");

const mp = bot("pack", 4), m = flat(mp);
ok(unpack(pack(m)) === m && unpack(pack(m + "z")) === m + "z", "moves pack two to a character and back, odd or even");
ok(pack("z".repeat(LAMP)).length <= 430, "a whole lamp's worth of moves fits in one record");
ok(JSON.stringify(play(seedsOf("pack"), mp)) === JSON.stringify(play(seedsOf("pack"), mp)), "the same moves end in the same place, carrying the same things");
// floor by floor: the stairs stop you; the next floor waits for a new seed
{ const r = start("stairs"); const f = r.floor; r.x = f.stairs!.x; r.y = f.stairs!.y;
  ok(atStairs(r) && r.floor.depth === 1, "standing on the stairs doesn't take you down by itself");
  const ev = descend(r, "next"); ok(r.floor.depth === 2 && r.seed === "next" && ev.some(e => /Floor 2/.test(e)), "going down: the next floor, with its own seed");
  const a = play(["s", "a"], ["", ""]), b = play(["s", "a"], ["z"]); ok(a.broken && !b.broken, "a part that doesn't end on the stairs can't be followed by another"); }

// the history: coming home, falling, racing
const alice = "0x" + "a".repeat(40), bob = "0x" + "b".repeat(40), eve = "0x" + "e".repeat(40), t = 1764300000;
const block = async (h: number) => ({ hash: "0x" + h.toString(16).padStart(64, "0"), time: t + h * 120 });
const goRec = (n: number, height: number, by: string) => ({ id: "0x" + n.toString(16).padStart(64, "0"), text: "go", height, time: t, author: by });
const end = (kind: "up" | "fell" | "down", g: R.Rec, moves: string, height: number, by = g.author!, n = height) => ({ id: "0x" + n.toString(16).padStart(64, "f"), text: R.endText(kind, g.id, pack(moves)), height, time: t + height, author: by });
// a descent's seeds when each floor's down record lands four blocks after the last
const STEP = 4;
const chainSeeds = async (g: R.Rec) => { const out = [await R.seedFor(g, block)]; for (let i = 1; i <= DEPTH; i++) out.push(await R.seedOf((await block(g.height + STEP * i + 1)).hash, g.id, i)); return out; };
// its records: a down for every floor gone down, then the ending
const records = (kind: "up" | "fell", g: R.Rec, parts: string[], by = g.author!) => [...parts.slice(0, -1).map((p, i) => end("down", g, p, g.height + STEP * (i + 1), by, g.height * 100 + i)), end(kind, g, parts[parts.length - 1], g.height + STEP * parts.length, by)];
// find a run of alice's that comes up with a relic
let ga = goRec(1, 1000, alice), ma: string[] = [], ra = play("x", "");
for (let n = 1; n < 80; n++) { ga = goRec(n, 1000, alice); const sd = await chainSeeds(ga); ma = bot(sd, 3); ra = play(sd, ma); if (ra.over === "out" && ra.carried.length && ma.length > 1) break; }
ok(ra.over === "out" && ra.carried.length && ma.length > 1, `alice goes down ${ma.length - 1} floor${ma.length === 2 ? "" : "s"} and comes up from floor ${ra.deepest} with ${ra.carried.map(relicName).join(", ")}`);
const recA = records("up", ga, ma), upA = recA[recA.length - 1];
ok(R.parseEnd(upA.text)?.moves === ma[ma.length - 1], "the record reads back to the same moves");
let h = await R.history([ga], recA, block);
ok(h.returns.length === 1 && ra.carried.every(id => h.home.get(id)?.by === alice), "her relics are hers, checked floor by floor");
ok((await R.history([ga], [upA], block)).returns.length === 0, "without the floors in between, the ending doesn't check out");
ok((await R.history([ga], [...recA.slice(0, -1), end("up", ga, ma[ma.length - 1].slice(0, -1) + "z", upA.height)], block)).returns.length === 0, "a run that didn't end climbing out isn't a return");
ok((await R.history([ga], recA.map(r => ({ ...r, author: eve })), block)).returns.length === 0, "someone else can't bring up her run");
const early = recA.map((r, i) => i === 0 ? { ...r, height: ga.height + 1 } : r);
ok((await R.history([ga], early, block)).returns.length === 0, "a floor gone down before its fights were drawn doesn't count");
ok((await R.history([ga], [...recA.slice(0, -1), { ...upA, height: recA[recA.length - 2].height + R.END_WITHIN + 1 }], block)).returns.length === 0, "not too late");
ok((await R.history([ga], [...recA, end("up", ga, ma[ma.length - 1], upA.height + 10)], block)).returns.length === 1, "one ending per going-down");
// after she's home, the chest is empty for everyone who goes down later
const later = start("later", h.stateAt(2000));
const chestA = ra.carried[0];
const after = (st: State) => { let r = start("x", st); for (let d = 1; d < +chestA.split(".")[0]; d++) r = r; return r; };
void after;
ok(later.state.home.get(chestA) === alice, "when bob goes down later, that chest is already empty");
// a race: bob went down before alice came home, and takes the same chest; whoever lands first has it
let gb = goRec(500, 1001, bob), mb: string[] = [], rb = play("x", "");
for (let n = 500; n < 900; n++) { gb = goRec(n, 1001, bob); const sd = await chainSeeds(gb); mb = bot(sd, 3); rb = play(sd, mb); if (rb.over === "out" && rb.carried.includes(chestA)) break; }
if (rb.carried.includes(chestA)) {
  const recB = records("up", gb, mb), upB = recB[recB.length - 1];
  const race = await R.history([ga, gb], [...recA, ...recB.slice(0, -1), { ...upB, height: upA.height + 2 }], block);
  ok(race.home.get(chestA)?.by === alice && race.returns.find(r => r.by === bob)?.beaten.includes(chestA), "a race for the same chest: the first one home has it, the other came up too late");
  const race2 = await R.history([ga, gb], [...recA.slice(0, -1), { ...upA, height: upB.height + 2 }, ...recB], block);
  ok(race2.home.get(chestA)?.by === bob, "and the other way round when bob lands first");
} else ok(false, "found a race to test");
// falling: what you carried lies where you fell, for whoever comes next
let gc = goRec(800, 3000, bob), mc: string[] = [], rc = play("x", "");
for (let n = 800; n < 1400; n++) { gc = goRec(n, 3000, bob); const sd = await chainSeeds(gc); mc = bot(sd, 9, h.stateAt(3000)); rc = play(sd, mc, h.stateAt(3000)); if ((rc.over === "dead") && rc.carried.length) break; }
ok(rc.over === "dead" && rc.carried.length, `bob dies on floor ${rc.floor.depth} to a ${rc.killedBy}, carrying ${rc.carried.map(relicName).join(", ")}`);
const recC = records("fell", gc, mc), fall = recC[recC.length - 1];
h = await R.history([ga, gc], [...recA, ...recC], block);
const grave = h.stateAt(4000).graves[0];
ok(h.falls.length === 1 && grave && grave.by === bob && grave.depth === rc.floor.depth && grave.relics.join() === rc.carried.join(), "his grave is where he fell, with what he carried");
ok((await R.history([ga, gc], [...recA, ...records("up", gc, mc)], block)).returns.every(r => r.go !== gc.id) && (await R.history([gc], records("fell", gc, [...mc.slice(0, -1), mc[mc.length - 1].slice(0, 3)]), block)).falls.length === 0, "a fall has to be a real death, and a return a real climb out");
// whoever reaches the grave later takes what's in it; once home, it's theirs, and the grave is empty
const st = h.stateAt(5000), floorOfGrave = start("g", st);
ok(floorOfGrave.state.graves[0].relics.length === rc.carried.length, "the grave is there for everyone who goes down after");
ok(h.firstTo.get(1)?.by === alice && h.deepest >= rc.floor.depth, `the first to each floor is remembered (deepest anyone has been: ${h.deepest})`);
// ropes: once someone climbs out of floor N, anyone can go straight down to it, and no deeper
ok(h.stateAt(5000).rope?.depth === ra.deepest && h.stateAt(5000).rope?.by === alice && h.stateAt(999).rope === null, `alice's rope goes down to floor ${ra.deepest}`);
const gd = { ...goRec(2000, 6000, bob), text: R.goText(ra.deepest) }, sdd = await chainSeeds(gd), md = bot(sdd, ra.deepest + 1, h.stateAt(6000), ra.deepest), rdd = play(sdd, md, h.stateAt(6000), ra.deepest);
ok(rdd.from === ra.deepest, "bob goes down her rope");
const ge = { ...goRec(2001, 6000, bob), text: R.goText(ra.deepest + 3) };
const he = await R.history([ga, gc, ge], [...recA, ...recC, ...records("up", ge, md)], block);
ok(he.returns.length === 1, "nobody goes down a rope deeper than anyone has been");
ok(R.goFrom("go") === 1 && R.goFrom("go 7") === 7 && R.goFrom("go 0") === null && R.goFrom("go 07") === null, "go, or go down to a floor");
// the bottom: hard, not impossible
const bottomSt = { ...EMPTY, rope: { depth: DEPTH, by: alice } };
let got = 0; for (let s = 0; s < 300; s++) { const r = play(seedsOf(`bottom${s}`), bot(`bottom${s}`, DEPTH, bottomSt, DEPTH, { food: [9, 9, 9, 9, 9, 9] }), bottomSt, DEPTH, { food: [9, 9, 9, 9, 9, 9] }); if (r.over === "out" && r.carried.includes(BOTTOM)) got++; }
console.log(`  starting on the bottom floor with six big fish to eat, a careful bot came back with the one thing ${got} times in 300`);
ok(got < 60, "the one thing is hard to get (a bot that fights whatever blocks its way rarely or never does; people can lead monsters away)");
// what a descent brings: the deep asleep in some hours
const awake = plan(3).monsters.length, asleep = (() => { const r = start("s", EMPTY, 3, { sleep: true }); for (let i = 0; i < 8; i++) step(r, "z"); return r.floor.monsters.filter(m => m.awake).length; })();
ok(asleep === 0 && awake > 0, "when the deep sleeps, monsters don't stir until you're beside them");
ok(MOVES.length === 7 && unpack(pack("qqnsewzx")) === "qqnsewzx", "seven moves, still two to a character");
// light: the lamp burns a turn of oil a move; a torch brought from Stillwater's logs burns instead
const { TORCH, MAX_TORCHES, TORCH_LOGS, lightOf } = await import("./src/dungeon.ts");
ok(unpack(pack("nntsetzzzt")) === "nntsetzzzt" && unpack(pack("tt")) === "tt" && unpack(pack("nsewzxq")) === "nsewzxq" && unpack("N1") === null, "a torch packs on its own; old runs pack as they did");
const lit = start("torch", EMPTY, 1, { torches: 2 }), dark = start("torch", EMPTY, 1, {});
step(lit, "t"); step(dark, "t");
ok(lit.torches === 1 && lit.torch === TORCH - 1 && lit.turn === 1 && dark.turn === 0, "lighting a torch takes a turn; with none, nothing happens");
for (let i = 0; i < 50; i++) step(lit, "z");
ok(lit.burnt === 0 && lightOf(lit) === 1, "while it burns, the lamp is spared");
const long = start("long", EMPTY, 1, { torches: 3 }), plainRun = start("long", EMPTY, 1, {});
long.floor.monsters = []; plainRun.floor.monsters = []; // just the light, nothing else
for (const m of "ttt") { step(long, m); while (!long.over && long.torch > 0) step(long, "z"); }
while (!long.over) step(long, "z");
while (!plainRun.over) step(plainRun, "z");
ok(long.over === "dark" && plainRun.over === "dark" && long.turn === plainRun.turn + 3 * TORCH, `three torches: light for ${long.turn} turns instead of ${plainRun.turn}, and then the lamp goes out all the same`);
ok(start("x", EMPTY, 1, { torches: 9 }).torches === MAX_TORCHES, `at most ${MAX_TORCHES} torches down at once`);
const logs: R.Logs = (_w, h) => (h >= 9000 ? 75 : 25);
const tg = [goRec(100, 8000, alice), goRec(101, 8100, alice), goRec(102, 9100, alice), goRec(103, 9200, alice), goRec(104, 9300, alice)];
const tf = R.torchesFor(tg, logs);
ok(tg.map(g => tf.get(g.id.toLowerCase())).join() === "2,0,3,2,0", `${TORCH_LOGS} logs a torch; each going-down takes what it can, and what's taken is gone`);
// food: fish cooked at Stillwater, eaten with Q, best first
const fedRun = start("fed", EMPTY, 1, { food: [3, 8, 5] }); fedRun.hp = 2; step(fedRun, "q");
ok(fedRun.hp === 10 && fedRun.food.join() === "5,3", "eating takes the most filling fish first");
const { MAX_FOOD } = await import("./src/dungeon.ts");
const dishes: R.Food = (_w, h) => Array.from({ length: h >= 9200 ? 10 : 4 }, (_, i) => ({ sit: "0xs", height: i, heal: 3 + (i % 5) }));
const fg = [goRec(201, 9010, alice), goRec(202, 9300, alice), goRec(203, 9301, alice)];
const ff = R.foodFor(fg, dishes);
ok(ff.get(fg[0].id.toLowerCase())!.length === 4 && ff.get(fg[1].id.toLowerCase())!.length === MAX_FOOD && ff.get(fg[2].id.toLowerCase())!.length === 0, "each going-down takes what's cooked and not yet taken, up to six");
ok((await R.startOf(goRec(205, 9000, alice), block, 2, [9])).food?.join() === "9", "a descent starts with what it brought");
// ages: when nobody reaches the bottom, the deep sinks after AGE_BLOCKS and a new one opens, with
// new floors and new relics; the first deep stays exactly as it was
const { AGE_BLOCKS, AGE1, relicsOf, bottomOf, slotOf, colorOf } = await import("./src/dungeon.ts");
const sunk = await R.history([], [], block, undefined, undefined, AGE_BLOCKS * 2 + 5);
ok(sunk.ages.length === 3 && sunk.ages[1].from === AGE_BLOCKS && sunk.ageAt(AGE_BLOCKS - 1).n === 1 && sunk.ageAt(AGE_BLOCKS).n === 2, "a deep nobody reaches the bottom of sinks, and the next opens");
const a2 = sunk.ages[1], names2 = relicsOf(a2).map(r => r.name);
ok(new Set(names2).size === names2.length && names2.join() !== relicsOf(AGE1).map(r => r.name).join() && allRelics(a2).length === allRelics().length && allRelics(a2).every(r => r.id.startsWith("2/")), `the second deep: new relics, as many (${names2.slice(-3).join(", ")}; at the bottom, the ${bottomOf(a2).name})`);
ok(plan(5, a2).tiles.join() !== plan(5).tiles.join() && relicName(allRelics(a2)[3].id) === allRelics(a2)[3].name, "new floors too, and every relic still knows its name");
ok(slotOf("frost crown") === "head" && slotOf("black pearl") === "neck" && slotOf("moth lantern") === "hand" && slotOf("bone dice") === null && relicsOf(a2).filter(r => r.from >= 11).every(r => slotOf(r.name)) && colorOf("frost crown") !== colorOf("crown of ash"), "relics you can wear: head, neck, back or hand; the deepest always wearable");
const { lookOf } = await import("../games/look.ts");
const lk = lookOf(alice, [["15.0", 100], ["1.0", 50]], { fishing: 99, woodcutting: 10, cooking: 1 });
ok(lookOf(alice, [], {}).coat.join() === lookOf(alice, [], {}).coat.join() && lookOf(alice, [], {}).coat.join() !== lookOf(eve, [], {}).coat.join(), "everyone's own colours, from their key, the same everywhere");
ok(lk.wear.back?.name === "fishing cape" && Object.keys(lk.wear).length >= 1, `what they wear: ${Object.values(lk.wear).map(p => p!.name).join(", ")}`);
ok(MOVES.length === 7 && R.ordinal(2) === "2nd" && R.ordinal(13) === "13th", "and the small things");

// going again: one record that brings it home and goes straight back down
{
  const both = { ...upA, text: R.endText("up", ga.id, pack(ma[ma.length - 1]), 1) };
  const hb = await R.history([ga], [...recA.slice(0, -1), both], block);
  ok(hb.returns.length === 1 && R.unfoldGos([both]).length === 1 && R.unfoldGos([both])[0].id === both.id && R.goFrom(R.unfoldGos([both])[0].text) === 1,
    "bringing it home and going again in one record: home it is, and a new descent starts from it");
  ok(R.parseEnd(`down ${ga.id} ${pack("e")} then go`) === null, "a floor gone down can't go again");
}

// saving every two floors: a descent that says so ("go 1 2") draws two floors from each save's block,
// and a save holds both floors' moves
{
  const g2 = (n: number) => ({ id: "0x" + n.toString(16).padStart(64, "2"), text: R.goText(1), height: 5000, time: t, author: alice });
  const pairSeeds = async (g: R.Rec) => { const out: string[] = []; for (let i = 0; i <= DEPTH; i++) { const c = Math.floor(i / 2); out.push(await R.seedOf((await block(c ? g.height + STEP * c + 1 : g.height + 1)).hash, g.id, i)); } return out; };
  const pairRecords = (kind: "up" | "fell", g: R.Rec, parts: string[]) => {
    const chunks: string[][] = []; for (let i = 0; i < parts.length; i += 2) chunks.push(parts.slice(i, i + 2));
    const rec = (k: "up" | "fell" | "down", ch: string[], height: number, n: number) => ({ id: "0x" + n.toString(16).padStart(64, "d"), text: R.endText(k, g.id, ch.map(pack).join(".")), height, time: t + height, author: alice });
    return [...chunks.slice(0, -1).map((ch, c) => rec("down", ch, g.height + STEP * (c + 1), g.height * 100 + c)), rec(kind, chunks[chunks.length - 1], g.height + STEP * chunks.length, g.height * 100 + 99)];
  };
  let gp = g2(1), mp2: string[] = [], rp = play("x", "");
  for (let n = 1; n < 120; n++) { gp = g2(n); const sd = await pairSeeds(gp); mp2 = bot(sd, 5); rp = play(sd, mp2); if (rp.over === "out" && mp2.length >= 4) break; }
  ok(R.perOf(gp.text) === 2 && R.perOf("go") === 1 && R.perOf("go 3") === 1 && R.goFrom("go 3 2") === 3, "a new descent says it saves every two floors; older ones every floor");
  const recs = pairRecords("up", gp, mp2);
  const hp = await R.history([gp], recs, block);
  ok(rp.over === "out" && hp.returns.length === 1 && hp.returns[0].depth === rp.deepest, `down ${mp2.length - 1} floors and back in ${recs.length} records instead of ${mp2.length}, and it checks out`);
  ok(hp.returns[0].replay.segments.length === mp2.length, "its replay is still a floor at a time");
  const old = await R.history([{ ...gp, text: "go" }], recs, block);
  ok(old.returns.length === 0, "an older descent can't save two floors at once");
}
if (f) { console.log(`${f} failed`); process.exit(1); }
console.log("all deep checks passed");
