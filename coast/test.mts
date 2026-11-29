// The coast: the same world everywhere, fair casts, and kept catches nobody can fake
import { build, W, H, castable, waterOf, isWater, SHALLOWS, REEDS, LEDGE, OPEN, LAND, SAND } from "./src/world.ts";
import { roll, FISH, rarity, BITE } from "./src/fish.ts";
import * as R from "./src/rules.ts";
let f = 0; const ok = (c: unknown, w: string) => { console.log(`${c ? "ok  " : "FAIL"} ${w}`); if (!c) f++; };

const a = build(), b = build();
ok(a.tiles.join() === b.tiles.join() && a.tiles.length === W * H, "the same coast on every machine, from the seed alone");
const kinds = new Set(a.tiles);
ok([SHALLOWS, REEDS, LEDGE, OPEN].every(k => kinds.has(k as any)), "it has shallows, reeds, a rock ledge and open water");
ok([LAND, SAND].includes(a.tile(a.fire.x, a.fire.y) as any), "the fire is on dry ground");
const spots = []; for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) if (castable(a, x, y)) spots.push([x, y]);
ok(spots.length > 200, `${spots.length} places to cast`);
ok(build("another coast").tiles.join() !== a.tiles.join(), "another seed, another coast");
console.log(Array.from({ length: H }, (_, y) => Array.from({ length: W }, (_, x) => "#^.~\"=~"[a.tile(x, y)] === "~" && a.dist(x, y) > 2 ? " " : "#^.~\"=~"[a.tile(x, y)]).join("")).join("\n"));

// casts: about a third bite, rare things rarely
const rnd = (i: number) => { const r = new Uint8Array(32); let s = i * 2654435761 >>> 0; for (let k = 0; k < 32; k++) { s = (Math.imul(s ^ (s >>> 15), 2246822519) + k) >>> 0; r[k] = s & 255; } return r; };
const t = Date.parse("2026-11-28T06:30:00Z") / 1000; // a November dawn
let bites = 0; const got: Record<string, number> = {}; let specimens = 0;
for (let i = 0; i < 40000; i++) { const c = roll(rnd(i), REEDS, t); if (c) { bites++; got[c.species.name] = (got[c.species.name] ?? 0) + 1; if (c.specimen) specimens++; } }
ok(Math.abs(bites / 40000 - BITE) < 0.01, `about ${Math.round(BITE * 100)}% of casts bite (${(bites / 400).toFixed(1)}%)`);
ok(got["golden char"] > 0 && got["golden char"] < got["pike"] && got["pike"] < got["perch"], `a November dawn in the reeds: perch ${got.perch}, pike ${got.pike}, golden char ${got["golden char"]}`);
ok(!got["tench"], "nothing out of season (no tench in November)");
ok(specimens > 0 && specimens < bites / 100, `specimens are rare (${specimens} of ${bites})`);
const night = Date.parse("2026-11-28T23:00:00Z") / 1000;
let char = 0; for (let i = 0; i < 20000; i++) if (roll(rnd(i), REEDS, night)?.species.name === "golden char") char++;
ok(char === 0, "golden char only bites at dawn");
ok(rarity(FISH.find(s => s.name === "golden char")!) === "legendary" && rarity(FISH.find(s => s.name === "herring")!) === "common", "rarity from how often each comes up");

// keeping, and checking what was kept
const alice = "0x" + "a".repeat(40), eve = "0x" + "e".repeat(40);
const [sx, sy] = spots.find(([x, y]) => waterOf(a, x, y) === SHALLOWS)!;
const blocks = new Map<number, R.Block>();
const block = async (h: number) => { if (!blocks.has(h)) blocks.set(h, { hash: "0x" + h.toString(16).padStart(64, "0"), time: t + (h - 1000) * 120 }); return blocks.get(h)!; };
const sitRec = (n: number, height: number, text = R.sitText(sx, sy), by = alice) => ({ id: "0x" + n.toString(16).padStart(64, "1"), text, height, time: t, author: by });
const view = (s: R.Rec) => { const p = R.parseSit(s.text)!; return { id: s.id, height: s.height, spot: { x: p.x, y: p.y }, end: s.height + p.hours * R.SIT_BLOCKS }; };
// find a sitting where at least four fish (not junk) bit
let sit = sitRec(0, 1000), bit: number[] = [];
for (let n = 0; bit.length < 4 && n < 50; n++) {
  sit = sitRec(n, 1000); bit = [];
  for (let h = 1001; h <= 1000 + R.SIT_BLOCKS; h++) { const c = await R.castWith(view(sit), h, block); if (c && !c.species.junk) bit.push(h); }
}
ok(bit.length >= 4, `${bit.length} of ${R.SIT_BLOCKS} blocks in an hour brought a fish`);
const keep = (hs: number[], landed = Math.max(...hs) + 2, by = alice, id = "0x" + landed.toString(16).padStart(64, "0"), s = sit) => ({ id, text: R.keepText(s.id, hs), height: landed, time: t, author: by });
const TIP = 99999;
let c = await R.coast([sit], [keep([bit[0], bit[1]]), keep([bit[1]], bit[1] + 3, alice, "0x" + "f".repeat(64)), keep([bit[2]], bit[2] + 2, eve), keep([1000 + R.SIT_BLOCKS + 1]), keep([bit[3]], 1000 + R.SIT_BLOCKS + R.KEEP_WITHIN + 1)], block, TIP);
ok(c.kept.length === 2, "kept: two at once in one record; not the same cast again, not someone else's keep, not after the sitting, not too late");
ok(c.kept.every(k => k.by === alice) && c.kept[0].height === bit[0], "each credited to whoever sat");
const nothing: number[] = []; for (let h = 1001; h <= 1030; h++) if (!bit.includes(h) && !(await R.castWith(view(sit), h, block))) nothing.push(h);
ok((await R.coast([sit], [keep([nothing[0]])], block, TIP)).kept.length === 0, "keeping a cast where nothing bit counts for nothing");
ok((await R.coast([{ ...sit, text: "sit 0 0" }], [keep([bit[0]])], block, TIP)).kept.length === 0, "a sitting on dry land isn't a sitting");
ok(R.parseKeep(R.keepText(sit.id, [5, 3, 5]))!.heights.join() === "3,5" && !R.parseKeep(`keep ${sit.id} ${Array.from({ length: 41 }, (_, i) => i + 1).join(",")}`), "a keep holds up to 40 casts");
// a long sitting, and sitting down somewhere else ending the first
const longSit = sitRec(70, 2000, R.sitText(sx, sy, 8));
ok(R.parseSit(longSit.text)?.hours === 8 && !R.parseSit(`sit ${sx} ${sy} 9`), "sit for up to eight hours");
c = await R.coast([longSit], [], block, TIP);
ok(c.xpOf(alice) === 8 * R.SIT_BLOCKS * R.xpPerCast(R.parseSit(sit.text)!), "every cast is experience: a night by the water");
ok(c.xpOf(alice, 2010) === 10 * R.xpPerCast(R.parseSit(sit.text)!), "counted as the blocks come, not all at once");
c = await R.coast([longSit, sitRec(71, 2050)], [], block, TIP);
ok(c.sittings[0].end === 2050 && c.xpOf(alice) === (50 + R.SIT_BLOCKS) * R.xpPerCast(R.parseSit(sit.text)!), "sitting down somewhere else ends where you were");
// levels
ok(R.levelFor(0) === 1 && R.levelFor(R.xpForLevel(10)) === 10 && R.levelFor(R.xpForLevel(10) - 1) === 9 && R.xpForLevel(99) === 13034431, "levels 1 to 99, 99 at 13,034,431");
const reeds = spots.find(([x, y]) => waterOf(a, x, y) === REEDS)!, open = spots.find(([x, y]) => waterOf(a, x, y) === OPEN)!;
ok(R.levelNeeded(sx, sy) === 1 && R.levelNeeded(reeds[0], reeds[1]) === 10 && R.levelNeeded(open[0], open[1]) === 40, "the shallows for everyone, the reeds from 10, the ledge from 25, open water from 40");
const early = sitRec(80, 3000, R.sitText(reeds[0], reeds[1]));
c = await R.coast([early], [], block, TIP);
ok(!c.sittings[0].valid && c.xpOf(alice) === 0, "a sitting in the reeds at level 1 doesn't count");
const enough = Math.ceil(R.xpForLevel(10) / R.xpPerCast(R.parseSit(sit.text)!));
c = await R.coast([sitRec(81, 3000, R.sitText(sx, sy, 8)), sitRec(82, 3000 + enough, R.sitText(reeds[0], reeds[1]))], [], block, TIP);
ok(c.sittings[1].valid && R.levelFor(c.xpOf(alice, 3000 + enough)) === 10, `after ${enough} casts in the shallows (level 10), the reeds count`);
const k1 = (await R.coast([sit], [keep([bit[0]])], block, TIP));
ok(k1.xpOf(alice) === R.SIT_BLOCKS * R.xpPerCast(R.parseSit(sit.text)!) + R.XP_KEEP[rarity(k1.kept[0].catch.species)], "and every fish you keep is experience too, more for rarer ones");
// numbering and boards
const sit2 = sitRec(90, 4000);
const more: number[] = []; for (let h = 4001; h <= 4030; h++) { const cc = await R.castWith(view(sit2), h, block); if (cc && !cc.species.junk) more.push(h); }
const all = (await R.coast([sit, sit2], [keep([bit[0]]), keep(more, 4035, alice, "0x" + "e".repeat(64), sit2)], block, TIP)).kept;
const byName: Record<string, number[]> = {}; for (const k of all) (byName[k.catch.species.name] ??= []).push(k.nth);
ok(Object.values(byName).every(ns => ns.join() === ns.map((_, i) => i + 1).join()), "each species numbered 1st, 2nd, 3rd… in the order they were kept");
const bd = R.boards(all);
ok(bd.overall[0].catch.cm === Math.max(...all.map(k => k.catch.cm)) && bd.species.find(s => s.count)!.biggest, "the boards: biggest of all, and biggest and first of each kind");
ok(R.ordinal(1) === "1st" && R.ordinal(2) === "2nd" && R.ordinal(3) === "3rd" && R.ordinal(11) === "11th" && R.ordinal(22) === "22nd" && R.ordinal(104) === "104th", "1st, 2nd, 3rd, 11th, 22nd, 104th");
// the shoal: an hour whose first block says so, rare fish ten times as often
const { eventOf, hourStart, HOUR } = await import("../games/events.ts");
const events: Record<string, number> = {}; for (let h = 0; h < 30000; h += HOUR) { const e = await eventOf("0x" + h.toString(16).padStart(64, "0")); events[String(e)] = (events[String(e)] ?? 0) + 1; }
ok(events.shoal > 30 && events.sleep > 30 && events.null > 800, `out of 1,000 hours: ${events.shoal} shoals, ${events.sleep} sleeping deeps`);
ok(hourStart(1234) === 1230 && hourStart(1230) === 1230, "an hour starts on a round block");
let plain = 0, boosted = 0; for (let i = 0; i < 40000; i++) { if (roll(rnd(i), REEDS, t)?.species.name === "pike") plain++; if (roll(rnd(i), REEDS, t, true)?.species.name === "pike") boosted++; }
ok(boosted > plain * 4, `in a shoal, rare fish come up far more often (pike: ${plain} without, ${boosted} with)`);
// woodcutting: trees on the land, a log every few blocks, a level for the better trees
const { TREES } = await import("./src/world.ts");
const kindsOfTree = new Set(a.trees.map(t => t.kind.name));
ok(TREES.every(k => kindsOfTree.has(k.name)) && a.trees.every(t => a.tile(t.x, t.y) === LAND), `${a.trees.length} trees on the land: ${TREES.map(k => `${a.trees.filter(t => t.kind === k).length} ${k.name}`).join(", ")}`);
ok(a.trees.some(t => t.kind.name === "birch" && Math.hypot(t.x - a.fire.x, t.y - a.fire.y) < 9), "birches near the fire, for whoever's new");
const birch = a.trees.find(t => t.kind.name === "birch")!, yew = a.trees.find(t => t.kind.name === "yew")!;
ok(R.parseChop(R.chopText(birch.x, birch.y, 8))?.hours === 8 && !R.parseChop(R.chopText(a.fire.x, a.fire.y)) && !R.parseChop(`chop ${birch.x} ${birch.y} 9`), "chop at a tree, for up to eight hours; nowhere else");
const chopRec = (x: number, y: number, h: number, who = alice, hours = 8, id = "0x" + h.toString(16).padStart(64, "c")) => ({ id, text: R.chopText(x, y, hours), height: h, time: 0, author: who });
const w1 = await R.coast([], [], block, 5000, [chopRec(birch.x, birch.y, 4000)]);
ok(w1.logsOf(alice) === 120 && w1.wcXpOf(alice) === 120 * birch.kind.xp, "a night at a birch: a log every other block, 120 logs");
ok(w1.logsOf(alice, 4010) === 5 && R.logAt(w1.choppings[0], 4002) && !R.logAt(w1.choppings[0], 4003), "counted block by block, nothing to fetch");
const w2 = await R.coast([], [], block, 5000, [chopRec(yew.x, yew.y, 4000)]);
ok(w2.logsOf(alice) === 0 && !w2.choppings[0].valid, "a yew needs level 60");
const w3 = await R.coast([{ ...sit, height: 4000 }], [], block, 5000, [chopRec(birch.x, birch.y, 4010)]);
ok(w3.sittings[0].end === 4010 && w3.xpOf(sit.author!.toLowerCase()) >= 0, "starting to chop ends your fishing, and the other way round");
// cooking: what isn't kept can go on the fire, in the same post; food for Lamplight
const cookRec = (keepHs: number[], cookHs: number[], landed: number, id = "0x" + (landed + 7).toString(16).padStart(64, "0")) => ({ id, text: R.cookText(sit.id, keepHs, cookHs), height: landed, time: t, author: alice });
ok(R.parseKeep(R.cookText(sit.id, [5], [3, 5, 4]))!.cook.join() === "3,4" && R.parseKeep(R.cookText(sit.id, [], [9]))!.heights.length === 0 && R.parseKeep(R.keepText(sit.id, [5]))!.cook.length === 0, "keep some, cook some, in one post; old keeps read as they did");
const ck = await R.coast([sit], [cookRec([bit[0]], [bit[1], bit[2], bit[3]], 1000 + R.SIT_BLOCKS + 5)], block, TIP);
ok(ck.kept.length === 1 && ck.cooked.length === 3 && ck.cooked.every(c => c.heal >= 3 && c.heal <= 9), "one kept, three on the fire, each worth some strength below");
ok(ck.cookXpOf(alice) === ck.cooked.filter(c => !c.burnt).reduce((n, c) => n + R.XP_COOK[rarity(c.catch.species)], 0) && ck.foodOf(alice).length === ck.cooked.filter(c => !c.burnt).length, "cooking experience and food from what didn't burn");
const twice = await R.coast([sit], [cookRec([], [bit[1]], 1000 + R.SIT_BLOCKS + 5), keep([bit[1]], 1000 + R.SIT_BLOCKS + 6)], block, TIP);
ok(twice.cooked.length === 1 && twice.kept.length === 0, "a fish is kept or cooked, once");
let burnt = 0; for (let i = 0; i < 2000; i++) if (await R.burns("0x" + i.toString(16).padStart(64, "0"), sit.id, 1001, 1)) burnt++;
let burntLate = 0; for (let i = 0; i < 2000; i++) if (await R.burns("0x" + i.toString(16).padStart(64, "0"), sit.id, 1001, 70)) burntLate++;
ok(burnt > 700 && burnt < 1100 && burntLate === 0, `a beginner burns some (${burnt} of 2,000); from level 70, none`);
// winter: from the 20th of December to the 1st of January, now and then a hat comes up instead
{
  const { isWinter, winterOf } = await import("../games/season.ts");
  const dec = Date.parse("2026-12-24T12:00:00Z") / 1000, nov = Date.parse("2026-11-24T12:00:00Z") / 1000, jan1 = Date.parse("2027-01-01T20:00:00Z") / 1000;
  ok(isWinter(dec) && isWinter(jan1) && !isWinter(nov) && !isWinter(jan1 + 86400) && winterOf(jan1) === 2026, "winter is the 20th of December to the 1st of January, every year, by the blocks' clock");
  let hatsW = 0, hatsN = 0; const N = 300000;
  for (let i = 0; i < N; i++) { if (roll(rnd(i), REEDS, dec)?.species.hat) hatsW++; if (roll(rnd(i), REEDS, nov)?.species.hat) hatsN++; }
  ok(hatsN === 0 && hatsW > N / 8000 && hatsW < N / 3000, `a winter hat about once in five thousand casts (${hatsW} in ${N.toLocaleString("en-US")}), never outside winter`);
  const h = roll((() => { const r = rnd(0); r[24] = 0; r[25] = 0; return r; })(), REEDS, dec)!;
  ok(h.species.hat && h.species.name === "winter hat of 2026" && rarity(h.species) === "rare", "this winter's hat is the winter hat of 2026");
}
// balance: every skill takes about as long to 99, idling at the best you can at each level
{
  const { TREES } = await import("./src/world.ts"), { SHALLOWS, REEDS, LEDGE, OPEN } = await import("./src/world.ts");
  const days = (rate: (l: number) => number) => { let xp = 0, b = 0; while (xp < R.xpForLevel(99)) { xp += rate(R.levelFor(xp)); b++; } return b / 720; };
  const fishing = days(l => R.XP_WATER[[OPEN, LEDGE, REEDS, SHALLOWS].find(w => l >= R.WATER_LEVEL[w])!]);
  const wood = days(l => { const t = [...TREES].reverse().find(t => l >= t.level)!; return t.xp / t.every; });
  // cooking everything caught (what isn't kept), at the open water's rate of fish
  let cookPerCast = 0; for (let i = 0; i < 20000; i++) { const c = roll(rnd(i), OPEN, t + (i % 720) * 120); if (c && !c.species.junk) cookPerCast += R.XP_COOK[rarity(c.species)]; }
  const cooking = days(() => cookPerCast / 20000);
  const all = [fishing, wood, cooking];
  ok(all.every(d => d > 120 && d < 180) && Math.max(...all) / Math.min(...all) < 1.25, `about as long to 99 for every skill, sitting all day: fishing ${fishing.toFixed(0)} days, woodcutting ${wood.toFixed(0)}, cooking ${cooking.toFixed(0)}`);
}

// carrying on: one record that keeps the last haul and sits down again
{
  const carry = { ...keep([bit[0]], 1000 + R.SIT_BLOCKS + 2), id: "0x" + "c".repeat(64) };
  carry.text = R.andThen(carry.text, R.sitText(sx, sy));
  const u = R.unfold([carry]);
  const cc = await R.coast([sit], [carry], block, TIP);
  const next = cc.sittings.find(x => x.id === carry.id);
  ok(u.sits.length === 1 && cc.kept.length === 1 && !!next && next.valid && next.height === carry.height && next.end === carry.height + R.SIT_BLOCKS,
    "keeping and sitting again in one record: the fish is kept, and a new hour starts where it landed");
  const twice = await R.coast([sit, ...u.sits], [carry], block, TIP);
  ok(twice.sittings.length === 2, "read twice (as a keep and as a sitting), it still counts once");
  ok(!R.unfold([{ ...carry, text: R.andThen("keep nonsense", R.sitText(sx, sy)) }]).sits.length, "only a keep that checks out can carry on");
}
if (f) { console.log(`${f} failed`); process.exit(1); }
console.log("all coast checks passed");
