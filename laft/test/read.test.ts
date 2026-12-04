// The page's own reader of code (src/read.ts): the names it finds, where they lead, and how the
// cartridges are laid out by what stands on what. None of this decides what a program does.
import { pieces, outline, uses, families, type Built } from "../src/read.ts";
import { KEYWORDS } from "../src/lang.ts";
import { boot } from "../src/machine.ts";
import { readFileSync, readdirSync } from "node:fs";
let fails = 0; const ok = (c: boolean, m: string) => { if (!c) { fails++; console.log("FAIL", m); } };

// every character of every launch cartridge is in exactly one piece, in order
const carts = [...readdirSync("carts").filter(f => f.endsWith(".laft")).map(f => "carts/" + f), "carts/parts/big.laft"].map(f => ({ f, code: readFileSync(f, "utf8") }));
for (const c of carts) ok(pieces(c.code).map(p => p.s).join("") === c.code, "pieces lose nothing: " + c.f);
ok(pieces(`a="x//y" // note\nb=.5+0x1f`).map(p => p.k + ":" + p.s).join("|") === `id:a|op:=|str:"x//y"|gap: |note:// note|gap:\n|id:b|op:=|num:.5|op:+|num:0x1f`, "strings, notes and numbers: " + pieces(`a="x//y" // note\nb=.5+0x1f`).map(p => p.k + ":" + p.s).join("|"));
ok(pieces(`a="never closed\nb=1`).map(p => p.s).join("") === `a="never closed\nb=1`, "a string left open doesn't swallow the rest");
// the page's reader and the machine's agree on the language's own words
{ const o = outline([...KEYWORDS].join(" "), [], () => null); ok(o.marks.filter(m => m?.w === "word").length === KEYWORDS.size, "the same words as the machine"); }
// ...and on every launch cartridge's own names: the variables the machine gives it, and its functions
for (const c of carts) {
  const o = outline(c.code, [], () => null), m = boot(c.code, "t", { hold: true });
  ok([...m.names].sort().join() === [...o.vars].sort().join(), `the same variables as the machine, ${c.f}: ${[...m.names].sort()} / ${[...o.vars].sort()}`);
  ok(o.fns.every(f => m.has(f.name)) && ["f", "m", "b"].every(n => m.has(n) === o.fns.some(f => f.name === n)), "the same functions as the machine, " + c.f);
}

const big: Built[] = [], tally: Built[] = [{ alias: "d", id: "BIG", see: false }];
const board: Built[] = [{ alias: "d", id: "BIG", see: false }, { alias: "p", id: "PET", see: true }, { alias: "t2", id: "TALLY", see: false }];
const of = (id: string) => id === "TALLY" ? tally : id === "BIG" ? big : [];
{
  const code = `use d="3fa9"\nsee p="81c0"\nn=0 // count\ngrow(a,i){for(i=0;i<a;i++)n+=1 return n}\nf(){cls(1)d.big(n,8,8,4,10)text(p.h,1,1,7)grow(2)if(btnp(4))p.send()t2.d.big(1,1,1,1,1)}`;
  const o = outline(code, board, of), at = (s: string, nth = 0) => o.marks[o.pieces.map((p, i) => p.s === s ? i : -1).filter(i => i >= 0)[nth]];
  ok(o.fns.map(f => `${f.name}(${f.args})`).join(" ") === "grow(a,i) f()", "functions: " + o.fns.map(f => `${f.name}(${f.args})`).join(" "));
  ok(o.vars.join() === "n" && o.held.join() === "n", "variables: " + o.vars + " / held " + o.held);
  ok(JSON.stringify(at("use")) === `{"w":"word"}` && JSON.stringify(at("d")) === `{"w":"door","cart":"BIG","name":null}` && JSON.stringify(at(`"3fa9"`)) === `{"w":"door","cart":"BIG","name":null}`, "the line that brings a cartridge in is a door to it");
  ok(JSON.stringify(at("d.big")) === `{"w":"door","cart":"BIG","name":"big"}`, "d.big leads to big in Big");
  ok(JSON.stringify(at("p.h")) === `{"w":"door","cart":"PET","name":"h"}`, "p.h leads to h in Pet");
  ok(JSON.stringify(at("p.send")) === `{"w":"door","cart":"PET","name":"m"}`, "p.send leads to Pet's m");
  ok(JSON.stringify(at("t2.d.big")) === `{"w":"door","cart":"BIG","name":"big"}`, "through one cartridge into the next: " + JSON.stringify(at("t2.d.big")));
  ok(JSON.stringify(at("grow")) === `{"w":"own","name":"grow","def":true}` && JSON.stringify(at("grow", 1)) === `{"w":"own","name":"grow","def":false}`, "a function, where it's made and where it's called");
  ok(at("a")?.w === "local" && at("i")?.w === "local" && at("cls")?.w === "machine" && at("for")?.w === "word", "parameters, the machine's functions, the language's words");
  ok(JSON.stringify(at("n")) === `{"w":"own","name":"n","def":true}` && JSON.stringify(at("n", 1)) === `{"w":"own","name":"n","def":false}`, "a variable, where it's first set and after");
  ok(uses(o, "ME", "BIG", "big") === 2 && uses(o, "ME", "PET", "h") === 1 && uses(o, "ME", "ME", "n") === 3 && uses(o, "ME", "ME", "grow") === 1 && uses(o, "ME", "BIG", "n") === 0, "how often each name is used");
  ok(outline(`x.y=1 zz.q()`, [], () => null).marks.every(m => m === null), "a dotted name that leads nowhere is left alone");
}
// what only f() touches isn't part of what a shared program holds
{ const o = outline(readFileSync("carts/pet.laft", "utf8"), [], () => null); ok(o.held.join() === "h,z,k,w" && o.vars.includes("u"), "the pet holds " + o.held + " of " + o.vars); }

// families: joined ones together, by how far along they stand; the rest on their own
{
  const n = (id: string, age: number) => ({ id, age });
  const f = families([n("big", 1), n("garden", 2), n("pet", 3), n("tally", 5), n("board", 6), n("visits", 7), n("wall", 4), n("snake", 8), n("fast", 9), n("gold", 10), n("notes", 11)],
    [{ a: "big", b: "tally", k: "use" }, { a: "big", b: "board", k: "use" }, { a: "garden", b: "board", k: "see" }, { a: "pet", b: "board", k: "see" }, { a: "pet", b: "visits", k: "see" }, { a: "snake", b: "fast", k: "from" }, { a: "fast", b: "gold", k: "from" },
     { a: "gone", b: "board", k: "use" }, { a: "gold", b: "snake", k: "from" }, { a: "big", b: "board", k: "see" }]);
  ok(f.families.length === 2 && f.families[0].at.size === 6 && f.families[1].at.size === 3, "two families, the bigger first");
  ok(f.alone.join() === "notes,wall", "the rest on their own, newest first: " + f.alone);
  const a = f.families[0], col = (id: string) => a.at.get(id)!.col;
  ok(col("big") === 0 && col("garden") === 0 && col("pet") === 0 && col("tally") === 1 && col("board") === 1 && col("visits") === 1 && a.cols === 2 && a.rows === 3, "each to the right of what it stands on");
  ok(a.links.length === 5 && a.links.find(l => l.a === "big" && l.b === "board")!.k === "use", "one line a pair; nothing to what isn't there, nothing from the newer to the older");
  const b = f.families[1]; ok(b.cols === 3 && b.at.get("gold")!.col === 2 && b.links.length === 2, "a remix of a remix stands two along");
  // within a column, each as near as it can be to what it's joined to
  ok(a.at.get("tally")!.row < a.at.get("board")!.row && a.at.get("board")!.row < a.at.get("visits")!.row && a.at.get("big")!.row < a.at.get("pet")!.row, "the lines cross as little as they can");
  const again = families([n("notes", 11), n("gold", 10), n("fast", 9), n("snake", 8)], [{ a: "fast", b: "gold", k: "from" }, { a: "snake", b: "fast", k: "from" }]);
  ok(JSON.stringify([...again.families[0].at]) === JSON.stringify([...b.at]), "the same whatever order they're given in");
  ok(families([], []).families.length === 0 && families([n("a", 1)], []).alone.join() === "a", "nothing, and one alone");
}
// ---- newer versions: a writer's remix of their own program under its own title points on from it ----
{
  const { versions } = await import("../src/versions.ts");
  const c = (id: string, title: string, by: string, height: number, parent: string | null = null, pending = false) => ({ id, title, by, height, parent, pending });
  const l = [c("n1", "Notes", "ann", 1), c("n2", "Notes", "ann", 5, "n1"), c("n3", "Notes", "ann", 9, "n2"), c("x", "Notes", "bob", 6, "n1"), c("r", "Notes remix", "ann", 7, "n1"), c("p", "Notes", "ann", 12, "n3", true), c("w", "Wall", "ann", 2)];
  const v = versions(l), at = (id: string) => l.find(x => x.id === id)!;
  ok(v.newer(at("n1"))?.id === "n2" && v.newest(at("n1")).id === "n3" && v.older(at("n3"))?.id === "n2" && v.old(at("n1")) && v.old(at("n2")) && !v.old(at("n3")), "a writer's remix of their own, under the same title, is the newer version, and so on down the line");
  ok(v.older(at("x")) === null && v.newest(at("x")).id === "x", "someone else's remix under the same title is only a remix: nobody can point on from a program but its writer");
  ok(v.older(at("r")) === null && !v.old(at("w")) && v.newest(at("w")).id === "w", "nor is the writer's own remix under another title");
  ok(v.newer(at("n3")) === null, "and one that hasn't landed doesn't count yet");
  const two = versions([c("a", "A", "ann", 1), c("b", "A", "ann", 4, "a"), c("d", "A", "ann", 6, "a")]);
  ok(two.newer({ id: "a", title: "A", by: "ann", height: 1, parent: null, pending: false })?.id === "d", "posted twice from the same one: the later is the writer's last word");
}
// ---- copies: a program posted again is the same program, and a list shows the first of them ----
{
  const { copies } = await import("../src/versions.ts");
  const c = (id: string, title: string, code: string, height: number) => ({ id, title, code, height });
  const l = [c("p2", "Plasma", "f(){cls(1)}", 7), c("p1", "Plasma", "f(){cls(1)}", 3), c("p3", "Plasma", "f(){cls(1)}", 7), c("q", "Plasma", "f(){cls(2)}", 4), c("r", "Plasma two", "f(){cls(1)}", 5), c("w", "Warp", "f(){}", 9)];
  const d = copies(l);
  ok(d.of({ id: "p2" })?.id === "p1" && d.of({ id: "p3" })?.id === "p1" && d.of({ id: "p1" }) === null, "posted three times: the first is the one shown, and the others are copies of it");
  ok(d.of({ id: "q" }) === null && d.of({ id: "r" }) === null && d.of({ id: "w" }) === null, "other code under the same title isn't a copy, nor the same code under another title");
  ok(d.shown("p3") === "p1" && d.shown("w") === "w" && d.shown("nobody") === "nobody", "an id, as a list has it: a copy's is the first one's, and any other is its own");
  const tie = copies([c("b", "A", "x", 5), c("a", "A", "x", 5)]);
  ok(tie.of({ id: "b" })?.id === "a" && tie.of({ id: "a" }) === null, "two in one block: the lower id is the first");
  // posting a copy can never take the place of what was there: the one shown is never the later one
  ok(copies([...l, c("late", "Warp", "f(){}", 99)]).of({ id: "w" }) === null, "a later copy doesn't take the first one's place");
}
// ---- a program's address: its own, with no site in it ----
{
  const { addressOf, refOf, byAddress } = await import("../src/versions.ts");
  const id = "0x82bce85f85b7" + "a".repeat(52), l = [{ id: "0x82bc" + "0".repeat(60) }, { id }, { id: "0x" + "f".repeat(64) }];
  ok(addressOf(id) === "laft:82bce85f85b7", "an address is laft: and the start of the id");
  for (const s of ["laft:82bce85f85b7", "LAFT:82BCE85F85B7", "web+laft:82bce85f85b7", "laft://82bce85f85b7/", "82bce85f85b7", "0x82bce85f85b7", id, " laft:82bce85f85b7 "]) ok(byAddress(l, s)?.id === id, "it can be written " + s.trim());
  ok(byAddress(l, "laft:82bc") === null && byAddress(l, "laft:") === null && byAddress(l, "tally") === null && byAddress(l, "laft:82bce85f85b7zz") === null, "fewer than eight letters of an id, or anything else, is nobody's address");
  ok(byAddress(l, "laft:" + "e".repeat(12)) === null && refOf("laft:82BCE85F85B7") === "82bce85f85b7", "an address nothing has gives nothing");
}
// ---- the library: what's stood on most, by how many different writers ----
{
  const { mostStoodOn, stoodWords } = await import("../src/stoodon.ts");
  const c = (id: string, by: string, height: number, on: string[] = [], pending = false) => ({ id, by, height, pending, built: on.map(id => ({ id })) });
  const l = [c("big", "ann", 1), c("pet", "bob", 2), c("wall", "cy", 3), c("t", "ann", 4, ["big"]), c("b", "dee", 5, ["big", "pet", "big"]), c("v", "eve", 6, ["pet"]), c("p", "fay", 7, ["wall"], true), c("old", "gus", 0), c("x", "gus", 8, ["old"])];
  const m = mostStoodOn(l);
  ok(m.map(x => `${x.c.id}:${x.writers}/${x.programs}`).join(" ") === "pet:2/2 big:1/2 old:0/1", "most writers first, then most programs; its own writer's don't count as another's; one not landed doesn't count, and what nothing stands on isn't there: " + m.map(x => `${x.c.id}:${x.writers}/${x.programs}`).join(" "));
  ok(stoodWords(2, 2) === "2 writers, 2 programs" && stoodWords(1, 1) === "1 writer, 1 program" && stoodWords(0, 1) === "its own writer, 1 program" && mostStoodOn([]).length === 0, "in words");
}
// ---- what there is to learn: every piece of code in it runs, and its words are the machine's, all of them and no others ----
{
  const { GUIDE, WORDS, YOURS, OTHERS, SEEN, guideText } = await import("../src/learn.data.ts");
  const run = (code: string, frames = 40) => { const m = boot(code, "t", { hold: true }); m.start(); for (let i = 0; i < frames && !m.ended; i++) m.step(0); return m; };
  for (const s of GUIDE.filter(s => s.code && !s.needs)) { let why = ""; try { const m = run(s.code); why = m.fault ?? ""; ok(m.spoke || m.drawn, `the guide's "${s.title}" shows something`); } catch (e) { why = (e as Error).message; } ok(!why, `the guide's "${s.title}" runs: ${why}`); }
  ok(GUIDE.filter(s => s.needs).every(s => s.code.includes(`see h="${SEEN}"`)) && GUIDE.length === 8 && !GUIDE[7].code, "the step that stands on another program names it in one line, and the last step is words");
  for (const g of WORDS.filter(g => g.code)) { let why = ""; try { const m = run(g.code!); why = m.fault ?? ""; ok(m.spoke || m.drawn, `the language's "${g.title}" shows something`); } catch (e) { why = (e as Error).message; } ok(!why, `the language's "${g.title}" runs: ${why}`); }
  // what the examples say is what the words say
  const page = (code: string) => run(code).page.map(p => p.k === "row" ? p.c.join(" ") : "s" in p ? p.s : p.label).join(" | ");
  ok(page(WORDS.find(g => g.id === "numbers")!.code!) === "Numbers | flr(7.8) 7 | mid(1,9,5) 5 | max(3,4) 4 | sqrt(81) 9", "numbers: " + page(WORDS.find(g => g.id === "numbers")!.code!));
  ok(page(WORDS.find(g => g.id === "arrays")!.code!) === "An array | 0 7 | 1 7 | 2 9", "arrays: " + page(WORDS.find(g => g.id === "arrays")!.code!));
  ok(page(WORDS.find(g => g.id === "text")!.code!) === "Text | sub(s,1,2) af | ord(s) 108 | chr(76) L | num of 12, and 1 13", "text: " + page(WORDS.find(g => g.id === "text")!.code!));
  ok(page(GUIDE[1].code) === "Count | 0 | One more", "the guide's count: " + page(GUIDE[1].code));
  // the machine's own table of words, read from its source
  const src = readFileSync(new URL("../src/machine.ts", import.meta.url), "utf8"), table = src.slice(src.indexOf("const B: Record"), src.indexOf("} as Record"));
  const own = [...new Set([...table.matchAll(/(?:^\s+|, )([a-z][a-z0-9]*): (?:a|\(\)) =>/gm)].map(m => m[1]))].sort(), told = WORDS.flatMap(g => g.words.map(w => w.sig.slice(0, w.sig.indexOf("(")))).sort();
  ok(own.length >= 36 && JSON.stringify(told) === JSON.stringify(own), `every word the machine has is told, once, and none it hasn't: missing ${own.filter(n => !told.includes(n))}, extra ${told.filter(n => !own.includes(n))}, twice ${told.filter((n, i) => told.indexOf(n) !== i)}`);
  ok(YOURS.map(w => w.sig[0]).join("") === "fmb" && OTHERS.length === 2 && /^use /.test(OTHERS[0].sig) && /^see /.test(OTHERS[1].sig), "and the three functions a program writes, and the two lines that stand on others");
  const all = JSON.stringify([GUIDE, WORDS, YOURS, OTHERS]) + guideText(); ok(!/[\u00b7\u2014]|CSD|\bchain\b/.test(all), "in the site's own words");
  ok(guideText().split("\n").filter(l => /^\d\. /.test(l)).length === 8 && guideText().includes("    n=0"), "the guide, as text for a terminal");
}
console.log(fails ? `${fails} failures` : "reading good");
if (fails) process.exit(1);
