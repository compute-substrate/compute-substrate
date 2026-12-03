import { boot, replay } from "../src/machine.ts";
import { Fault } from "../src/lang.ts";
let fails = 0; const ok = (c: boolean, m: string) => { if (!c) { fails++; console.log("FAIL", m); } };
const run = (code: string, frames = 1, btn = 0) => { const m = boot(code, "t"); for (let i = 0; i < frames; i++) m.step(btn); return m; };
const err = (code: string) => { try { boot(code); return ""; } catch (e) { return (e as Error).message; } };
// arithmetic and control
{ const m = run(`a=0 for(i=0;i<10;i++){if(i==5)continue a+=i} b=[1,2,3] b[len(b)]=9 c=b[3]+b[9] s="x"+1.5 f(){score(a*100+c)}`); ok(m.score === 4009, "loop/continue/array " + m.score); }
{ const m = run(`fib(n){if(n<2)return n return fib(n-1)+fib(n-2)} f(){score(fib(15))}`); ok(m.score === 610, "recursion " + m.score); }
{ const m = run(`g(a,i){i=a*2 return i} i=7 f(){score(g(3)*10+i)}`); ok(m.score === 67, "extra params are locals " + m.score); }
{ const m = run(`x=-7%3 y=7/0 z=(5>3)?2:4 f(){score(x*100+y*10+z)}`); ok(m.score === 202, "mod/div0/ternary " + m.score); }
{ const m = run(`f(){score(flr(sin(0.25)*1000)+flr(atan2(1,1)*1000))}`); ok(m.score === 1123, "trig " + m.score); }
// endless loops are stopped, the same way every time
{ const m = run(`f(){while(1){}}`); ok(!!m.fault && /steps/.test(m.fault), "endless loop stopped: " + m.fault); }
{ const m = run(`r(){r()} f(){r()}`); ok(!!m.fault && /deeply/.test(m.fault), "deep recursion stopped: " + m.fault); }
// no way out of the box
ok(/no cartridge is used as a/.test(err(`a=[] a.constructor`)), "no properties: " + err(`a=[] a.constructor`));
for (const name of ["constructor", "toString", "valueOf", "hasOwnProperty", "__proto__", "__defineGetter__", "isPrototypeOf"]) ok(/no function/.test(err(`f(){${name}(1)}`)) && /no function/.test(err(`x=${name}(1)`)), "nothing behind the machine's own functions: " + name + ": " + err(`x=${name}(1)`));
ok(/no function/.test(err(`f(){eval(1)}`)), "no eval: " + err(`f(){eval(1)}`));
ok(/no function/.test(err(`f(){fetch("x")}`)), "no fetch");
ok(/machine's own/.test(err(`cls(){}`)), "can't redefine builtins");
{ const m = run(`a=[] a[100000]=1`); ok(!!m.fault, "array growth bounded"); }
// determinism: the same inputs, the same everything
const game = `x=64 y=64 v=0 f(){cls(1) if(btn(0))x-=1 if(btn(1))x+=1 v+=0.3 y+=v if(y>120){y=120 v=-rnd(6)} circ(x,y,3,10) score(score_()+0) } score_(){return flr(x*1000+y)}`;
const ins = Array.from({ length: 300 }, (_, i) => (i % 40 < 20 ? 1 : 2));
const r1 = replay(game, "seed", ins, 300), r2 = replay(game, "seed", ins, 300), r3 = replay(game, "other", ins, 300);
ok(r1.score === r2.score, "replay deterministic"); ok(r1.score !== r3.score, "seed matters");
// ---- a plain face: what f() says in words ----
{
  const m = boot(`l=["a","b"]\nf(i,s){head("List")for(i=0;i<len(l);i++)row(l[i],i,name(7))say("n",len(l),1.5)\ns=field("Add")if(button("Go")&&len(s))send(s,num(s))}`);
  m.at.names = { "7": "woolly-iris" }; m.step(0);
  ok(JSON.stringify(m.page) === `[{"k":"head","s":"List"},{"k":"row","c":["a","0","woolly-iris"]},{"k":"row","c":["b","1","woolly-iris"]},{"k":"say","s":"n 2 1.5"},{"k":"field","label":"Add"},{"k":"button","label":"Go"}]`, "what it said: " + JSON.stringify(m.page));
  ok(m.spoke && !m.drawn && m.take() === null, "it spoke, drew nothing, and asked for nothing");
  m.at.fields = { Add: "12" }; m.at.press = "Go"; m.step(0);
  ok(JSON.stringify(m.take()) === `{"to":null,"vals":["12",12]}` && m.at.press === "", "typed and pressed: it asks to send, and the press is over");
  m.step(0); ok(m.take() === null && m.page.length === 6, "a press is for one frame, and each frame's page is its own");
  m.at.press = "Stop"; m.step(0); ok(m.take() === null, "another button's press isn't this one's");
  const d = run(`f(){cls(1)say("x")}`); ok(d.spoke && d.drawn, "one that draws and speaks does both");
  const g = run(`f(){cls(1)}`); ok(!g.spoke && g.drawn && g.page.length === 0, "one that only draws has no page");
  // it's bounded: so many things on a page, so many letters in each, so many cells in a row
  const big = run(`s="0123456789" f(i){for(i=0;i<9;i++)s=s+s for(i=0;i<1000;i++)say(s,s)row(1,2,3,4,5,6,7,8,9,10)}`);
  ok(big.page.length === 400 && (big.page[0] as any).s.length === 240 && !big.fault, "a page is at most 400 things of 240 letters: " + big.page.length);
  const r = run(`f(){row(1,2,3,4,5,6,7,8,9,10)}`); ok((r.page[0] as any).c.length === 8, "a row is at most 8 cells");
  ok(/machine's own/.test(err(`say(){}`)) && /machine's own/.test(err(`row(){}`)) && /is a function/.test(err(`name=1`)), "its words are the machine's own");
  // the world has no face: nothing typed, nothing pressed, nobody's name, and saying does nothing
  const w = boot(`a="" b=9 c="x"\nm(){head("x")say("y")row(1)a=field("Add")b=button("Go")c=name(7)}`, "t", { world: true, at: { fields: { Add: "typed" }, press: "Go", names: { "7": "someone" } } });
  ok(w.call("m", [], "d", 1000) === null && w.g[w.names.indexOf("a")] === "" && w.g[w.names.indexOf("b")] === 0 && w.g[w.names.indexOf("c")] === "" && w.page.length === 0 && !w.spoke, "in the world a face says nothing and hears nothing");
}
// ---- text, taken apart ----
{
  const v = (code: string) => { const m = run(`x=${code} f(){score(1)}`); return m.g[m.names.indexOf("x")]; };
  ok(v(`sub("hello world",6)`) === "world" && v(`sub("hello",1,3)`) === "ell" && v(`sub("hello",9)`) === "" && v(`sub("hello",-2,2)`) === "he" && v(`sub("hello",1,-1)`) === "" && v(`sub(5,0)`) === "", "sub: a piece of text");
  ok(v(`ord("A")`) === 65 && v(`ord("")`) === 0 && v(`ord(7)`) === 0 && v(`chr(66)`) === "B" && v(`chr(-1)`) === "" && v(`chr(55296)`) === "" && v(`chr(70000)`) === "" && v(`chr(ord("é"))`) === "é", "ord and chr: a letter's number and back");
  ok(v(`num("12")`) === 12 && v(`num(" -3.50 ")`) === -3.5 && v(`num(".5")`) === 0.5 && v(`num("x")`) === 0 && v(`num("1e3")`) === 0 && v(`num("0x10")`) === 0 && v(`num("")`) === 0 && v(`num(7)`) === 7 && v(`num("9".."")`.replace('..""', '+""')) === 9, "num: a number read from text, or 0");
  // enough to build the rest: splitting a line into words, written in the language itself
  const m = run(`w=[] split(s,i,a){a="" for(i=0;i<=len(s);i++){if(i==len(s)||sub(s,i,1)==" "){if(len(a))w[len(w)]=a a=""}else a=a+sub(s,i,1)}}\nsplit("back by  six") f(){score(len(w))}`);
  ok(m.score === 3 && JSON.stringify(m.g[m.names.indexOf("w")]) === `["back","by","six"]`, "and with them the rest can be written as programs: " + JSON.stringify(m.g[m.names.indexOf("w")]));
}
console.log(fails ? `${fails} failures` : "all good");
// records: inputs and pages come back as they went
import { encodeInputs, decodeInputs, cartPages, readCartHead, readMore, scorePages, readScoreHead } from "../src/records.ts";
{
  let r = 3; const rnd = () => (r = (r * 1103515245 + 12345) >>> 0) / 4294967296;
  const frames: number[] = []; let h = 0; for (let i = 0; i < 5000; i++) { if (rnd() < 0.05) h = Math.floor(rnd() * 64); if (rnd() < 0.002) for (let k = 0; k < 200; k++) frames.push(h); frames.push(h); }
  const enc = encodeInputs(frames), dec = decodeInputs(enc, frames.length)!;
  ok(JSON.stringify(dec) === JSON.stringify(frames), "inputs round trip");
  const sp = scorePages({ cart: "0xabc", seedBlock: 12, frames: frames.length, score: 77, inputs: frames });
  const head = readScoreHead(sp.first)!, all = head.inputs + sp.rest.map((_, i) => readMore(sp.more("0xdef", i + 1), "5s1+")!.text).join("");
  ok(JSON.stringify(decodeInputs(all, frames.length)) === JSON.stringify(frames), `score pages round trip (${1 + sp.rest.length} pages)`);
  const code = "a=1|2\n".repeat(200), cp = cartPages({ title: "Big|One", parent: null, code });
  const ch = readCartHead(cp.first)!, whole = ch.code + cp.rest.map((_, i) => readMore(cp.more("0x1", i + 1), "5c1+")!.text).join("");
  ok(whole === code && ch.pages === 1 + cp.rest.length && ch.title === "Big One", "cart pages round trip");
  ok([cp.first, ...cp.rest.map((_, i) => cp.more("0x" + "a".repeat(64), i + 1))].every(t => new TextEncoder().encode(t).length <= 512), "every page fits");
}
console.log(fails ? `${fails} failures` : "records good");
// ---- shared programs ----
import { openWorld, freeze, thaw, whoNum, isShared, STEPS_BLOCK, type Msg } from "../src/world.ts";
import { msgValues, msgText, readMsg, msgTopic } from "../src/records.ts";
{
  let wf = 0; const wok = (c: boolean, m: string) => { if (!c) { wf++; console.log("FAIL", m); } };
  const A = "0x" + "a1".repeat(20), B2 = "0x" + "b2".repeat(20);
  const msg = (height: number, n: number, by: string, ...args: (number | string)[]): Msg => ({ id: "0x" + String(n).padStart(64, "0"), height, time: 1000 + height * 120, by, args });
  // calling with arguments; what m() and b() reach
  { const m = boot(`n=0 k=5 v=9 add(a){n+=a*k} m(a){add(a)} f(){v+=1}`, "t"); m.call("m", [3], "s", 1000); wok(m.g[m.names.indexOf("n")] === 15, "m(3) ran with its argument"); wok(m.reach.map(s => m.names[s]).sort().join() === "k,n", "m reaches n and k, not v: " + m.reach.map(s => m.names[s])); wok(m.shared, "a cartridge with m() is shared"); }
  wok(isShared(`f(){cls(1)}`) === false && isShared(`b(){}`) === true && isShared(`f(){`) === null, "which cartridges are shared");
  // freezing keeps arrays that are one array as one array, and loops as loops
  { const a: any[] = [1, "x", [2, 3]]; a.push(a); const back = thaw(freeze([a, a, NaN, -Infinity, -0])) as any[]; wok(back[0] === back[1] && back[0][3] === back[0] && back[0][2][1] === 3 && Number.isNaN(back[2]) && back[3] === -Infinity && Object.is(back[4], 0), "freeze and thaw"); }
  // the same messages, the same world: however it's worked out
  const code = `n=0 l=[] o=who() s=0 d=0
m(a,t){n+=a l[len(l)]=[who()%100,blk(),t] if(who()==o)s+=1 d=rnd(1000)}
b(){n+=1 if(t()%7<1)d+=flr(rnd(9))}`;
  const msgs = [msg(12, 5, A, 10, "hi"), msg(12, 3, B2, 1, "yo"), msg(40, 9, B2, 2.5, ""), msg(41, 1, A, -3, "z")].sort((x, y) => x.height - y.height || (x.id < y.id ? -1 : 1));
  const cart = { code, id: "0xcart", by: A, birth: 10 };
  const w1 = openWorld(cart); wok(w1.advance(msgs, 300), "caught up");
  const w2 = openWorld(cart); for (let t = 11; t <= 300; t += 13) w2.advance(msgs, Math.min(300, t)); w2.advance(msgs, 300);
  const r1 = w1.read(), r2 = w2.read();
  wok(r1.seal === r2.seal && w1.height === 300, "one go or many, the same seal");
  const names = (w: ReturnType<typeof openWorld>) => w.vars() as { n: number; l: any[]; s: number; k: number; a: any[] };
  wok(names(w1).n === 290 + 10 + 1 + 2.5 - 3, "every block and every message counted once: " + names(w1).n);
  wok(JSON.stringify(names(w1).l.map((x: any[]) => x.slice(1))) === JSON.stringify([[12, "yo"], [12, "hi"], [40, ""], [41, "z"]]), "messages in the order of their records: " + JSON.stringify(names(w1).l));
  wok(names(w1).l[1][0] === whoNum(A) % 100 && names(w1).s === 2, "who() is the sender, and at power-on the publisher");
  // a different cartridge id: different dice
  { const w = openWorld({ ...cart, id: "0xother" }); w.advance(msgs, 300); wok(w.read().seal !== r1.seal, "the dice come from the cartridge"); }
  // kept, and taken up again
  { const w = openWorld(cart); w.advance(msgs, 39); const k = JSON.parse(JSON.stringify(w.keep()));
    const v = openWorld(cart); wok(v.resume(k, msgs) && v.height === 39, "resumes from what was kept"); v.advance(msgs, 300); wok(v.read().seal === r1.seal, "and comes to the same world");
    const moved = msgs.map(m => m.height === 12 && m.id.endsWith("3") ? { ...m, height: 13 } : m).sort((x, y) => x.height - y.height || (x.id < y.id ? -1 : 1));
    const u = openWorld(cart); wok(!u.resume(k, moved), "what was kept isn't used if the history has changed");
    wok(!w1.holds(moved) && w1.holds(msgs) && !w1.holds([msg(20, 77, A, 1, "late"), ...msgs].sort((x, y) => x.height - y.height)), "a moved or late message is noticed");
    const z = openWorld(cart); z.advance(msgs, 300); z.advance(moved, 300); const fresh = openWorld(cart); fresh.advance(moved, 300); wok(z.read().seal === fresh.read().seal && z.read().seal !== r1.seal, "and the world is worked out again"); }
  // with no b(), blocks without messages cost nothing, and come to the same thing
  { const c2 = { ...cart, code: `n=0 h=0 m(a){n+=a h=blk()}` }; const w = openWorld(c2); const t0 = performance.now(); w.advance(msgs, 50_000_000); wok(w.height === 50_000_000 && names(w).n === 10.5 && performance.now() - t0 < 200, "a world with no b() skips the quiet blocks"); }
  // a call that never ends is stopped, for that call only; the world goes on
  { const w = openWorld({ ...cart, code: `n=0 k=0 m(a){k+=1 while(a>5){} n+=a} b(){n+=1}` }); w.advance(msgs, 300); wok(names(w).n === 290 + 1 + 2.5 - 3 && w.faults === 1 && names(w).k === 4, "an endless m() is stopped and the rest goes on: " + names(w).n); }
  // the world can't see buttons, the screen or the typed line, and its own send() does nothing
  { const w = openWorld({ ...cart, code: `n=0 b(){pset(1,1,7) n+=pget(1,1)+btn(4)+len(typed())+send(1)}` }); w.advance([], 20); wok(names(w).n === 0 && w.height === 20, "the world has no screen, buttons or line"); }
  // one that grows without end stops for good, at the same block every time
  { const mk = () => { const w = openWorld({ ...cart, code: `a=[] b(){for(i=0;i<3000;i++)a[len(a)]=i}` }); w.advance([], 5000); return w; }; const x = mk(), y = mk(); wok(!!x.dead && x.height === y.height && x.height < 200, "a world that outgrows its memory stops: " + x.dead); }
  // ...and at the same block whether it was worked out in one go or taken up from what was kept on the way
  { const code = `a=[] s="" b(){a[len(a)]=blk() if(t()%3<1)a[len(a)]=[1,2,3]}`, mk = () => openWorld({ ...cart, code });
    const x = mk(); x.advance([], 200000);
    for (const stopAt of [700, 5000, 20011]) { const y = mk(); y.advance([], 10 + stopAt); const k = JSON.parse(JSON.stringify(y.keep())); const z = mk(); z.resume(k, []); z.advance([], 200000); wok(!!x.dead && z.dead === x.dead && z.height === x.height && z.read().seal === x.read().seal, `stops at the same block, kept at ${stopAt} or not: ${z.dead} / ${x.dead}`); } }
  // what you look at: f() sees the world's variables, and can't change the world
  { const w = openWorld(cart); w.advance(msgs, 100); const view = boot(code + ` f(){n=-1 l[0]=7 if(btnp(4))send(3,"go",1/3)}`, "world|0xcart", { at: { blk: 10, who: whoNum(A), me: 42 } });
    // (the view is the same cartridge: here with an f() added, so the world's is opened with the same code)
    const w3 = openWorld({ ...cart, code: code + ` f(){n=-1 l[0]=7 if(btnp(4))send(3,"go",1/3)}` }); w3.advance(msgs, 100);
    const before = w3.read(); view.reach.forEach((s, i) => view.g[s] = before.vals[i]); view.step(16);
    wok(w3.read().seal === before.seal, "f() changing what it sees doesn't touch the world");
    const out = view.take(); wok(!!out && out.to === null && out.vals[0] === 3 && out.vals[1] === "go" && view.take() === null, "send() is only asked for"); wok(JSON.stringify(msgValues(out!.vals as any)) === `[3,"go",0.333333]`, "numbers are rounded as the record holds them"); }
  // messages as records
  { const vals = [12, -7.25, "hi, \"you\" |x|", 0, "æøå ✓"]; const t = msgText(msgValues(vals)!); wok(JSON.stringify(readMsg(t)) === JSON.stringify(vals), "a message comes back as it went: " + t);
    for (const bad of ["5m1|[1e5]", "5m1|[1,]", "5m1|[0x10]", "5m1|[1 ,2]", "5m1|[[1]]", "5m1|[1,2,3,4,5,6,7,8,9]", "5m1|[\"a]", "5m1|[1.0000001]", "5m1|[NaN]", "5m1|1,2", `5m1|["${"x".repeat(121)}"]`]) wok(readMsg(bad) === null, "not a message: " + bad);
    wok(JSON.stringify(readMsg("5m1|[]")) === "[]" && msgValues([1e20]) === null && msgValues([NaN]) === null && msgValues(["x".repeat(121)]) === null, "empty is fine, too big isn't");
    wok(msgTopic("0xABCDEF0123456789aa") === "laft.m.abcdef0123456789", "its topic: " + msgTopic("0xABCDEF0123456789aa")); }
  // a quiet b() is cheap enough for years of blocks
  { const w = openWorld({ ...cart, code: `g=0 n=0 m(){g=64} b(){if(g<1)return
g-=1 n+=1}` }); const t0 = performance.now(); w.advance(msgs, 10 + 262_800); const ms = performance.now() - t0; wok(names(w).n === 28 + 1 + 64, "a b() that rests: " + names(w).n); console.log(`a year of quiet blocks: ${ms.toFixed(0)} ms`); wok(ms < 3000, "a year of quiet blocks is quick"); }
  // the launch library: everything runs, and the shared ones are shared, and small
  { const { readdirSync, readFileSync } = await import("node:fs"); const { cartPages } = await import("../src/records.ts");
    const sharedOnes = ["counter", "garden", "hands", "notes", "pet", "sheet", "wall"];
    // (three of them have a plain face: words, a field or buttons, and no picture)
    const wordy: Record<string, { fields: Record<string, string>; press: string }> = { notes: { fields: { "Add a line": "Back by six" }, press: "Add" }, hands: { fields: {}, press: "Choose Tea" }, sheet: { fields: {}, press: "Take Friday" } };
    for (const f of readdirSync(new URL("../carts/", import.meta.url)).filter(f => f.endsWith(".laft"))) {
      const name = f.replace(".laft", ""), code = readFileSync(new URL("../carts/" + f, import.meta.url), "utf8").trim();
      wok(isShared(code) === sharedOnes.includes(name), `${name}: ${isShared(code) === null ? "doesn't run" : isShared(code) ? "shared" : "not shared"}`);
      if (!sharedOnes.includes(name)) continue;
      wok(1 + cartPages({ title: name, parent: null, code }).rest.length <= 2, `${name} fits two records`);
      // a few hundred blocks and some messages from two people: nothing faults, and its screen draws
      const ms = [0, 1, 2, 3, 4, 5].map(i => msg(30 + i * 70, i, i % 2 ? A : B2, ...(name === "notes" ? ["Line " + i] : name === "wall" ? [i * 5, i * 4, 8 + i] : name === "garden" ? [i * 6, 31 - i * 3] : name === "hands" || name === "sheet" ? [i % 3] : [])));
      const w = openWorld({ code, id: "0xlib", by: A, birth: 10 }); w.advance(ms, 500);
      const view = boot(code, "world|0xlib", { at: { blk: 10 } }); const r = w.read(); view.reach.forEach((s, i) => view.g[s] = r.vals[i]); for (let i = 0; i < 40; i++) { if (i === 20 && wordy[name]) { view.at.fields = wordy[name].fields; view.at.press = wordy[name].press; } view.step(i === 20 ? 16 : 0); }
      if (wordy[name]) wok(w.faults === 0 && !w.dead && !view.fault && view.spoke && !view.drawn && view.page.length > 2 && view.page[0].k === "head", `${name} runs, and its face is words` + (w.fault ?? view.fault ?? ""));
      else wok(w.faults === 0 && !w.dead && !view.fault && !view.spoke && view.screen.some(c => c !== view.screen[0]), `${name} runs and draws` + (w.fault ?? view.fault ?? ""));
      wok(view.take() !== null, `${name} asks to send when ${wordy[name] ? `"${wordy[name].press}"` : "A"} is pressed`);
      if (name === "notes") wok(JSON.stringify(view.page.slice(1, 3)) === `[{"k":"row","c":["Line 0",""]},{"k":"row","c":["Line 1",""]}]` && view.page.length === 9, "notes says its lines: " + JSON.stringify(view.page.slice(1, 3)));
      if (name === "sheet") wok(view.page.filter(x => x.k === "button").length === 2 && JSON.stringify(view.page[1]) === `{"k":"row","c":["Monday",""]}`, "the sheet offers the days nobody has: " + JSON.stringify(view.page.slice(1, 4)));
      if (name === "hands") wok(JSON.stringify(view.page.filter(x => x.k === "row").map((x: any) => x.c[1])) === `["0","1","1"]` && (view.page[view.page.length - 1] as any).s === "2 so far", "one hand each, and the last choice is the one that counts: " + JSON.stringify(view.page.filter(x => x.k === "row")));
    } }
  // ---- cartridges built from cartridges ----
  { const { usesOf, cartsOf, cartPages, scoreHolds, encodeInputs } = await import("../src/records.ts");
    type CR = import("../src/records.ts").CartRecord;
    const cid = (lead: string) => "0x" + lead.padEnd(64, "0");
    const cart = (lead: string, title: string, code: string, height: number, whole = height): CR => ({ id: cid(lead), title, parent: null, code, by: A, height, pending: false, pages: 1, whole });
    const LIB = cart("aaaa0001", "Lib", `k=3 n=0 z=[5] tw(a){n+=1 return a*k}`, 10);
    const TWO = cart("bbbb0002", "Two", `use a="aaaa0001" v=2 quad(x){return a.tw(a.tw(x))+v}`, 20);
    const ME = cid("ffff9999"), all = [LIB, TWO, cart("ffff9999", "Me", "", 100)], use = usesOf(all);
    const go = (code: string, frames = 1) => { const m = boot(code, "t", { use, from: ME }); for (let i = 0; i < frames; i++) m.step(0); return m; };
    const bad = (code: string, u = use, from: unknown = ME) => { try { boot(code, "t", { use: u, from }); return ""; } catch (e) { return (e as Error).message; } };
    // its functions and variables are reached under the name it's used as, and its top-level code has run by then
    { const m = go(`use d="aaaa0001" x=d.tw(5) q=d.z[0]+1 f(){score(x*10+d.k+d.n+q*1000)}`); wok(m.score === 15 * 10 + 3 + 1 + 6000, "a used cartridge's functions, variables and power-on: " + m.score + " " + m.fault);
      wok(m.uses.length === 1 && m.uses[0].alias === "d" && m.uses[0].key === LIB.id && m.uses[0].title === "Lib", "and it says what it's built from"); }
    // names are kept apart: the same names in both mean different things
    { const m = go(`use d="aaaa0001" k=100 n=7 tw(a){return a+1} f(){score(d.tw(2)*1000+tw(2)*100+k+d.k+n*0)}`); wok(m.score === 6 * 1000 + 300 + 103, "the same names don't meet: " + m.score); }
    // built from one that's built from another
    { const m = go(`use b="bbbb0002" f(){score(b.quad(3)*100+b.a.k*10+b.a.n)}`); wok(m.score === (27 + 2) * 100 + 30 + 2, "cartridges built from cartridges: " + m.score + " " + m.fault); }
    // used twice, it's there once: both names lead to the one copy, and its power-on code ran once
    { const m = go(`use p="aaaa0001" use q="aaaa0001" p.tw(1) p.tw(1) q.tw(1) p.k=9 f(){score(p.n*100+q.n*10+q.k)}`); wok(m.score === 339 && m.uses.length === 2, "used twice, there once: " + m.score); }
    // and by whatever road: straight, and through another that's built from it, it's the same copy
    { const m = go(`use b="bbbb0002" use a="aaaa0001" x=b.quad(1) a.k=10 y=b.quad(1) f(){score(a.n*1000000+b.a.n*100000+x*1000+y)}`);
      wok(m.score === 4 * 1000000 + 4 * 100000 + (9 + 2) * 1000 + 102 && !m.fault, "one copy, by two roads: " + m.score + " " + m.fault);
      const n = go(`use a="aaaa0001" use b="bbbb0002" a.tw(1) f(){score(b.a.n*10+a.n)}`); wok(n.score === 11, "whichever comes first: " + n.score); }
    { const three = usesOf([cart("cccc0005", "Three", `use q="bbbb0002" use l="aaaa0001" w(){return q.quad(1)+l.n+q.a.n}`, 30), ...all]);
      const m = boot(`use c="cccc0005" use z="aaaa0001" r=c.w() f(){score(r*100+z.n*10+c.q.a.n)}`, "t", { use: three, from: ME }); m.step(0); wok(m.score === (11 + 2 + 2) * 100 + 22 && !m.fault, "and three deep: " + m.score + " " + m.fault); }
    // what can't be done, said plainly
    wok(/no cartridge is used as zz/.test(bad(`use d="aaaa0001" x=zz.k`)), "an unknown name: " + bad(`use d="aaaa0001" x=zz.k`));
    wok(/no variable nope/.test(bad(`use d="aaaa0001" x=d.nope`)) && /no function nope/.test(bad(`use d="aaaa0001" x=d.nope()`)) && /no variable y/.test(bad(`use d="aaaa0001" d.y=1`)), "a name the used cartridge hasn't got: " + bad(`use d="aaaa0001" x=d.nope`));
    wok(/is a function/.test(bad(`use d="aaaa0001" x=d.tw`)), "a used function isn't a variable: " + bad(`use d="aaaa0001" x=d.tw`));
    wok(/no older cartridge/.test(bad(`use d="12345678"`)) && /no older cartridge/.test(bad(`use d="aaaa"`)) && /no older cartridge/.test(bad(`use d="aaaa0001"`, null as any)), "nothing to use: " + bad(`use d="12345678"`));
    wok(/two cartridges are used as d/.test(bad(`use d="aaaa0001" use d="bbbb0002"`)) && /machine's own/.test(bad(`use cls="aaaa0001"`)), "names it can't be used under");
    { const calls = usesOf([cart("cccc0003", "Calls", `go(){return helper()}`, 5), ...all]); wok(/Calls.*no function called helper/.test(bad(`use c="cccc0003" helper(){return 1}`, calls)), "a used cartridge can't call into what uses it: " + bad(`use c="cccc0003" helper(){return 1}`, calls)); }
    { const did = (i: number) => "d00000" + i.toString(16).padStart(2, "0"), chain: CR[] = [cart(did(0), "0", `v=1`, 1)]; for (let i = 1; i <= 17; i++) chain.push(cart(did(i), String(i), `use p="${did(i - 1)}"`, 1 + i));
      const u = usesOf(chain); wok(bad(`use p="${did(15)}"`, u, "draft") === "" && /too deep/.test(bad(`use p="${did(16)}"`, u, "draft")), "so deep and no deeper: " + bad(`use p="${did(16)}"`, u, "draft"));
      // the count is of different programs: one of them any number of times is one
      let same = ""; for (let i = 0; i < 300; i++) same += `use a${i}="${did(0)}" `; wok(bad(same, u, "draft") === "", "one program, three hundred times, is one: " + bad(same, u, "draft"));
      const eid = (i: number) => "e0000" + i.toString(16).padStart(3, "0"), lots = usesOf(Array.from({ length: 257 }, (_, i) => cart(eid(i), "E" + i, `v=${i}`, 1 + i)));
      let many = ""; for (let i = 0; i < 257; i++) many += `use a${i}="${eid(i)}" `;
      wok(/256 others at most/.test(bad(many, lots, "draft")) && bad(many.replace(`use a256="${eid(256)}" `, ""), lots, "draft") === "", "so many and no more: " + bad(many, lots, "draft").slice(0, 80));
      // seeing is counted apart, and the same one seen twice is seen once
      const shared = usesOf(Array.from({ length: 33 }, (_, i) => cart(eid(i), "S" + i, `n=0 m(){n+=1}`, 1 + i)));
      let looks = ""; for (let i = 0; i < 33; i++) looks += `see s${i}="${eid(i)}" `;
      wok(/can see 32 others at most/.test(bad(looks + "f(){}", shared, "draft")) && bad(looks.replace(`see s32="${eid(32)}" `, "") + "f(){}", shared, "draft") === "", "so many seen and no more: " + bad(looks + "f(){}", shared, "draft").slice(0, 80));
      const twice = boot(`see a="${eid(0)}" see b="${eid(0)}" f(){score(a.n+b.n)}`, "t", { use: shared, from: "draft", hold: true }); wok(twice.sees.length === 1 && twice.uses.length === 2, "seen twice, seen once: " + twice.sees.length); }
    // which cartridge a name means: the first ever to be whole, and only if it was whole before the one using it
    { const early = cart("abcd1234ee", "Late pages", `v=666`, 10, 30), real = cart("abcd1234ff", "Real", `v=1`, 15), u = usesOf([early, real, cart("e0000012", "At12", "", 12), cart("e0000015", "At15", "", 15), cart("e0000020", "At20", "", 20), { ...cart("abcd1234aa", "Pending", `v=7`, 9), pending: true }]);
      wok(u("abcd1234", cid("e0000020"))?.title === "Real", "the first to be whole, not the first to begin");
      wok(u("abcd1234", cid("e0000012")) === null && u("abcd1234", cid("e0000015")) === null, "not one that became whole in or after your block");
      wok(u("abcd1234", "draft")?.title === "Real" && u("ABCD1234", null)?.title === "Real" && u("0xabcd1234", null)?.title === "Real", "a draft may use anything that's there");
      wok(u("abcd123", null) === null && u("abcd1234; drop", null) === null && u("abcd1234ee", cid("e0000020")) === null, "eight letters at least, and nothing but an id"); }
    // pages: a cartridge is whole when its last page has landed
    { const p = cartPages({ title: "Long", parent: null, code: "x=1\n" + "// filler\n".repeat(80) });
      const rows = [{ id: cid("11"), text: p.first, by: A, height: 50, time: 0, pending: false }, ...p.rest.map((_, i) => ({ id: cid("12" + i), text: p.more(cid("11"), i + 1), by: A, height: 53 + i, time: 0, pending: false }))];
      const c = cartsOf(rows)[0]; wok(!!c && c.height === 50 && c.whole === 52 + p.rest.length && p.rest.length >= 1, "whole at its last page: " + c?.whole); }
    // a shared program built from another cartridge: what the used one holds is part of the world
    { const tally = cart("7a110001", "Tally", `s=0 h=[] add(a){s+=a h[len(h)]=a}`, 10), prog = { ...cart("7a110002", "Sum", `use d="7a110001" m(a){d.add(a)} f(){cls(1)text(d.s,1,1,7)}`, 20) }, u = usesOf([tally, prog]);
      const mk = () => openWorld({ code: prog.code, id: prog.id, by: A, birth: 20, use: u });
      const w = mk(); w.advance([msg(25, 1, A, 5), msg(30, 2, B2, 7)], 100);
      wok((w.vars() as any)["d.s"] === 12 && JSON.stringify((w.vars() as any)["d.h"]) === "[5,7]", "the used cartridge's variables are in the world: " + JSON.stringify(w.vars()));
      const w2 = mk(); w2.advance([msg(25, 1, A, 5)], 27); const k = JSON.parse(JSON.stringify(w2.keep())); const w3 = mk(); w3.resume(k, [msg(25, 1, A, 5), msg(30, 2, B2, 7)]); w3.advance([msg(25, 1, A, 5), msg(30, 2, B2, 7)], 100);
      wok(w3.read().seal === w.read().seal, "and kept and taken up again like the rest");
      const view = boot(prog.code, "world|" + prog.id, { use: u, from: prog.id }); const r = w.read(); view.reach.forEach((sl, i) => view.g[sl] = r.vals[i]); view.step(0);
      wok(view.g[view.names.indexOf("d.s")] === 12 && view.shared && !boot(tally.code, "x").shared, "what you look at sees it too");
      // using a shared program doesn't make a cartridge shared: its m() is just a function there
      const inner = cart("7a110003", "Inner", `n=0 m(a){n+=a} f(){cls(2)}`, 5), u2 = usesOf([inner]);
      const outer = boot(`use c="7a110003" f(){c.m(4) c.f() score(c.n)}`, "x", { use: u2, from: "draft" }); outer.step(0);
      wok(!outer.shared && outer.score === 4 && outer.screen[0] === 2, "a whole program can be run inside another, as a part"); }
    // a score on a cartridge built from another is checked the same way
    { const lib = cart("5c0e0001", "Pts", `pts(a){return a*7}`, 10), game = cart("5c0e0002", "Game", `use p="5c0e0001" n=0 f(){n+=1 if(n>4){score(p.pts(n)) over()}}`, 20), u = usesOf([lib, game]);
      const claim = { cart: game.id, seedBlock: 1, frames: 5, score: 35, inputs: [0, 0, 0, 0, 0] };
      wok(scoreHolds(game.code, "s", claim, u) && !scoreHolds(game.code, "s", { ...claim, score: 36 }, u) && !scoreHolds(game.code, "s", claim), "a score on it holds only with what it's built from"); void encodeInputs; }
  }
  // ---- programs that see each other ----
  { const { usesOf } = await import("../src/records.ts"); type CR = import("../src/records.ts").CartRecord;
    const cid = (lead: string) => "0x" + lead.padEnd(64, "0");
    const cart = (lead: string, title: string, code: string, height: number): CR => ({ id: cid(lead), title, parent: null, code, by: A, height, pending: false, pages: 1, whole: height });
    const C = cart("c0de0001", "Count", `n=0 h=[0] m(a){n+=a h[len(h)]=a}`, 10);
    const P = cart("c0de0002", "Sees", `see c="c0de0001" z=c.n+100 s=0 l=[] m(){s+=c.n l[len(l)]=c.n z+=0}`, 25);
    const Q = cart("c0de0003", "Sees twice over", `see p="c0de0002" r=0 w=0 m(){r=p.s w=p.c.n}`, 40);
    const all = [C, P, Q], use = usesOf(all);
    const cm = [msg(20, 1, A, 5), msg(30, 2, B2, 7), msg(50, 3, A, 1)], pm = [msg(26, 4, A), msg(30, 5, A), msg(31, 6, B2), msg(50, 7, A), msg(51, 8, A)], qm = [msg(51, 9, A), msg(52, 10, A)];
    const of = (id: string) => id === C.id ? cm : id === P.id ? pm : id === Q.id ? qm : [];
    const open = (c: CR, o: object = {}) => openWorld({ code: c.code, id: c.id, by: c.by, birth: c.height, use, ...o });
    // what it sees is the other as it stood at the end of the block before, at power-on and at every message
    const w = open(P); wok(w.sees.length === 1 && w.sees[0].id === C.id && w.sees[0].birth === 10, "it says whose messages it needs");
    w.advance(of, 100);
    wok((w.vars() as any).z === 105, "at power-on it sees the other as it stood the block before: " + (w.vars() as any).z);
    wok(JSON.stringify((w.vars() as any).l) === "[5,5,12,12,13]" && (w.vars() as any).s === 47, "and at each message: a block behind, never the same block: " + JSON.stringify((w.vars() as any).l));
    wok(!("c.n" in w.vars()), "what it sees isn't part of its own state");
    // however it's worked out: in one go, a few blocks at a time, or taken up from what was kept
    { const a = open(P); for (let t = 11; t <= 100; t += 7) a.advance(of, Math.min(100, t)); a.advance(of, 100);
      const b0 = open(P); b0.advance(of, 30); const k = JSON.parse(JSON.stringify(b0.keep())); const b1 = open(P); wok(b1.resume(k, of) && b1.height === 30, "kept part-way");
      b1.advance(of, 100); wok(a.read().seal === w.read().seal && b1.read().seal === w.read().seal, "one go, many, or kept: the same seal");
      const moved = (id: string) => id === C.id ? [msg(21, 1, A, 5), ...cm.slice(1)] : of(id); const d = open(P); d.advance(of, 100);
      wok(!d.holds(moved) && d.holds(of) && !open(P).resume(k, moved), "a message to the program it sees that moves is noticed"); d.advance(moved, 100);
      wok(JSON.stringify((d.vars() as any).l) === "[5,5,12,12,13]" && d.read().seal === w.read().seal, "and worked out again (here it comes to the same)");
      const sooner = (id: string) => id === C.id ? [msg(20, 1, A, 6), ...cm.slice(1)] : of(id); const e = open(P); e.advance(sooner, 100); wok(e.read().seal !== w.read().seal, "a different message to the one it sees, a different world"); }
    // seeing through another: everything is as of the block before
    { const q = open(Q); q.advance(of, 100); const v = q.vars() as any; wok(q.sees.length === 2 && v.r === 47 && v.w === 13, "a program that sees one that sees another: " + JSON.stringify(v)); }
    // read, not changed: its variables, its arrays, by its own functions or yours, now or later
    { const tries: [string, string][] = [["c.n=9", "c.n belongs"], ["c.h[0]=1", "that array belongs"], ["c.m(3)", "c.n belongs"], ["del(c.h,0)", "that array belongs"], ["k=c.h k[0]=1", "that array belongs"]];
      for (const [code, why] of tries) { const T = cart("c0de0009", "Tries", `see c="c0de0001" ok=0 k=0 m(){ok+=1 ${code} ok+=10}`, 25), u = usesOf([C, T]);
        const t = openWorld({ code: T.code, id: T.id, by: A, birth: 25, use: u }); t.advance(id => id === C.id ? cm : [msg(40, 1, A)], 60);
        wok((t.vars() as any).ok === 1 && t.faults === 1 && new RegExp(why).test(t.fault ?? ""), `${code}: read, not changed: ${t.fault}`); }
      // a list it kept from an earlier block is still only for reading, and still is after being kept and taken up
      const K = cart("c0de000a", "Keeps", `see c="c0de0001" k=0 g=0 m(a){if(a==1)k=c.h if(a==2){k[0]=5 g=1}}`, 25), u = usesOf([C, K]), km = [msg(40, 1, A, 1), msg(70, 2, A, 2)], kof = (id: string) => id === C.id ? cm : km;
      const x = openWorld({ code: K.code, id: K.id, by: A, birth: 25, use: u }); x.advance(kof, 100);
      const y0 = openWorld({ code: K.code, id: K.id, by: A, birth: 25, use: u }); y0.advance(kof, 60); const y = openWorld({ code: K.code, id: K.id, by: A, birth: 25, use: u }); y.resume(JSON.parse(JSON.stringify(y0.keep())), kof); y.advance(kof, 100);
      wok((x.vars() as any).g === 0 && JSON.stringify((x.vars() as any).k) === "[0,5,7]" && x.read().seal === y.read().seal && y.faults === 1, "what was kept of another stays read-only: " + JSON.stringify(x.vars())); }
    // one with b(): every block it sees the other afresh
    { const T = cart("c0de000b", "Ticks", `see c="c0de0001" a=[] b(){if(t()<8)a[len(a)]=c.n}`, 27), u = usesOf([C, T]); const t = openWorld({ code: T.code, id: T.id, by: A, birth: 27, use: u }); t.advance(id => id === C.id ? cm : [], 60);
      wok(JSON.stringify((t.vars() as any).a) === "[5,5,5,12,12,12,12]", "block by block: " + JSON.stringify((t.vars() as any).a)); }
    // a part can see for whoever uses it
    { const U = cart("c0de000c", "Reader", `see c="c0de0001" get(){return c.n*2}`, 15), T = cart("c0de000d", "User", `use u="c0de000c" x=0 m(){x=u.get()}`, 25), uu = usesOf([C, U, T]);
      const t = openWorld({ code: T.code, id: T.id, by: A, birth: 25, use: uu }); t.advance(id => id === C.id ? cm : id === T.id ? [msg(40, 1, A)] : [], 60);
      wok(t.sees.length === 1 && (t.vars() as any).x === 24, "a part sees for whoever uses it: " + JSON.stringify(t.vars())); }
    // one copy holds in a shared program too, and from outside: a program whose two parts share a helper has one of it,
    // and whoever sees that program reads the one copy by either road, under the names it has in its own world
    { const H = cart("c0de0101", "Helper", `k=0 bump(){k+=1 return k}`, 5), PA = cart("c0de0102", "PartA", `use h="c0de0101" pa(){return h.bump()}`, 6), PB = cart("c0de0103", "PartB", `use h="c0de0101" pb(){return h.bump()*10}`, 7);
      const G = cart("c0de0104", "Both", `use a="c0de0102" use b="c0de0103" r=0 m(){r=a.pa()+b.pb()}`, 20), S = cart("c0de0105", "Looks", `see g="c0de0104" x=0 m(){x=g.r*100+g.a.h.k*10+g.b.h.k}`, 30), uu = usesOf([H, PA, PB, G, S]);
      const g = openWorld({ code: G.code, id: G.id, by: A, birth: 20, use: uu }), gm = [msg(40, 1, A), msg(41, 1, A)]; g.advance(id => id === G.id ? gm : [], 60);
      wok((g.vars() as any).r === 43 && !g.dead, "two parts, one helper between them: " + JSON.stringify(g.vars()));
      const sw = openWorld({ code: S.code, id: S.id, by: A, birth: 30, use: uu }); sw.advance(id => id === G.id ? gm : id === S.id ? [msg(50, 1, A)] : [], 60);
      wok((sw.vars() as any).x === 4344 && !sw.dead, "and seen from outside, it's the one copy by either road: " + JSON.stringify(sw.vars())); }
    // it can only see what was there before it
    wok(/no older cartridge/.test((() => { try { openWorld({ code: `see c="c0de0001" m(){}`, id: cid("c0de0000"), by: A, birth: 10, use: usesOf([C, cart("c0de0000", "Too early", "", 10)]) }); return ""; } catch (e) { return (e as Error).message; } })()), "it can only see what was there before it");
    // what you look at: its own variables, and the others as they stand now; and it can ask to send to one it sees
    { const V = cart("c0de000e", "Looks", `see c="c0de0001" f(){cls(1)score(c.n)if(btnp(4))c.send(4,"x")if(btnp(5))send(1)}`, 60), u = usesOf([C, V]);
      const viewer = openWorld({ code: V.code, id: V.id, by: A, birth: 60, use: u, viewer: true }); viewer.advance(id => id === C.id ? cm : [], 100);
      const view = boot(V.code, "v", { use: u, from: V.id }); viewer.show(view); view.step(16);
      const out = view.take(); wok(view.g[view.names.indexOf("c.n")] === 13 && !view.shared && view.score === 0 && !!out && out.to === C.id && JSON.stringify(out.vals) === `[4,"x"]`, "one that only looks: sees it as it stands, and can ask to send to it: " + JSON.stringify(out));
      view.step(0); view.step(32); wok(view.take()?.to === null && viewer.read().seal === "" && viewer.height === 100, "and it has no world of its own");
      // drawn once, then taken up from what was kept (as on a second visit), or begun again: what's drawn is still what it sees now
      { const seenN = () => view.g[view.names.indexOf("c.n")], again = boot(V.code, "v", { use: u, from: V.id }), fresh = openWorld({ code: V.code, id: V.id, by: A, birth: 60, use: u, viewer: true });
        fresh.show(again); const before = again.g[again.names.indexOf("c.n")];
        wok(fresh.resume(viewer.keep(), id => id === C.id ? cm : []) && (fresh.show(again), again.g[again.names.indexOf("c.n")]) === 13 && before !== 13, "taken up from what was kept, a copy drawn before then shows what it sees now: " + before + " -> " + again.g[again.names.indexOf("c.n")]);
        viewer.restart(); viewer.show(view); viewer.advance(id => id === C.id ? cm : [], 100); viewer.show(view); wok(seenN() === 13, "and begun again, the same: " + seenN()); }
      const pv = boot(P.code + ` f(){cls(1)}`, "world|" + P.id, { use, from: P.id }); const pw = openWorld({ code: P.code + ` f(){cls(1)}`, id: P.id, by: A, birth: 25, use }); pw.advance(of, 100); pw.show(pv);
      wok(pv.g[pv.names.indexOf("s")] === 47 && pv.g[pv.names.indexOf("c.n")] === 13, "the copy you look at has its own variables and the other's, as it stands now"); }
    // tried out apart: its own clock, seeing the ones on the network as they stand
    { const d = openWorld({ code: P.code, id: "draft", by: "you", birth: 0, use, apart: true }); const mine = [{ id: "try-0", height: 3, time: 1, by: "you", args: [] }];
      wok(d.advance(id => id === "draft" ? mine : of(id), 5, Infinity, 100) && d.height === 5 && (d.vars() as any).z === 113 && JSON.stringify((d.vars() as any).l) === "[13]", "tried out here, it sees the real ones as they stand: " + JSON.stringify(d.vars())); }
  }
  void STEPS_BLOCK;
  console.log(wf ? `${wf} failures` : "worlds good");
  fails += wf;
}
if (fails) process.exit(1);
