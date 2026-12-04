// The command line (src/cli.ts) against the pretend network (mockkit.ts): what it lists, reads and
// works out is what the machine says, what it tries stays here, and what it posts are the same records
// the page writes. Run by test/net.mjs.
import { chain, mine, put } from "./mockkit.ts";
import { M, CARTS } from "../src/engine.ts";
import { main } from "../src/cli.ts";
import { cartPages, msgTopic, msgText } from "../src/records.ts";
import { sealMark } from "../src/seal.ts";
import { pageText } from "../src/facetext.ts";
import { readFileSync, writeFileSync, existsSync, statSync, readdirSync } from "node:fs";
import { join } from "node:path";

let fails = 0; const ok = (c: boolean, m: string) => { if (!c) { fails++; console.log("FAIL", m); } };
const realTimeout = setTimeout; (globalThis as any).setTimeout = (f: () => void, ms = 0, ...a: unknown[]) => realTimeout(f, Math.min(ms, 4), ...(a as []));
const home = process.env.LAFT_HOME!, A = "0x" + "a1".repeat(20), B = "0x" + "b2".repeat(20);
// run it: what it said, what it grumbled, and how it ended
async function run(...argv: string[]) { const out: string[] = [], err: string[] = []; const code = await main(argv, { out: s => out.push(s), err: s => err.push(s) }); return { code, out: out.join("\n"), err: err.join("\n"), json: () => JSON.parse(out.join("\n")) }; }
const file = (name: string, text: string) => { const f = join(home, name); writeFileSync(f, text); return f; };
const cart = (title: string, code: string, by: string, parent: string | null = null) => { const p = cartPages({ title, parent, code }); const id = put(CARTS, p.first, by); p.rest.forEach((_, i) => put(CARTS, p.more(id, i + 1), by)); mine(); return id; };
const lib = (f: string) => readFileSync(new URL(`../carts/${f}.laft`, import.meta.url), "utf8").trim();

// ---- what's on the pretend network: a part, two shared programs, one built on the part, a screen over the lot, a game and its remix ----
const big = cart("Big", lib("parts/big"), A), counter = cart("Counter", lib("counter"), A), pet = cart("Pet", lib("pet"), B);
const tally = cart("Tally", `use d="${big.slice(2, 14)}"\nn=0\nm(){n+=1}\nf(){cls(2)d.big(n,8,48,6,10)\nif(btnp(4))send()}`, B);
const board = cart("Board", `use d="${big.slice(2, 14)}"\nsee c="${counter.slice(2, 14)}"\nsee p="${pet.slice(2, 14)}"\nf(){cls(1)d.big(c.n,4,12,4,10)rect(5,51,100-p.h,5,11)if(btnp(4))p.send()}`, A);
const snake = cart("Snake", lib("snake"), B), fast = cart("Fast Snake", lib("snake").replace("t()%4<1", "t()%2<1"), A, snake);
cart("Broken", `f(){nothing(1)}`, B);
for (let i = 0; i < 3; i++) put(msgTopic(counter), msgText([]), i % 2 ? A : B); put(msgTopic(pet), msgText([]), A); mine(2);

{ // help, and something there isn't
  const h = await run("help"); ok(h.code === 0 && /laft list/.test(h.out) && /The machine: [0-9a-f]{12}…/.test(h.out) && !/CSD|·/.test(h.out), "help");
  const n = await run("dance"); ok(n.code === 1 && /There's no "dance"/.test(n.err), "an unknown word: " + n.err);
}
{ const lib = await run("library"), lj = (await run("library", "--json")).json();
  ok(lib.code === 0 && lib.out.startsWith("The library: the programs most built on") && /\nBig, by someone-[0-9a-f]+ \(/.test(lib.out) && lib.out.includes(`use i="${big.slice(2, 14)}"`) && /i\.big\(/.test(lib.out), "library: what's stood on, with its line and what the line gives: " + lib.out.split("\n").slice(2, 5).join(" / "));
  ok(lj.length >= 3 && lj.every((x: any) => x.programs >= 1 && typeof x.line === "string") && lj.some((x: any) => x.id === big && x.functions.some((f: string) => f.startsWith("big("))) && lj.every((x: any, i: number) => !i || lj[i - 1].writers >= x.writers), "library, as JSON, most writers first: " + lj.map((x: any) => `${x.title} ${x.writers}/${x.programs}`).join(", ")); }
{ const g = await run("guide"); ok(g.code === 0 && g.out.startsWith("Laft: a guide.") && g.out.includes("3. Share it") && g.out.includes("    m(){n+=1}") && g.out.trimEnd().endsWith("laft language"), "guide: the eight steps, as text"); }
{ // the language, on one page: every one of the machine's own functions is in it, and nothing that isn't
  const page = (await run("language")).out, src = readFileSync(new URL("../src/machine.ts", import.meta.url), "utf8"), table = src.slice(src.indexOf("const B: Record"), src.indexOf("} as Record"));
  const own = [...table.matchAll(/(?:^\s+|, )([a-z][a-z0-9]*): (?:a|\(\)) =>/gm)].map(m => m[1]);
  ok(own.length >= 36 && own.includes("cls") && own.includes("send") && own.includes("mid"), "the machine's own functions, found in its source: " + own.length);
  ok(own.every(n => new RegExp(`(^|[^a-z.])${n}\\(`).test(page)), "every one of them is on the page: missing " + own.filter(n => !new RegExp(`(^|[^a-z.])${n}\\(`).test(page)));
  const named = [...new Set([...page.matchAll(/(?:^|[^a-z.])([a-z][a-z0-9]*)\(/g)].map(m => m[1]))].filter(n => !["f", "m", "b", "name", "if", "else", "while", "for", "return"].includes(n));
  ok(named.every(n => own.includes(n)), "and nothing on the page that the machine hasn't: " + named.filter(n => !own.includes(n)));
  ok(!/CSD|·/.test(page) && page.split("\n").every(l => l.length <= 112), "plain, and no wider than a terminal");
}
{ // list: every program that runs, oldest first, with what each stands on
  const l = await run("list"), lines = l.out.split("\n");
  ok(l.code === 0 && lines[0] === "7 programs on the network, oldest first." && lines.length === 8, "list: " + lines[0]);
  ok(lines[1].startsWith(big.slice(2, 14) + "  Big") && /by someone-a1a1$/.test(lines[1]), "a line a program: " + lines[1]);
  ok(/Board\s+screen\s+\d+ bytes  by someone-a1a1; built from Big; sees Counter and Pet$/.test(lines[5]) && /Tally\s+shared .*; built from Big$/.test(lines[4]) && /Fast Snake .*; a remix of Snake$/.test(lines[7]), "what each stands on: " + lines[5]);
  ok(!/Broken/.test(l.out), "one that doesn't run is left out");
  const s = await run("list", "d.big"); ok(s.out.split("\n")[0] === `3 of 7 have "d.big" in their title, writer or code.` && /Big/.test(s.out) && /Tally/.test(s.out) && /Board/.test(s.out) && !/Snake/.test(s.out), "list with words: " + s.out.split("\n")[0]);
  const j = (await run("list", "--json")).json(); ok(j.length === 7 && j[4].id === board && j[4].code.startsWith("use d=") && j[4].builtFrom[0] === big && j[4].sees.join() === [counter, pet].join() && j[6].remixOf === snake && j[1].shared === true, "list, as JSON: the whole codebase in one answer");
}
{ // read: a program by title, by the start of its id, by part of its title
  const r = await run("read", "big");
  ok(r.code === 0 && r.out.startsWith("Big\nBy someone-a1a1, in block ") && r.out.includes(`Its id: ${big}`) && r.out.includes(`Built on by: Tally (${tally.slice(2, 14)}) and Board (${board.slice(2, 14)})`), "read Big: " + r.out.split("\n").slice(0, 4).join(" | "));
  ok(r.out.includes(`To build on it: use i="${big.slice(2, 14)}"\n  then i.big(s,x,y,k,c,i,w,q) and i.f() are yours.`) && r.out.endsWith(lib("parts/big")), "the line that brings it in, what it brings, and its code");
  const p = await run("read", pet.slice(2, 12)); ok(p.out.startsWith("Pet\nA shared program, by") && p.out.includes(`Seen by: Board (${board.slice(2, 14)})`) && p.out.includes(`To build on it as it is for everyone: see p="${pet.slice(2, 14)}"\n  then p.h, p.z, p.k and p.w can be read, and p.send() asks to send it a message.`), "read by id; a shared program is seen, not used: " + p.out.split("\n").slice(3, 6).join(" | "));
  const pa = await run("read", "laft:" + pet.slice(2, 14)); ok(pa.code === 0 && pa.out === p.out, "read by its address");
  const f = await run("read", "fast"); ok(f.out.startsWith("Fast Snake\n") && f.out.includes(`A remix of: Snake (${snake.slice(2, 14)})`), "read by part of a title");
  const b = (await run("read", "Board", "--json")).json(); ok(b.id === board && b.builtFrom[0] === big && b.sees.length === 2 && b.line === `use o="${board.slice(2, 14)}"` && b.functions.join() === "f()", "read, as JSON");
  const s = await run("read", "snake"); ok(s.code === 0 && s.out.startsWith("Snake\n") && s.out.includes(`Remixed into: Fast Snake (${fast.slice(2, 14)})`), "an exact title wins over a part of one");
  const n = await run("read", "nothing"); ok(n.code === 1 && n.err === `There's no program called "nothing" on the network.` && n.out === "", "read what isn't there: " + n.err);
  const a = await run("read", "a"); ok(a.code === 1 && /^Several programs have "a" in their title: /.test(a.err), "read what could be several: " + a.err);
}
{ // state: worked out here, and it's what the machine says for everyone
  const expect = M.openWorld({ code: lib("counter"), id: counter, by: A, birth: chain.recs.find(r => r.id === counter)!.height });
  const ms = M.messagesOf(chain.recs.filter(r => r.domain === msgTopic(counter)).map(r => ({ id: r.id, text: r.text, by: r.author, height: r.height, time: r.time, pending: false })), 0).msgs;
  while (!expect.advance(ms, chain.height)) {}
  const s = await run("state", "counter");
  ok(s.code === 0 && s.out.startsWith(`Counter, as it stands for everyone at block ${chain.height}.\nWorked out here from 3 messages. Its seal: ${sealMark(expect.read().seal).word}.\nIt holds:\n  n = 3\n  w = `), "state: " + s.out.replace(/\n/g, " | "));
  ok(readdirSync(join(home, "kept")).some(f => f.startsWith("laft.world")) && readdirSync(join(home, "kept")).some(f => f.startsWith("hist")), "what was read, and where it had got to, are kept in files");
  put(msgTopic(counter), msgText([]), B); put(msgTopic(counter), msgText([]), A); mine(40);
  const j = (await run("state", counter.slice(0, 14), "--json")).json(); ok(j.holds.n === 5 && j.messages === 5 && j.block === chain.height && j.seal.length === 64 && j.letters.length === 4 && j.stopped === null, "state again, carried on from what was kept: n is " + j.holds.n);
  { // a shared program that sees another is worked out together with it, a block behind, as on every machine
    const code = `see p="${pet.slice(2, 14)}"\nl=[]\nm(){l[len(l)]=p.h*10+p.k}`, visits = cart("Visits", code, A);
    put(msgTopic(visits), msgText([]), B); mine(3); put(msgTopic(pet), msgText([]), B); mine(); put(msgTopic(visits), msgText([]), A); mine(5); put(msgTopic(visits), msgText([]), B); put(msgTopic(pet), msgText([]), A); mine(2);
    const rowsOf = (topic: string) => chain.recs.filter(r => r.domain === topic).map(r => ({ id: r.id, text: r.text, by: r.author, height: r.height, time: r.time, pending: false }));
    const at = (id: string) => chain.recs.find(r => r.id === id)!.height, box: Record<string, any[]> = { [visits]: M.messagesOf(rowsOf(msgTopic(visits)), at(visits)).msgs, [pet]: M.messagesOf(rowsOf(msgTopic(pet)), at(pet)).msgs };
    const w = M.openWorld({ code, id: visits, by: A, birth: at(visits), use: M.usesOf(M.cartsOf(rowsOf(CARTS))) }); while (!w.advance((id: string) => box[id] ?? [], chain.height)) {}
    const v = (await run("state", "visits", "--json")).json();
    ok(v.messages === 3 && v.holds.l.length === 3 && JSON.stringify(v.holds.l) === JSON.stringify(w.vars().l) && v.seal === w.read().seal && new Set(v.holds.l).size === 3, "one that sees another, worked out with it: " + JSON.stringify(v.holds.l));
  }
  const b = await run("state", "board"); ok(b.code === 1 && b.err === "Board holds nothing of its own: it's a screen onto Counter and Pet. Ask for one of those.", "a screen has no state: " + b.err);
  const g = await run("state", "big"); ok(g.code === 1 && /isn't a shared program/.test(g.err), "nor has a part");
}
{ // look: a program's face, as a person sees it, in plain text; and doing what a person there would do
  ok(pageText([{ k: "head", s: "T" }, { k: "row", c: ["a", "1"] }, { k: "button", label: "Go a" }, { k: "row", c: ["bbb", "22"] }, { k: "say", s: "x y" }, { k: "field", label: "F" }, { k: "button", label: "Add" }, { k: "button", label: "One" }, { k: "button", label: "Two" }, { k: "head", s: "U" }], { F: "typed" })
    === "T\n  a    1   (Go a)\n  bbb  22\n  x y\n  [F: typed]  (Add) (One) (Two)\n\nU", "a page as text: " + JSON.stringify(pageText([{ k: "head", s: "T" }, { k: "row", c: ["a", "1"] }, { k: "button", label: "Go a" }, { k: "row", c: ["bbb", "22"] }, { k: "say", s: "x y" }, { k: "field", label: "F" }, { k: "button", label: "Add" }, { k: "button", label: "One" }, { k: "button", label: "Two" }, { k: "head", s: "U" }], { F: "typed" })));
  const notes = cart("Notes", lib("notes"), A); put(msgTopic(notes), msgText(["Hello from Oslo"]), B); mine(); put(msgTopic(notes), msgText(["Back by six"]), A); mine(2);
  const l = await run("look", "notes");
  ok(l.code === 0 && l.out === `Notes, as it stands for everyone at block ${chain.height}.\n\nNotes\n  Hello from Oslo  someone-b2b2\n  Back by six      someone-a1a1\n  [Add a line]  (Add)`, "look: " + JSON.stringify(l.out));
  const t = await run("look", "notes", "--field", "Add a line=Milk, two pints", "--press", "Add");
  ok(t.out.includes("  [Add a line: Milk, two pints]  (Add)") && t.out.endsWith(`It asks to send itself a message: ["Milk, two pints"]`) && !chain.pool.length, "typed and pressed, it asks; nothing is sent: " + t.out.split("\n").slice(-1));
  const sent = await run("look", "notes", "--field", "Add a line=Milk, two pints", "--press", "Add", "--send-it");
  ok(sent.code === 0 && sent.out.endsWith("Sent. It changes Notes for everyone when it lands, in the next block (about two minutes).") && chain.pool.length === 1 && chain.pool[0].domain === msgTopic(notes) && chain.pool[0].text === msgText(["Milk, two pints"]), "and with --send-it, what it asked for is sent: " + chain.pool[0]?.text);
  mine(2); ok((await run("look", "notes")).out.includes("  Milk, two pints  someone-1111"), "and there it is, for everyone, under the sender's name");
  const none = await run("look", "notes", "--send-it"); ok(none.code === 1 && none.err === "Notes didn't ask to send anything, so nothing was sent." && !chain.pool.length, "nothing asked, nothing sent: " + none.err);
  const j = (await run("look", "notes", "--json")).json(); ok(j.page.length === 6 && j.page[0].k === "head" && j.page[3].c[0] === "Milk, two pints" && j.picture === false && j.asksToSend === null, "look, as JSON");
  const c = await run("look", "counter"); ok(c.out.endsWith("Its face is a picture, and it says nothing in words. (--png FILE saves the picture.)"), "a program whose face is a picture: " + c.out.split("\n").slice(-1));
  const b = await run("look", "board", "--png", join(home, "board.png")); ok(b.out.includes(`Its picture is in ${join(home, "board.png")}.`) && readFileSync(join(home, "board.png")).subarray(1, 4).toString() === "PNG", "and the picture, saved");
  // a sheet seen through another program, and the names of the people on it
  const sheet = cart("Sign-up sheet", lib("sheet"), B); put(msgTopic(sheet), msgText([1]), A); mine(2);
  const s = await run("look", "sign-up"); ok(s.out.includes("  Monday     nobody yet    (Take Monday)\n  Tuesday    someone-a1a1\n  Wednesday  nobody yet    (Take Wednesday)"), "a sheet: " + JSON.stringify(s.out.split("\n").slice(3, 6)));
  const wk = cart("This week", `see s="${sheet.slice(2, 14)}"\nf(i,n){head("This week")for(i=0;i<5;i++)n+=s.p[i]>0\nsay(n,"of 5 days are taken, the first by",name(s.p[1]))}`, A);
  ok((await run("look", "this week")).out.endsWith("This week\n  1 of 5 days are taken, the first by someone-a1a1"), "a page made from another program, as it stands: " + (await run("look", "this week")).out.split("\n").slice(-1));
  // trying a draft shows its face too
  const d = await run("try", file("face.laft", `n=0\nm(a){n+=a}\nf(){head("Count")say("It is",n)if(button("One more"))send(1)}`), "--send", "4", "--press", "One more");
  ok(d.out.includes("Its face, in words:\nCount\n  It is 4\n  (One more)") && d.out.includes("It asks to send itself a message: [1]"), "try shows a draft's face: " + d.out.replace(/\n/g, " | "));
}
{ // try: checked and run here, nothing posted
  const before = chain.pool.length + chain.recs.length;
  const d = file("mine.laft", `use d="${big.slice(2, 14)}"\nn=0 l=[]\nm(a,s){n+=a l[len(l)]=s}\nf(){cls(1)d.big(n,8,8,6,10)if(n>5)send(1,"MORE")}\n`);
  const t = await run("try", d, "--send", "2,HI", "--send", "5,YO");
  ok(t.code === 0 && t.out.startsWith(`${d} runs. `) && t.out.includes("one post to put it on the network.\nA shared program.\nBuilt from: Big (" + big.slice(2, 14) + ")\nRan here for 3 blocks, with 2 messages. Nothing was posted.\nIt holds:\n  n = 7\n  l = [\"HI\",\"YO\"]") && t.out.endsWith(`It asks to send itself a message: [1,"MORE"]`), "try a shared program: " + t.out.replace(/\n/g, " | "));
  const j = (await run("try", d, "--send", "1,A", "--json")).json(); ok(j.runs && j.shared && j.records === 1 && j.holds.n === 1 && j.builtFrom[0] === big && j.asksToSend === null && j.fault === null, "try, as JSON");
  const v = file("view.laft", `see c="${counter.slice(2, 14)}"\nf(){cls(1)text(c.n,60,60,7)if(c.n>4)c.send()}`);
  const w = await run("try", v); ok(w.code === 0 && w.out.includes("A screen onto other programs.\nSees: Counter (") && w.out.includes(`as that stands at block ${chain.height}`) && w.out.endsWith(`It asks to send Counter (${counter.slice(2, 14)}) a message: []`), "try a screen over a real program: " + w.out.replace(/\n/g, " | "));
  const g = file("game.laft", `x=10\nf(){cls(1)x+=1 rect(x,60,8,8,10)if(x>20)over()score(x)}`);
  const r = await run("try", g, "--screen", "--png", join(home, "game.png")); const rows = r.out.split("\n");
  ok(r.code === 0 && r.out.includes("Ran here for 11 frames with no buttons pressed. It ended, with a score of 21. Nothing was posted."), "try a game: " + rows.slice(0, 2).join(" | "));
  const at = rows.findIndex(l => l.startsWith("(128 dots by 128")); ok(at > 0 && rows.length - at - 1 === 128 && rows[at + 1 + 60] === ".".repeat(21) + "a".repeat(8) + ".".repeat(99) && /commonest colour, 1, is shown as a dot/.test(rows[at]), "its screen as text: " + rows[at + 61]?.slice(0, 40));
  const png = readFileSync(join(home, "game.png")); ok(png.subarray(0, 8).toString("hex") === "89504e470d0a1a0a" && png.readUInt32BE(16) === 512 && png.readUInt32BE(20) === 512 && png.subarray(12, 16).toString() === "IHDR", "its screen as a picture: " + png.length + " bytes");
  const x = await run("try", file("bad.laft", `n=0\nf(){cls(1)\nnothing(n)}`)); ok(x.code === 1 && /doesn't run: line 3: there's no function called nothing/.test(x.out), "try one that doesn't run: " + x.out);
  const o = await run("try", file("long.laft", `// ${"x".repeat(5000)}\nf(){cls(1)}`)); ok(o.code === 1 && /That's too long: the most is 8\./.test(o.out), "try one that's too long: " + o.out.slice(-60));
  const m = await run("try", d, "--send", "1,2,3,4,5,6,7,8,9"); ok(m.code === 1 && /Message 1 can't be sent/.test(m.err), "a message that can't be sent: " + m.err);
  ok((await run("try", join(home, "nowhere.laft"))).err.startsWith("There's no file at "), "a file that isn't there");
  ok(chain.pool.length + chain.recs.length === before, "trying posts nothing");
}
{ // key, post and send: the same records the page writes
  const had = chain.have.get(chain.me)!, k = await run("key"); ok(k.code === 0 && k.out.startsWith(`This machine posts as someone-1111: ${chain.me}\nIt can make ${had} posts.\nThe key is kept in ${join(home, "key")}.`) && (statSync(join(home, "key")).mode & 0o077) === 0, "key: " + k.out.split("\n")[1]);
  const d = file("hello.laft", `n=0\nm(a){n+=a}\nf(){cls(1)text(n,60,60,7)}\n`);
  const p = await run("post", d, "--title", "Hello"); const id = /Hello is (0x[0-9a-f]{64})\./.exec(p.out)?.[1] ?? "";
  ok(p.code === 0 && !!id && chain.pool.some(r => r.id === id && r.domain === CARTS && r.text === cartPages({ title: "Hello", parent: null, code: `n=0\nm(a){n+=a}\nf(){cls(1)text(n,60,60,7)}` }).first) && p.out.endsWith(`anyone can build on it: see h="${id.slice(2, 14)}"`), "post: " + p.out.split("\n")[0]);
  ok(chain.have.get(chain.me) === had - 1, "a post is one post");
  mine(); ok((await run("list")).out.includes("Hello") && (await run("read", "hello")).out.includes(`by someone-1111, in block ${chain.height}`), "and once it has landed, it's there for everyone");
  const s = await run("send", "hello", "4"); ok(s.code === 0 && s.out === "Sent. It changes Hello for everyone when it lands, in the next block (about two minutes)." && chain.pool.some(r => r.domain === msgTopic(id) && r.text === msgText([4])), "send: " + s.out);
  await run("send", "hello", "-1.5"); mine(2); ok((await run("state", "hello", "--json")).json().holds.n === 2.5, "and the program is changed for everyone");
  // a remix remembers where it came from; a long one takes more than one record
  const r = (await run("post", file("s2.laft", lib("snake").replace("i?11:10", "i?9:10")), "--title", "Gold Snake", "--remix", "fast snake", "--json")).json();
  ok(r.remixOf === fast && r.records === 2 && chain.pool.filter(x => x.domain === CARTS).length === 2 && chain.pool.some(x => x.text.startsWith(`5c1+|`)), "a remix, on two records: " + JSON.stringify({ ...r, id: "…" }));
  mine(); ok((await run("read", "gold")).out.includes(`A remix of: Fast Snake (${fast.slice(2, 14)})`), "and it's read back as one");
  // what can't be posted isn't
  const before = chain.pool.length + chain.recs.length;
  ok(/doesn't run, so it wasn't posted/.test((await run("post", file("bad2.laft", `f(){nothing()}`), "--title", "Bad")).err), "one that doesn't run");
  ok((await run("post", d)).err === `A program needs a title: --title "…"`, "one with no title");
  ok(/takes no messages: it has no m\(\)/.test((await run("send", "big", "1")).err) && /That can't be sent/.test((await run("send", "hello", ..."123456789".split(""))).err), "a message to what takes none, and one too long");
  chain.invites.set("laft.welcome", [{ code: "left-for-a-person", posts: 4 }]);
  chain.have.set(chain.me, 1);
  const poor = await run("post", file("s3.laft", lib("snake")), "--title", "Snake again", "--remix", "snake"); ok(poor.code === 1 && poor.err.startsWith(`This key can make one post and this takes 2 posts. Nothing was posted.\nIt needs a little of the network's unit at ${chain.me}`), "not enough to post with: " + poor.err.split("\n")[0]);
  chain.have.set(chain.me, 0); const none = await run("key"); ok(/It can't post yet\./.test(none.out), "nothing to post with");
  ok(chain.pool.length + chain.recs.length === before, "nothing was posted");
  ok(chain.invites.get("laft.welcome")!.length === 1 && !chain.coming.size, "and the free start left for a person is still there");
  // ---- a newer version: its writer's remix under the same title. The old one stays as it is, and points on ----
  chain.have.set(chain.me, 5);
  const d2 = file("hello2.laft", `n=0\nm(a){n+=a*2}\nf(){cls(1)text(n,60,60,7)}\n`), posted = chain.pool.length + chain.recs.length;
  ok(/isn't this key's: only its writer can post a newer version/.test((await run("post", d2, "--newer", "snake")).err), "only its writer can post a newer version of a program");
  ok(/A newer version keeps its title, "Hello"/.test((await run("post", d2, "--newer", "hello", "--title", "Other")).err) && chain.pool.length + chain.recs.length === posted, "and it keeps the title");
  const nv = (await run("post", d2, "--newer", "hello", "--json")).json(); mine();
  ok(nv.newerVersionOf === id && nv.title === "Hello" && nv.remixOf === null, "post --newer: " + JSON.stringify({ ...nv, id: "…", newerVersionOf: "…" }));
  const wasRead = await run("read", id.slice(2, 14)), nowRead = await run("read", "hello");
  ok(wasRead.out.includes(`Its writer has posted a newer version: Hello (${nv.id.slice(2, 14)}). This one stays as it is.`) && !/Remixed into/.test(wasRead.out), "the old one says there's a newer one");
  ok(nowRead.out.includes(`Its id: ${nv.id}`) && nowRead.out.includes(`A newer version of: Hello (${id.slice(2, 14)})`) && !/A remix of/.test(nowRead.out), "and by its title, it's the newest that's meant");
  ok((await run("state", id.slice(2, 14), "--json")).json().holds.n === 2.5 && (await run("state", "hello", "--json")).json().holds.n === 0, "the old one is as it was, with what it was sent; the newer one starts with nothing");
  const lj = (await run("read", id.slice(2, 14), "--json")).json(); ok(lj.newerVersion === nv.id && (await run("read", "hello", "--json")).json().newerVersionOf === id, "the same, as JSON");
  ok(/Hello .*; an older version$/m.test((await run("list")).out) && /Hello .*; a newer version$/m.test((await run("list")).out), "and the list says which is which");
}
console.log(fails ? `${fails} failures` : "command line good");
if (fails) process.exit(1);
