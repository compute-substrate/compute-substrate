// The stand-in build only (node build.mjs --standin): 512 with no network behind it, for showing how
// it goes. The shared programs are "published" by pretend people, who go on sending them messages
// while you watch: a block every five seconds on this browser's clock. None of this is in the real build.
import { M, CARTS } from "./engine.ts";
import { LIBRARY } from "./library.gen.ts";
const { cartPages, msgTopic, msgText, dice } = M;

type Row = { id: string; topic: string; text: string; by: string; height: number; time: number; pending: boolean };
const PEOPLE = ["3f", "a2", "5c", "e8", "17", "b9", "64", "d0"].map((b, i) => "0x" + (b + ((i * 37 + 11) % 256).toString(16).padStart(2, "0")).repeat(10));
const HISTORY = 2600;                                   // how many blocks back the pretend history begins
const hex = (n: number, len: number) => Math.floor(n).toString(16).padStart(len, "0");
// little pictures the pretend people paint on the wall, a dot at a time
const ART = ["01010 11111 11111 01110 00100", "00100 01110 11111 00100 00100", "10001 01010 00100 01010 10001", "01110 10001 10101 10001 01110", "00100 01110 11111 01110 00100", "11011 11011 00000 10001 01110", "00100 00100 11111 00100 00100", "11111 10001 10001 10001 11111"].map(s => s.split(" "));
const LINES = ["Hello from Oslo", "First time here", "Who planted the red one?", "Fed the pet, it was asleep", "Good morning", "This is still here?", "Look at the wall", "I put a heart on it", "Snake: 41, beat that", "Hello from Lisbon", "It woke up", "Night shift says hi", "The garden is busy today", "Anyone awake?", "Keep it fed",
  "Tea, obviously", "Who has Friday?", "I took Tuesday", "Counted to fifty", "Is this for everyone?", "Yes, for everyone", "Someone drew a boat", "Back tomorrow", "Rain here all week", "Hello from Bergen", "The pet looks happy", "Planted three more", "Who wrote Ahead?", "Reading the code now", "Made my own version", "Greetings from Kyoto", "Changed my vote", "Leaving this here", "Nice and quiet today", "See you all later"];

function make(now: number) {
  let start = 0; try { start = Number(localStorage.getItem("laft.standin.start")) || 0; } catch {}
  if (!start || now - start > 40000 || start > now) { start = now; try { localStorage.setItem("laft.standin.start", String(start)); } catch {} }
  const B0 = start - HISTORY, rows: Row[] = [];
  // (and one cartridge built from another: Big, a part, and Tally, a shared program that is five lines because of it)
  const big = LIBRARY.find(l => l.title === "Big")!, bigId = "0x3fa91c20b7e4" + "512a".repeat(13);
  rows.push({ id: bigId, topic: CARTS, text: cartPages({ title: "Big", parent: null, code: big.code }).first, by: PEOPLE[7], height: B0 - 3, time: (B0 - 3) * 5, pending: false });
  // (and its writer's newer version of it: the old one stays, with Tally and Board still standing on it, and points on)
  { const p = cartPages({ title: "Big", parent: bigId, code: big.code + "\n// tidied: nothing else changed" }), id = "0x" + "3fa91c20b7e5" + "512a".repeat(13);
    rows.push({ id, topic: CARTS, text: p.first, by: PEOPLE[7], height: B0 + 40, time: (B0 + 40) * 5, pending: false }); p.rest.forEach((_, k) => rows.push({ id: "0x" + hex(0xc7f0 + k, 8) + "512a".repeat(14), topic: CARTS, text: p.more(id, k + 1), by: PEOPLE[7], height: B0 + 40, time: (B0 + 40) * 5, pending: false })); }
  const tally = { title: "Tally", code: `use d="3fa91c20b7e4"\nn=0\nm(){n+=1}\nf(){cls(2)d.big(n,8,48,6,10)\nif(btnp(4))send()}` };
  const worlds = [...LIBRARY.filter(l => /(^|[^a-z])[mb]\(/.test(l.code) && l.title !== "Big"), tally].map((l, i) => {
    const id = "0x" + hex(0xc500 + i, 8) + "512a".repeat(14), by = PEOPLE[i % PEOPLE.length], p = cartPages({ title: l.title, parent: null, code: l.code }), height = B0 + i;
    rows.push({ id, topic: CARTS, text: p.first, by, height, time: height * 5, pending: false });
    p.rest.forEach((_, k) => rows.push({ id: "0x" + hex(0xc700 + i * 8 + k, 8) + "512a".repeat(14), topic: CARTS, text: p.more(id, k + 1), by, height, time: height * 5, pending: false }));
    return { id, title: l.title, topic: msgTopic(id), jobs: [] as { who: number; art: string[]; x: number; y: number; c: number; i: number }[] };
  });
  // (and three that see the others as they stand: Board, another screen over three programs, which can feed
  // the pet and raise the count; Visits, a shared program whose own state is how people found the pet; and
  // This week, a page of words made from the notes and the sign-up sheet; and Ahead, which reads the show
  // of hands as it stands and says who's winning)
  const ref = (title: string) => worlds.find(w => w.title === title)!.id.slice(2, 14);
  const extra = [
    { title: "Board", by: PEOPLE[3], code: `use d="3fa91c20b7e4"\nsee c="${ref("Counter")}"\nsee p="${ref("Pet")}"\nsee g="${ref("Garden")}"\nf(i){cls(1)text("COUNT",4,4,6)d.big(c.n,4,12,4,10)\ntext("PET",4,42,6)box(4,50,102,7,6)rect(5,51,100-p.h,5,p.z?5:11)\ntext("GARDEN",4,64,6)for(i=0;i<1024;i++)if(g.a[i])pset(4+i%32,72+flr(i/32),g.a[i])\ntext("A FEEDS THE PET",52,80,5)text("B ADDS ONE",52,90,5)\nif(btnp(4))p.send()if(btnp(5))c.send()}` },
    { title: "Visits", by: PEOPLE[4], code: `see p="${ref("Pet")}"\nl=[]\nm(){l[len(l)]=p.z?5:p.h<50?11:9 if(len(l)>49)del(l,0)}\nf(i){cls(1)text("HOW THE PET WAS FOUND",4,4,6)\nfor(i=0;i<len(l);i++)rect(4+i%10*12,14+flr(i/10)*12,10,10,l[i])\nrect(4,108,5,5,11)text("FED",11,108,6)rect(34,108,5,5,9)text("HUNGRY",41,108,6)rect(76,108,5,5,5)text("ASLEEP",83,108,6)\ntext("A: LOOK IN ON IT",4,119,5)if(btnp(4))send()}` },
    { title: "This week", by: PEOPLE[5], code: `see l="${ref("Notes")}"\nsee s="${ref("Sign-up sheet")}"\nf(i,n){head("This week")\nfor(i=0;i<5;i++)n+=flr(blk()/5040)==s.k&&s.p[i]>0\nsay(n,"of 5 days are taken")\nsay(len(l.l),"lines in the notes. The newest:")\nsay(l.l[len(l.l)-1])}` },
    { title: "Ahead", by: PEOPLE[2], code: `see h="${ref("Show of hands")}"\nf(i,k,n,a,b){for(i=0;i<3;i++){n=0\nfor(k=0;k<len(h.v);k++)n+=h.v[k]==i\nif(n>b){b=n a=i}}\nhead(h.o[a]+" is ahead")\nsay(b,"of",len(h.w),"hands")}` },
  ].map((x, i) => {
    const id = "0x" + hex(0xc510 + i, 8) + "512a".repeat(14), p = cartPages({ title: x.title, parent: null, code: x.code }), height = B0 + 10 + i;
    rows.push({ id, topic: CARTS, text: p.first, by: x.by, height, time: height * 5, pending: false });
    p.rest.forEach((_, k) => rows.push({ id: "0x" + hex(0xc5a0 + i * 8 + k, 8) + "512a".repeat(14), topic: CARTS, text: p.more(id, k + 1), by: x.by, height, time: height * 5, pending: false }));
    return { id, title: x.title, topic: msgTopic(id), jobs: [] as typeof worlds[number]["jobs"] };
  });
  worlds.push(extra[1]);
  // (and the games, put on by the pretend people; and two remixes of Snake, the second made from the first)
  const put = (id: string, by: string, height: number, c: { title: string; parent: string | null; code: string }, more: number) => {
    const p = cartPages(c);
    rows.push({ id, topic: CARTS, text: p.first, by, height, time: height * 5, pending: false });
    p.rest.forEach((_, k) => rows.push({ id: "0x" + hex(more + k, 8) + "512a".repeat(14), topic: CARTS, text: p.more(id, k + 1), by, height, time: height * 5, pending: false }));
    return id;
  };
  const games = LIBRARY.filter(l => !/(^|[^a-z])[mb]\(/.test(l.code) && l.title !== "Big");
  const gameIds = games.map((l, i) => put("0x" + hex(0xc520 + i, 8) + "512a".repeat(14), PEOPLE[(i * 3 + 1) % PEOPLE.length], B0 - 40 + i, { title: l.title, parent: null, code: l.code }, 0xc600 + i * 8));
  const snake = games.findIndex(l => l.title === "Snake");
  if (snake >= 0) {
    const fast = games[snake].code.replace("t()%4<1", "t()%2<1"), gold = fast.replace("i?11:10", "i?9:10").replace("4,4,8)", "4,4,12)");
    const f = put("0x" + hex(0xc540, 8) + "512a".repeat(14), PEOPLE[5], B0 + 20, { title: "Fast Snake", parent: gameIds[snake], code: fast }, 0xc6f0);
    put("0x" + hex(0xc541, 8) + "512a".repeat(14), PEOPLE[2], B0 + 31, { title: "Gold Snake", parent: f, code: gold }, 0xc6f8);
  }
  // the wall is painted tidily: each little picture in a place of its own, and once the places are taken, an old one in a new colour
  const places: { x: number; y: number; art: string[] | null }[] = [];
  for (let j = 0; j < 5; j++) for (let i = 0; i < 5; i++) if ((i * 7 + j * 3 + start) % 5 < 3) places.push({ x: 2 + i * 6, y: 2 + j * 6, art: null });
  let done = B0 + 14, n = 0, line = start % LINES.length, noted = 0;
  // what the pretend people do in one block: the same every time this history is made
  function block(h: number) {
    const r = dice(`standin|${start}|${h}`), pick = <T,>(a: T[]) => a[Math.floor(r() * a.length)];
    const say = (w: (typeof worlds)[number], who: number, vals: (number | string)[]) => rows.push({ id: "0x" + hex(h - B0, 8) + hex(n++, 8) + "ab".repeat(24), topic: w.topic, text: msgText(vals), by: PEOPLE[who % PEOPLE.length], height: h, time: h * 5, pending: false });
    for (const w of worlds) {
      const who = Math.floor(r() * PEOPLE.length);
      if (w.title === "Garden" && r() < 1 / 55) say(w, who, [Math.floor(r() * 32), Math.floor(r() * 32)]);
      if (w.title === "Pet" && r() < 1 / 38) say(w, who, []);
      if (w.title === "Counter" && r() < 1 / 40) say(w, who, []);
      if (w.title === "Tally" && r() < 1 / 50) say(w, who, []);
      if (w.title === "Visits" && r() < 1 / 45) say(w, who, []);
      if (w.title === "Notes" && noted < LINES.length && r() < 1 / 110) say(w, who, [LINES[(line + noted++) % LINES.length]]);       // (each line once: nobody says the same thing twice)
      if (w.title === "Sign-up sheet" && r() < 1 / 120) say(w, who, [Math.floor(r() * 5)]);
      if (w.title === "Show of hands" && r() < 1 / 70) say(w, who, [Math.floor(r() * 3)]);
      if (w.title === "Wall") {
        if (w.jobs.length < 2 && r() < 1 / 60) {
          const free = places.filter(p => !p.art), busy = (p: (typeof places)[number]) => w.jobs.some(j => j.x === p.x && j.y === p.y);
          const p = free.length ? pick(free) : pick(places.filter(p => !busy(p)));
          if (p && !busy(p)) { p.art ??= pick(ART); w.jobs.push({ who, art: p.art, x: p.x, y: p.y, c: pick([7, 8, 9, 10, 11, 12, 14, 15]), i: 0 }); }
        }
        for (const j of w.jobs) if (r() < 0.12) { while (j.i < 25 && j.art[Math.floor(j.i / 5)][j.i % 5] !== "1") j.i++; if (j.i < 25) { say(w, j.who, [j.x + j.i % 5, j.y + Math.floor(j.i / 5), j.c]); j.i++; } }
        w.jobs = w.jobs.filter(j => j.i < 25);
      }
    }
  }
  return { rows: (now: number) => { for (; done <= now && done < B0 + 400000; done++) block(done); return rows; } };
}
let made: ReturnType<typeof make> | null = null;
export const pretend: { rows: (block: number) => Row[] } | null = { rows: (block: number) => (made ??= make(block)).rows(block) };
