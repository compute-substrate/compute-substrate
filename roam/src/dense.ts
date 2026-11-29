// The second way a save is written: the same inputs, in less than half the room.
//
// The first way (log.ts) writes each input as it stands: so many ticks after the one before, and the
// number of the thing tapped. But whoever reads a save plays it again anyway, with the game in hand,
// and the game already knows most of that. So here an input is written against the game as it stood
// at that moment:
//
//   when   counted from the first tick after the input before at which you were free (nothing to do,
//          nowhere to walk), if there was one; else from the input before. Mostly a tap comes just
//          after the last thing was finished, and that's a small number
//   what   a creature, a tree, an herb, a vein or a place to fish, as how near it was to you among its
//          kind (those that are there to be had first, then by distance, then by number): the nearest
//          is one bit. (Distance from where you stand to where a creature stands, or to the middle of
//          the tile anything else is on.) A tile to walk to, as how many steps from where you stood
//
// It's a stream of bits, six to a character, in the same 64 characters. Numbers are written highest bit
// first. A number of any size (`num`) is three bits saying how wide, then that many bits:
//
//   wide   0 → 0 bits, 1 → 2, 2 → 4, 3 → 7, 4 → 10, 5 → 14, 6 → 20, 7 → 31    (always the narrowest that holds it)
//
// The inputs: num(how many), then each input:
//
//   3 bits   0 a creature, 1 a tree, 2 an herb, 3 a vein, 4 a place to fish (go and act on it);
//            5 walk to a tile; 6 save; 7 something else, then 2 bits: 0 make, 1 give, 2 act, 3 a direction held
//   when     1 bit (1: counted from when you were free), then the ticks, as
//                                                 0 + 5 bits     under 32 (a second and a half)
//                                                 10 + 7 bits    the 128 after
//                                                 110 + 10 bits  the 1024 after that
//                                                 111 + num      longer still (counted from 1184)
//   what     a thing: its place in the order, as  0              the nearest
//                                                 10 + 2 bits    the next four
//                                                 110 + 4 bits   the sixteen after
//                                                 111 + num      further still (counted from the twenty-second)
//            a tile: 1 + 5 bits + 5 bits, across and down from the tile you stand on (each from 16 back to
//                    15 on), when it's that near; else 0 + 7 bits + 7 bits, the tile itself
//            make: 3 bits, what. give: 3 bits, what, then num(how many). a direction: 4 bits
//
// What's left of the last character is zeros. There's one way to write any list of inputs, and
// anything else doesn't read.
//
// The traveller is written the same way: 2 bits for how many numbers past 24 there are, then each as a num.
//
// A save written this way says so (log.ts). The first way goes on being read, always.
import * as S from "./sim";

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const WIDE = [0, 2, 4, 7, 10, 14, 20, 31], NEAR = 16;
const OTHER = ["make", "give", "act", "dir"] as const;

class Out {
  private bits: number[] = [];
  put(v: number, n: number) { if (!Number.isInteger(v) || v < 0 || v >= 2 ** n) throw new Error("doesn't fit"); for (let i = n - 1; i >= 0; i--) this.bits.push(Math.floor(v / 2 ** i) % 2); }
  num(v: number) { const k = WIDE.findIndex(w => v < 2 ** w); if (k < 0 || !Number.isInteger(v) || v < 0) throw new Error("doesn't fit"); this.put(k, 3); this.put(v, WIDE[k]); }
  text() { let s = ""; for (let i = 0; i < this.bits.length; i += 6) { let v = 0; for (let j = 0; j < 6; j++) v = v * 2 + (this.bits[i + j] ?? 0); s += B64[v]; } return s; }
}
class In {
  private bits: number[] = []; private i = 0;
  constructor(s: string) { for (const c of s) { const v = B64.indexOf(c); if (v < 0) throw new Error("not a character"); for (let j = 5; j >= 0; j--) this.bits.push(v >> j & 1); } }
  get(n: number) { if (this.i + n > this.bits.length) throw new Error("ran out"); let v = 0; for (let k = 0; k < n; k++) v = v * 2 + this.bits[this.i++]; return v; }
  num() { const k = this.get(3), v = this.get(WIDE[k]); if (k && v < 2 ** WIDE[k - 1]) throw new Error("not the narrowest"); return v; }
  // nothing after but the zeros that fill the last character
  end() { if (this.bits.length - this.i >= 6 || this.bits.slice(this.i).some(b => b)) throw new Error("something left over"); }
}

// you're free: nothing in hand and nowhere to go
const free = (s: S.Session) => !s.task && !s.path.length;
// how many of each kind of thing there are, in the order `on` numbers them
const counts = (s: S.Session) => { const w = S.theWorld(); return [s.foes.length, w.trees.length, w.herbs.length, w.veins.length, w.spots.length]; };
// the things of one kind, nearest first: those there to be had before those that aren't (a creature
// that's down, a tree that's felled, a place fished out), then by distance from you, then by number
function order(s: S.Session, kind: number): number[] {
  const w = S.theWorld(), U = S.U, at = (x: number, y: number) => (x * U + U / 2 - s.x) ** 2 + (y * U + U / 2 - s.y) ** 2;
  const keys: [number, number][] =
    kind === 0 ? s.foes.map(f => [f.dead ? 1 : 0, (f.x - s.x) ** 2 + (f.y - s.y) ** 2]) :
    kind === 1 ? w.trees.map((t, i) => [s.treeBack[i] > s.tick ? 1 : 0, at(t.x, t.y)]) :
    kind === 2 ? w.herbs.map((t, i) => [s.herbBack[i] > s.tick ? 1 : 0, at(t.x, t.y)]) :
    kind === 3 ? w.veins.map((t, i) => [s.veinBack[i] > s.tick ? 1 : 0, at(t.x, t.y)]) :
    w.spots.map((t, i) => [s.spotBack[i] > s.tick ? 1 : 0, at(t.x, t.y)]);
  return keys.map((_, i) => i).sort((a, b) => keys[a][0] - keys[b][0] || keys[a][1] - keys[b][1] || a - b);
}
const tile = (v: number) => Math.floor(v / S.U);

// One input, written against the game as it stands (before the tick it's played in). `prev`: the tick
// of the input before (0: none yet). `freeAt`: the first tick after that at which you were free (-1: none)
function put(o: Out, s: S.Session, e: S.Ev, prev: number, freeAt: number) {
  let kind = -1, at = 0;
  if (e.k === "on") {
    let id = e.id; if (!Number.isInteger(id) || id < 0) throw new Error("no such thing");
    for (const n of counts(s)) { kind++; if (id < n) break; id -= n; if (kind === 4) throw new Error("no such thing"); }
    at = id; o.put(kind, 3);
  } else if (e.k === "to") o.put(5, 3);
  else if (e.k === "save") o.put(6, 3);
  else { o.put(7, 3); o.put(OTHER.indexOf(e.k), 2); }
  const d = e.t - (freeAt >= 0 ? freeAt : prev);
  o.put(freeAt >= 0 ? 1 : 0, 1);
  if (d < 32) { o.put(0, 1); o.put(d, 5); } else if (d < 160) { o.put(2, 2); o.put(d - 32, 7); } else if (d < 1184) { o.put(6, 3); o.put(d - 160, 10); } else { o.put(7, 3); o.num(d - 1184); }
  if (e.k === "on") {
    const r = order(s, kind).indexOf(at);
    if (r === 0) o.put(0, 1); else if (r < 5) { o.put(2, 2); o.put(r - 1, 2); } else if (r < 21) { o.put(6, 3); o.put(r - 5, 4); } else { o.put(7, 3); o.num(r - 21); }
  } else if (e.k === "to") {
    const dx = e.x - tile(s.x), dy = e.y - tile(s.y);
    if (dx >= -NEAR && dx < NEAR && dy >= -NEAR && dy < NEAR) { o.put(1, 1); o.put(dx + NEAR, 5); o.put(dy + NEAR, 5); } else { o.put(0, 1); o.put(e.x, 7); o.put(e.y, 7); }
  } else if (e.k === "make") { if (e.what > 4) throw new Error("no such thing to make"); o.put(e.what, 3); }
  else if (e.k === "give") { if (e.what > 4) throw new Error("no such thing to give"); o.put(e.what, 3); o.num(e.n); }
  else if (e.k === "dir") { if (e.d > 8) throw new Error("no such direction"); o.put(e.d, 4); }
}

// A stretch's inputs, written. The stretch is played through as it's written (from `you`, with those
// dice, that season and those rules), since each input is written against the game at its moment.
// null: these inputs can't be written this way (the first way always can)
export function write(you: S.Player, seed: string, winter: number, rules: number, evs: S.Ev[]): string | null {
  try {
    const s = S.start(you, seed, winter, rules), o = new Out();
    let i = 0, prev = 0, freeAt = -1;
    for (let k = 0; k < evs.length; k++) if (!Number.isInteger(evs[k].t) || evs[k].t < (k ? evs[k - 1].t : 0)) return null;
    o.num(evs.length);
    while (i < evs.length) {
      if (freeAt < 0 && s.tick > prev && free(s)) freeAt = s.tick;
      const now: S.Ev[] = [];
      while (i < evs.length && evs[i].t === s.tick) { const e = evs[i++]; put(o, s, e, prev, freeAt); now.push(e); prev = e.t; freeAt = -1; }
      S.step(s, now); s.fx.length = 0;
    }
    return o.text();
  } catch { return null; }
}

// Inputs written that way, read back: which can only be done by playing them, so this does both, and
// hands back the game as it ends (one tick after the last input, as playing a list of inputs does) and
// the inputs as a list. `limit`: the most ticks it may run to. null: it doesn't read (or runs past that)
export function read(you: S.Player, seed: string, winter: number, rules: number, text: string, limit = 50_000_000): { s: S.Session; evs: S.Ev[] } | null {
  try {
    const r = new In(text), n = r.num(), s = S.start(you, seed, winter, rules), evs: S.Ev[] = [];
    let now: S.Ev[] = [], prev = 0;   // `now`: inputs read for the tick the game stands at, still to be played
    const step = () => { if (s.tick >= limit) throw new Error("too long"); S.step(s, now); now = []; s.fx.length = 0; };
    for (let i = 0; i < n; i++) {
      const kind = r.get(3), other = kind === 7 ? OTHER[r.get(2)] : null;
      const fromFree = r.get(1), d = r.get(1) === 0 ? r.get(5) : r.get(1) === 0 ? 32 + r.get(7) : r.get(1) === 0 ? 160 + r.get(10) : 1184 + r.num();
      if (fromFree) {
        // on to the first tick after the input before at which you're free, and so many ticks past it
        do step(); while (!free(s));
        for (const t = s.tick + d; s.tick < t;) step();
      } else {
        // so many ticks after the input before; and in none of them were you free, or it would have been counted from there
        for (const t = prev + d; s.tick < t;) { step(); if (free(s)) throw new Error("counted from the wrong place"); }
      }
      const t = s.tick; let e: S.Ev;
      if (kind < 5) {
        const b = r.get(1) === 0 ? 0 : r.get(1) === 0 ? 1 + r.get(2) : r.get(1) === 0 ? 5 + r.get(4) : 21 + r.num();
        const list = order(s, kind); if (b >= list.length) throw new Error("no such thing");
        e = { t, k: "on", id: counts(s).slice(0, kind).reduce((a, x) => a + x, 0) + list[b] };
      } else if (kind === 5) {
        let x: number, y: number;
        if (r.get(1)) { x = tile(s.x) + r.get(5) - NEAR; y = tile(s.y) + r.get(5) - NEAR; if (x < 0 || y < 0) throw new Error("no such tile"); }
        else { x = r.get(7); y = r.get(7); const dx = x - tile(s.x), dy = y - tile(s.y); if (dx >= -NEAR && dx < NEAR && dy >= -NEAR && dy < NEAR) throw new Error("nearer than that"); }
        e = { t, k: "to", x, y };
      } else if (kind === 6) e = { t, k: "save" };
      else if (other === "make") { const what = r.get(3); if (what > 4) throw new Error("no such thing to make"); e = { t, k: "make", what }; }
      else if (other === "give") { const what = r.get(3); if (what > 4) throw new Error("no such thing to give"); e = { t, k: "give", what, n: r.num() }; }
      else if (other === "act") e = { t, k: "act" };
      else { const dir = r.get(4); if (dir > 8) throw new Error("no such direction"); e = { t, k: "dir", d: dir }; }
      evs.push(e); now.push(e); prev = t;
    }
    r.end();
    if (n) step();
    return { s, evs };
  } catch { return null; }
}

// the same list of inputs?
export const same = (a: S.Ev[], b: S.Ev[]) => a.length === b.length && a.every((x, i) => { const y = b[i] as any, z = x as any; return x.t === y.t && x.k === y.k && z.id === y.id && z.x === y.x && z.y === y.y && z.what === y.what && z.n === y.n && z.d === y.d; });

// Written, and then read back before it's trusted: only inputs that come back exactly as they went in,
// and end where the game did (`ends`: the traveller as the save will say they are), are written this
// way. Anything else is written the first way, which has no such moving parts
export function writeChecked(you: S.Player, seed: string, winter: number, rules: number, evs: S.Ev[], ends: string): string | null {
  const text = write(you, seed, winter, rules, evs); if (text === null) return null;
  const back = read(you, seed, winter, rules, text, evs.length ? evs[evs.length - 1].t + 1 : 0);
  return back && same(back.evs, evs) && S.packPlayer(back.s.you) === ends ? text : null;
}

// the traveller, as bits (the same numbers as packPlayer writes, and read back through unpackPlayer)
export function packDense(p: S.Player): string | null {
  try { const v = S.packPlayer(p).split(".").map(x => parseInt(x, 36)), o = new Out(); o.put(v.length - 24, 2); for (const n of v) o.num(n); return o.text(); } catch { return null; }
}
export function unpackDense(text: string): S.Player | null {
  try { const r = new In(text), n = 24 + r.get(2), v: number[] = []; for (let i = 0; i < n; i++) v.push(r.num()); r.end(); return S.unpackPlayer(v.map(x => x.toString(36)).join(".")); } catch { return null; }
}
