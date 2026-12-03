// Shared programs. A cartridge with m() or b() is one program that everybody runs, and its variables
// come out the same on every machine, because all of them are worked out from the same things in the
// same order:
//
//   - its top-level code runs once, in the block its record landed in
//   - then, for every block after that, in order:
//       m(a, b, …) once for each message sent to it in that block (in the order of their record ids),
//       with the message's values as a, b, …; then b() once
//
// Nothing else reaches it: no buttons, no clock but the block's number, and dice that are set again
// before each call from things every machine has (the cartridge, the block, and for a message its
// record). Each call gets so many steps; one that runs out stops where it is, on every machine alike.
// The network stores the code and the messages. It never runs anything: whoever is looking does.
//
// What you see is a second copy of the same cartridge, running f() thirty times a second, into which
// the world's variables are copied whenever the world moves on. Whatever f() does to them is gone at
// the next block, and never leaves this machine; the only way to change the world is send().
//
// A program can also see other shared programs as they stand: further down, how they're worked out together.
import { boot, type Machine } from "./machine.ts";
import type { Val, Resolve } from "./lang.ts";
import type { Msg } from "./records.ts";
import { sha256hex as digest } from "./sha256.ts";

// These numbers, like the machine's dice and its maths, are part of what every shared program means:
// change one, and programs already on the network come out differently. They stay as they are.
export const STEPS_MSG = 200_000, STEPS_BLOCK = 60_000;
export const WORLD_HOLD = 60_000;           // the most a world may hold on to (array slots, and letters by the fourth)
export type { Msg };

// ---- values, put away and brought back: arrays that were one array still are ----
// a number or a string is itself; [i] is the i-th array of the table; [-1] [-2] [-3] are nan, inf, -inf.
// `ro`: the arrays that can be read but not changed (what was seen of another program stays so)
export type Frozen = { g: unknown[]; t: unknown[][]; ro?: number[] };
export function freeze(vals: Val[]): Frozen {
  const ids = new Map<Val[], number>(), list: Val[][] = [], t: unknown[][] = [], ro: number[] = [];
  const enc = (v: Val): unknown => {
    if (typeof v === "string") return v;
    if (typeof v === "number") return Number.isFinite(v) ? (v === 0 ? 0 : v) : [Number.isNaN(v) ? -1 : v > 0 ? -2 : -3];
    let i = ids.get(v); if (i === undefined) { i = list.length; ids.set(v, i); list.push(v); }
    return [i];
  };
  const g = vals.map(enc);
  for (let k = 0; k < list.length; k++) { t.push(list[k].map(enc)); if (Object.isFrozen(list[k])) ro.push(k); }     // (list grows as arrays turn up inside arrays)
  return ro.length ? { g, t, ro } : { g, t };
}
// `lock`: every array comes back read-only (a copy of another program's variables)
export function thaw(f: Frozen, lock = false): Val[] {
  const arrs: Val[][] = f.t.map(() => []);
  const dec = (v: unknown): Val => {
    if (typeof v === "string" || typeof v === "number") return v;
    const i = Number((v as number[])[0]);
    return i >= 0 ? arrs[i] ?? 0 : i === -1 ? NaN : i === -2 ? Infinity : -Infinity;
  };
  f.t.forEach((items, i) => { for (const x of items) arrs[i].push(dec(x)); });
  if (lock) arrs.forEach(a => Object.freeze(a)); else for (const i of f.ro ?? []) if (arrs[i]) Object.freeze(arrs[i]);
  return f.g.map(dec);
}
function weight(vals: Val[]) {
  const seen = new Set<Val[]>(), stack: Val[] = [...vals]; let n = 0;
  while (stack.length) {
    const v = stack.pop()!;
    if (typeof v === "string") { n += v.length >> 2; continue; }
    if (!Array.isArray(v) || seen.has(v)) continue;
    seen.add(v); n += v.length + 1; if (n > WORLD_HOLD) return n;
    for (const x of v) if (typeof x !== "number") stack.push(x);
  }
  return n;
}

// someone, as a number a cartridge can keep and compare: the first 52 bits of their address
export function whoNum(by: string) {
  const h = by.toLowerCase().replace(/^0x/, "");
  if (/^[0-9a-f]{13,}$/.test(h)) return parseInt(h.slice(0, 13), 16);
  let n = 0; for (let i = 0; i < by.length; i++) n = (n * 131 + by.charCodeAt(i)) % 9007199254740881;
  return n;
}
// is this cartridge a shared program? (null: it doesn't run at all)
const kinds = new Map<string, boolean | null>();
export function isShared(code: string, use?: Resolve, from?: unknown): boolean | null {
  if (use) { try { return boot(code, "check", { world: true, use, from }).shared; } catch { return null; } }
  let k = kinds.get(code);
  if (k === undefined) { try { k = boot(code, "check", { world: true }).shared; } catch { k = null; } if (kinds.size > 400) kinds.clear(); kinds.set(code, k); }
  return k;
}

// what's kept between visits, so nothing needs working out from the beginning again: where every
// program involved had got to
export type Kept = { v: 2; code: string; at: number; nodes: { id: string; on: boolean; count: number; log: string; state: Frozen; dead: string | null }[] };
const keyOf = (m: Msg) => `${m.height}|${m.id}|${m.time}|${m.by}`;
// the messages to work from: one program's, or each one's by its cartridge's id
export type Msgs = Msg[] | ((id: string) => Msg[]);

// One program in the working-out: its machine (compiled at once, powered on in its own block), the
// messages run so far, and what it sees of others. `own`: where its own variables sit, which is
// everything but what it sees. `seen`/`map`: for each program it sees, where that one's variables go here.
type Edge = { dep: Node; seen: number; map: [from: number, to: number][] };
type Node = { id: string; by: string; birth: number; seed: string; w: Machine; on: boolean; applied: string[]; dead: string | null; fault: string | null; faults: number; version: number;
  hasM: boolean; hasB: boolean; own: number[]; ownNames: string[]; edges: Edge[] };
const ownOf = (m: Machine) => m.names.map((_, i) => i).filter(i => !m.sees.some(x => m.names[i].startsWith(x.prefix)));

// PROGRAMS THAT SEE EACH OTHER. A program can see another as it stands (lang.ts: see g="…"), so its
// state depends on that one's messages too. They're worked out together, a block at a time:
//
//   - in each block, a program first sees every program it looks at as that one stood AT THE END OF THE
//     BLOCK BEFORE; then its messages run, then its b()
//   - a program is powered on in its own block, seeing the others as they stood at the end of the block before
//   - what it sees is a copy it can read and not change, and it isn't part of the program's own state
//     (its seal, and what's kept of it, are its own variables only)
//
// A program can only see ones older than itself, so nothing goes round in a circle, and what a block
// does never depends on the order the programs are taken in.
export type World = ReturnType<typeof openWorld>;
// `birth`: the block the cartridge's record landed in. `by`: who published it (who() says so at power-on).
// `use`: what answers its `use` and `see` lines. `apart`: it isn't on the network: it's tried out here on
// a clock of its own, seeing the programs that are as they stand. `viewer`: it has no m() or b(): there's
// nothing of its own to work out, only what it sees.
export function openWorld(c: { code: string; id: string; by: string; birth: number; use?: Resolve; apart?: boolean; viewer?: boolean }) {
  const nodes = new Map<string, Node>();
  let lock: Node[] = [], top = null as Node | null, H = 0, first = 0, anyB = false, mark = "", stopped = 0, built = 0;       // (built: how many times it has been built afresh, so what's drawn from it knows when its links are stale)
  const of = (m: Msgs, id: string): Msg[] => typeof m === "function" ? m(id) : id === c.id ? m : [];
  const edgesOf = (m: Machine): Edge[] => m.sees.map(x => { const dep = make({ code: x.code, id: String(x.key), by: x.by, birth: x.at }); return { dep, seen: -1, map: dep.ownNames.map((n, i) => [i, m.names.indexOf(x.prefix + n)] as [number, number]).filter(e => e[1] >= 0) }; });
  function make(n: { code: string; id: string; by: string; birth: number }): Node {
    const had = nodes.get(n.id); if (had) return had;
    const w = boot(n.code, `world|${n.id}`, { world: true, at: { blk: n.birth, who: whoNum(n.by), t: 0 }, use: c.use, from: n.id, hold: true });
    const own = ownOf(w), node: Node = { id: n.id, by: n.by, birth: n.birth, seed: `world|${n.id}`, w, on: false, applied: [], dead: null, fault: null, faults: 0, version: 0, hasM: w.has("m"), hasB: w.has("b"), own, ownNames: own.map(i => w.names[i]), edges: [] };
    nodes.set(n.id, node); node.edges = edgesOf(w);
    return node;
  }
  // put what a machine sees of other programs in place, as they stand now (only what has changed since last time)
  function sync(m: Machine, edges: Edge[]) {
    for (const e of edges) {
      if (!e.dep.on || e.seen === e.dep.version) continue;
      const vals = thaw(freeze(e.map.map(([i]) => e.dep.w.g[e.dep.own[i]])), true);
      e.map.forEach(([, to], k) => { m.g[to] = vals[k]; }); e.seen = e.dep.version;
    }
  }
  const held = (n: Node) => weight(n.own.map(i => n.w.g[i]));
  function power(n: Node) {
    sync(n.w, n.edges); n.w.start(); n.w.at.who = 0; n.on = true; n.version++;
    n.dead = n.w.fault ?? (held(n) > WORLD_HOLD ? "is too big to be a shared program" : null);
  }
  function build() {
    nodes.clear(); top = null; stopped = 0; built++;
    if (c.viewer) { const v = boot(c.code, "see", { use: c.use, from: c.id, hold: true }); for (const x of v.sees) make({ code: x.code, id: String(x.key), by: x.by, birth: x.at }); }
    else top = make(c);
    // the ones on the network go a block at a time together, youngest first (so what each sees is still a block behind)
    lock = [...nodes.values()].filter(n => !(c.apart && n === top)).sort((a, b) => b.birth - a.birth || (a.id < b.id ? 1 : -1));
    anyB = lock.some(n => n.hasB);
    first = lock.length ? Math.min(...lock.map(n => n.birth)) : c.birth; H = first;
    for (const n of lock) if (n.birth === first) power(n);
    if (top?.dead && !c.apart) stopped = H;
    mark = digest(c.code + "|" + lock.map(n => n.id).join()).slice(0, 16);
  }
  build();
  // What it holds is weighed after every message, after any b() that made an array, and every 64th block:
  // too much, and it stops for good. (When it's weighed depends only on its history, never on where this
  // machine happened to start from, so it stops at the same block for everyone.)
  function ran(n: Node, why: string | null, what: string, always: boolean) {
    if (why) { n.faults++; n.fault = `${what} ${why}`; }
    if ((always || n.w.rtAlloc() > 0 || n.w.at.blk % 64 === 0) && held(n) > WORLD_HOLD) n.dead = `outgrew its memory at block ${n.w.at.blk}`;
  }
  // one program, one block
  function run(n: Node, h: number, ms: Msg[]) {
    if (h < n.birth) return;
    if (h === n.birth) { if (!n.on) power(n); return; }
    const some = n.applied.length < ms.length && ms[n.applied.length].height === h;
    if (n.dead) { while (n.applied.length < ms.length && ms[n.applied.length].height === h) n.applied.push(keyOf(ms[n.applied.length])); return; }
    if (!some && !n.hasB) return;                             // with no b(), nothing happens in a block with no message
    sync(n.w, n.edges);
    n.w.at.blk = h; n.w.at.t = h - n.birth;
    while (n.applied.length < ms.length && ms[n.applied.length].height === h && !n.dead) {
      const m = ms[n.applied.length]; n.applied.push(keyOf(m));
      if (!n.hasM) continue;
      n.w.at.who = whoNum(m.by);
      ran(n, n.w.call("m", m.args, `${n.seed}|${h}|${m.time}|${m.id}`, STEPS_MSG), "m()", true);
    }
    n.w.at.who = 0;
    if (n.hasB && !n.dead) ran(n, n.w.call("b", [], `${n.seed}|${h}`, STEPS_BLOCK), "b()", false);
    n.version++;
  }
  const holdsOne = (n: Node, ms: Msg[], at: number) => {
    if (ms.length < n.applied.length) return false;
    for (let i = 0; i < n.applied.length; i++) if (keyOf(ms[i]) !== n.applied[i]) return false;
    return !(n.applied.length < ms.length && ms[n.applied.length].height <= at);
  };
  // Is what's been worked out still the history? (a message that has moved, or one that has turned up
  // in a block already passed, means it isn't: then it starts over)
  const holds = (m: Msgs) => lock.every(n => holdsOne(n, of(m, n.id), H)) && (!c.apart || !top || holdsOne(top, of(m, c.id), stopped));
  const mine = () => top ? top.w.reach.filter(i => top!.own.includes(i)) : [];
  const views = new WeakMap<Machine, { built: number; own: number[]; edges: Edge[] }>();
  const read = () => {
    if (!top) return { vals: [] as Val[], seal: "" };
    const f = freeze(mine().map(i => top!.w.g[i]));
    return { vals: thaw(f), seal: digest(JSON.stringify(f)) };
  };
  return {
    shared: !!top && (top.hasM || top.hasB), hasM: !!top?.hasM, hasB: !!top?.hasB,
    // the programs it sees, and the blocks they began in: their messages are needed too
    sees: [...nodes.values()].filter(n => n !== top).map(n => ({ id: n.id, birth: n.birth })),
    // how far it has been worked out; where the working-out began (the oldest program involved)
    get height() { return c.apart && top ? stopped || c.birth : top?.dead ? stopped : H; },
    // how far the programs on the network have been worked out, and the block that began at; something that changes whenever anything moves on
    get at() { return H; }, since: () => first,
    get stamp() { let n = 0; for (const x of nodes.values()) n += x.version; return n; },
    get count() { return top?.applied.length ?? 0; }, get dead() { return top?.dead ?? null; }, get fault() { return top?.fault ?? null; }, get faults() { return top?.faults ?? 0; },
    holds, restart: build,
    // Work on toward block `tip` through the messages (every one after each program's own block, in order),
    // until done or until the clock passes `until` (performance.now). True when it's up to date.
    // (`seenTip`: for one tried out apart, the network's newest block, which is how far what it sees goes.)
    advance(m: Msgs, tip: number, until = Infinity, seenTip = tip): boolean {
      if (!holds(m)) build();
      const to = c.apart ? seenTip : tip; let turns = 0;
      while (H < to && !(top && top.dead && !c.apart)) {
        let h = H + 1;
        if (!anyB) {
          let next = to;
          for (const n of lock) { const x = of(m, n.id)[n.applied.length]; if (x && x.height < next) next = x.height; if (!n.on && n.birth > H && n.birth < next) next = n.birth; }
          h = Math.max(h, next);
        }
        for (const n of lock) run(n, h, of(m, n.id));
        H = h; if (top?.dead && !c.apart) stopped = h;
        if ((++turns & 7) === 0 && performance.now() > until) return false;
      }
      if (!c.apart || !top) return true;
      // tried out apart: its own clock, once what it sees has been worked out
      const ms = of(m, c.id); if (!top.on) { power(top); stopped = c.birth; }
      while (stopped < tip && !top.dead) {
        let h = stopped + 1; const next = ms[top.applied.length];
        if (!top.hasB) h = next && next.height <= tip ? next.height : tip;
        run(top, h, ms); stopped = h;
        if ((++turns & 7) === 0 && performance.now() > until) return false;
      }
      return true;
    },
    // its own variables as they stand, and their seal: the same on every machine that has got this far
    read,
    // put it all into the copy you look at: its own variables, and what it sees of others as they stand now
    show(view: Machine) {
      // (built afresh since this copy was last drawn, as when it's taken up from what was kept: its links lead to the old workings, so they're made again)
      let v = views.get(view); if (!v || v.built !== built) { v = { built, own: view.reach.filter(i => !view.sees.some(x => view.names[i].startsWith(x.prefix))), edges: edgesOf(view) }; views.set(view, v); }
      if (top) { const r = read(); v.own.forEach((i, k) => { view.g[i] = r.vals[k] ?? 0; }); }
      sync(view, v.edges);
      view.at.blk = c.apart ? stopped || c.birth : H;
    },
    // (by name, for tests and for looking inside)
    vars() { const out: Record<string, Val> = {}; if (top) for (const i of mine()) out[top.w.names[i]] = top.w.g[i]; return out; },
    keep(): Kept { return { v: 2, code: mark, at: H, nodes: lock.map(n => ({ id: n.id, on: n.on, count: n.applied.length, log: digest(n.applied.join("\n")), state: freeze(n.own.map(i => n.w.g[i])), dead: n.dead })) }; },
    // take up from what was kept, if it's a true beginning of this history
    resume(k: Kept | null | undefined, m: Msgs): boolean {
      if (!k || k.v !== 2 || k.code !== mark || c.apart || k.nodes.length !== lock.length || k.at < first) return false;
      const keys = new Map<string, string[]>();
      for (const kn of k.nodes) {
        const n = nodes.get(kn.id), ms = of(m, kn.id); if (!n || kn.count > ms.length) return false;
        const ks = ms.slice(0, kn.count).map(keyOf);
        if (digest(ks.join("\n")) !== kn.log || (kn.count < ms.length && ms[kn.count].height <= k.at) || kn.on !== (n.birth <= k.at)) return false;
        keys.set(kn.id, ks);
      }
      build();
      for (const kn of k.nodes) {
        const n = nodes.get(kn.id)!; if (!kn.on) continue;
        const vals = thaw(kn.state); if (vals.length !== n.own.length) { build(); return false; }
        n.w.adopt(); n.own.forEach((i, j) => { n.w.g[i] = vals[j]; });
        n.on = true; n.applied = keys.get(kn.id)!; n.dead = kn.dead; n.version = 1; n.w.at.blk = k.at; n.w.at.t = k.at - n.birth; n.w.at.who = 0;
      }
      H = k.at; if (top?.dead) stopped = k.at;
      return true;
    },
  };
}
