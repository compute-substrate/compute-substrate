// 512: reading code, on the page's side. Nothing here decides what a program does (that's the machine's
// say, and the machine has its own reader). This only finds the names in a cartridge's text, so the
// page can show where each of them leads, and lays the cartridges out by what stands on what.

// ---- the pieces of a cartridge's text: every character is in exactly one, in order ----
export type Piece = { k: "gap" | "note" | "num" | "str" | "id" | "op"; s: string };
const WORDS = new Set(["if", "else", "while", "for", "return", "break", "continue"]);
const OPS = ["==", "!=", "<=", ">=", "&&", "||", "<<", ">>", "+=", "-=", "*=", "/=", "%=", "++", "--"];
export function pieces(src: string): Piece[] {
  const out: Piece[] = []; let i = 0;
  const put = (k: Piece["k"], n: number) => { out.push({ k, s: src.slice(i, i + n) }); i += n; };
  while (i < src.length) {
    const c = src[i], rest = src.slice(i);
    let m: RegExpExecArray | null;
    if ((m = /^\s+/.exec(rest))) put("gap", m[0].length);
    else if (c === "/" && src[i + 1] === "/") put("note", (/^[^\n]*/.exec(rest) as RegExpExecArray)[0].length);
    else if ((m = /^(0x[0-9a-fA-F]+|[0-9]*\.?[0-9]+(e-?[0-9]+)?)/.exec(rest))) put("num", m[0].length);
    else if ((m = /^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*/.exec(rest))) put("id", m[0].length);
    else if (c === '"' || c === "'") { let j = i + 1; while (j < src.length && src[j] !== c && src[j] !== "\n") j++; put("str", Math.min(src.length, j + (src[j] === c ? 1 : 0)) - i); }
    else put("op", OPS.find(o => src.startsWith(o, i))?.length ?? 1);
  }
  return out;
}

// ---- what each name is ----
// `built`: what a cartridge's own `use` and `see` lines bring in, as the machine resolved them.
export type Built = { alias: string; id: string; see: boolean };
// word: the language's own. machine: one of the machine's functions. local: a function's own parameter.
// own: this cartridge's function or variable (`def`: where it's made). door: it belongs to another
// cartridge (`name`: which of its names; none for the line that brings the cartridge in).
export type Mark = { w: "word" } | { w: "machine" } | { w: "local" } | { w: "own"; name: string; def: boolean } | { w: "door"; cart: string; name: string | null };
// `held`: the variables a shared program keeps for everyone (the ones its top-level code, m() or b() touch;
// what only f() touches is for drawing, and is never part of what the program has become)
export type Outline = { pieces: Piece[]; marks: (Mark | null)[]; fns: { name: string; args: string[] }[]; vars: string[]; held: string[] };

export function outline(code: string, built: Built[], builtOf: (id: string) => Built[] | null): Outline {
  const ps = pieces(code), marks: (Mark | null)[] = ps.map(() => null);
  const at: number[] = []; ps.forEach((p, i) => { if (p.k !== "gap" && p.k !== "note") at.push(i); });   // the pieces that count
  const T = (n: number) => ps[at[n]], is = (n: number, s: string) => n < at.length && T(n).k === "op" && T(n).s === s;
  const plain = (n: number) => n < at.length && T(n).k === "id" && !T(n).s.includes(".") && !WORDS.has(T(n).s);
  // the functions: name(a,b){ at the top level
  const fns: { name: string; args: string[]; from: number; to: number; at: number }[] = [];
  for (let n = 0, depth = 0; n < at.length; n++) {
    if (is(n, "{")) depth++; else if (is(n, "}")) depth = Math.max(0, depth - 1);
    if (depth || !plain(n) || !is(n + 1, "(")) continue;
    let j = n + 2, deep = 1; const args: string[] = [];
    for (; j < at.length && deep; j++) { if (is(j, "(")) deep++; else if (is(j, ")")) deep--; else if (deep === 1 && plain(j)) args.push(T(j).s); }
    if (!is(j, "{")) continue;
    let k = j + 1, d = 1; for (; k < at.length && d; k++) { if (is(k, "{")) d++; else if (is(k, "}")) d--; }
    fns.push({ name: T(n).s, args, from: n, to: k, at: n }); n = k - 1;
  }
  const fnNames = new Set(fns.map(f => f.name)), vars: string[] = [], seen = new Set<string>(), kept = new Set<string>();
  // a dotted name: through the cartridges this one is built from, to the one the last part belongs to
  const through = (parts: string[], call: boolean): Mark | null => {
    let cur: Built[] | null = built, hit: Built | null = null;
    for (const a of parts.slice(0, -1)) { hit = cur?.find(b => b.alias === a) ?? null; if (!hit) return null; cur = builtOf(hit.id); }
    if (!hit) return null;
    const name = parts[parts.length - 1];
    return { w: "door", cart: hit.id, name: hit.see && call && name === "send" ? "m" : name };      // (g.send(…) is a message for its m())
  };
  for (let n = 0; n < at.length; n++) {
    const p = T(n); if (p.k !== "id") continue;
    const inFn = fns.find(f => n >= f.from && n < f.to);
    if (WORDS.has(p.s)) { marks[at[n]] = { w: "word" }; continue; }
    // use d="…" and see d="…": the line that brings another cartridge in
    if ((p.s === "use" || p.s === "see") && !inFn && plain(n + 1) && is(n + 2, "=") && n + 3 < at.length && T(n + 3).k === "str") {
      const b = built.find(b => b.alias === T(n + 1).s);
      marks[at[n]] = { w: "word" };
      if (b) marks[at[n + 1]] = marks[at[n + 3]] = { w: "door", cart: b.id, name: null };
      n += 3; continue;
    }
    if (p.s.includes(".")) { marks[at[n]] = through(p.s.split("."), is(n + 1, "(")); continue; }
    if (inFn && n !== inFn.at && inFn.args.includes(p.s)) { marks[at[n]] = { w: "local" }; continue; }
    if (is(n + 1, "(")) { marks[at[n]] = fnNames.has(p.s) ? { w: "own", name: p.s, def: !!inFn && n === inFn.at } : { w: "machine" }; continue; }
    marks[at[n]] = { w: "own", name: p.s, def: !seen.has(p.s) };
    if (!seen.has(p.s)) { seen.add(p.s); if (!fnNames.has(p.s)) vars.push(p.s); }
    if (!inFn || inFn.name === "m" || inFn.name === "b") kept.add(p.s);
  }
  return { pieces: ps, marks, fns: fns.map(f => ({ name: f.name, args: f.args })), vars, held: vars.filter(v => kept.has(v)) };
}
// how many times a cartridge's text means a given name of a given cartridge (`self`: the cartridge being read)
export function uses(o: Outline, self: string, cart: string, name: string) {
  let n = 0;
  for (const m of o.marks) if (m && ((m.w === "door" && m.cart === cart && m.name === name) || (m.w === "own" && self === cart && m.name === name && !m.def))) n++;
  return n;
}

// ---- laying the cartridges out: a family is every cartridge joined to another, by any line ----
// A line runs from the older (a) to the one that stands on it (b): built from it, seeing it, or made from a copy of it.
export type Link = { a: string; b: string; k: "use" | "see" | "from" };
export type Family = { cols: number; rows: number; at: Map<string, { col: number; row: number }>; links: Link[] };
export function families(nodes: { id: string; age: number }[], links: Link[]): { families: Family[]; alone: string[] } {
  const sorted = [...nodes].sort((x, y) => x.age - y.age || (x.id < y.id ? -1 : 1)), order = new Map(sorted.map((n, i) => [n.id, i]));
  // one line a pair, only between two that are here, and only ever from the older to the newer
  const rank = { use: 0, see: 1, from: 2 }, pair = new Map<string, Link>();
  for (const l of links) {
    const a = order.get(l.a), b = order.get(l.b); if (a === undefined || b === undefined || a >= b) continue;
    const k = l.a + ">" + l.b, had = pair.get(k); if (!had || rank[l.k] < rank[had.k]) pair.set(k, l);
  }
  const kept = [...pair.values()], root = new Map<string, string>();
  const find = (x: string): string => { let r = x; while (root.get(r) !== undefined && root.get(r) !== r) r = root.get(r)!; root.set(x, r); return r; };
  for (const l of kept) { const a = find(l.a), b = find(l.b); root.set(a, a); root.set(b, b); if (a !== b) root.set(a, b); }
  const ins = new Map<string, string[]>(), outs = new Map<string, string[]>();
  for (const l of kept) { (ins.get(l.b) ?? ins.set(l.b, []).get(l.b)!).push(l.a); (outs.get(l.a) ?? outs.set(l.a, []).get(l.a)!).push(l.b); }
  // how far along each one stands: one further than the furthest thing it stands on (oldest first, so those are done)
  const depth = new Map<string, number>();
  for (const n of sorted) depth.set(n.id, Math.max(0, ...(ins.get(n.id) ?? []).map(a => depth.get(a)! + 1)));
  const groups = new Map<string, string[]>(), alone: string[] = [];
  for (const n of sorted) { if (!ins.has(n.id) && !outs.has(n.id)) { alone.push(n.id); continue; } const r = find(n.id); (groups.get(r) ?? groups.set(r, []).get(r)!).push(n.id); }
  const out: (Family & { newest: number })[] = [];
  for (const ids of groups.values()) {
    const cols: string[][] = []; for (const id of ids) (cols[depth.get(id)!] ??= []).push(id);
    const rows = Math.max(...cols.map(c => c.length)), pos = new Map<string, number>();
    const place = () => cols.forEach(c => c.forEach((id, i) => pos.set(id, i + (rows - c.length) / 2)));
    const mean = (id: string, of: Map<string, string[]>) => { const l = of.get(id); return l?.length ? l.reduce((s, x) => s + pos.get(x)!, 0) / l.length : pos.get(id)!; };
    const sort = (c: string[], of: Map<string, string[]>) => { const key = new Map(c.map(id => [id, mean(id, of)])); c.sort((x, y) => key.get(x)! - key.get(y)! || order.get(x)! - order.get(y)!); };
    place();
    // each column in the order of what it's joined to, there and back, so the lines cross as little as they can
    for (let turn = 0; turn < 3; turn++) {
      for (let c = 1; c < cols.length; c++) { sort(cols[c], ins); place(); }
      for (let c = cols.length - 2; c >= 0; c--) { sort(cols[c], outs); place(); }
    }
    const at = new Map<string, { col: number; row: number }>(); cols.forEach((c, x) => c.forEach(id => at.set(id, { col: x, row: pos.get(id)! })));
    const mine = new Set(ids);
    out.push({ cols: cols.length, rows, at, links: kept.filter(l => mine.has(l.a)), newest: Math.max(...ids.map(id => order.get(id)!)) });
  }
  out.sort((x, y) => y.at.size - x.at.size || y.newest - x.newest);
  return { families: out.map(({ newest, ...f }) => f), alone: alone.reverse() };
}
