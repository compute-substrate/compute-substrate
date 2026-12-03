// The 512 language: small enough that a game fits in one record, safe enough to run anyone's code,
// and exact enough that every browser gets the same answer.
//
//   x=64 y=64                      // top-level code runs once, at power-on
//   f(){                           // f() runs 30 times a second, if it's there
//     cls(1)
//     if(btn(0))x-=2
//     circ(x,y,4,10)
//   }
//
// - Statements: assignment (= += -= *= /= %=, ++ --), if/else, while, for(;;), break, continue,
//   return, { blocks }, and function definitions: name(a,b){ ... }. Semicolons are optional.
// - Values: numbers, strings (for text), and arrays [1,2,3]; a[i] reads (0 past the end), a[len(a)]=v adds.
// - Every variable is global, except a function's parameters. Extra parameters you don't pass start
//   at 0, so f(a,i,j) gives f its own i and j.
// - It never touches the page: no objects, no properties, no strings as code. Only the machine's own
//   functions can be called. Every loop turn and call counts against a budget, so code that never
//   ends is stopped, at the same step in every browser.
//
// - A cartridge with m() or b() is a shared program (world.ts): m(a,b) runs for every message anyone
//   sends it, b() once for every block, in the same order on every machine.
//
// - A cartridge can be built from others:
//
//       use d="3fa91c20b7e4"         // an older cartridge, by the start of its id
//       f(){cls(1) d.big(n,10,40,7)} // everything in it is reached as d.name
//
//   The used cartridge's code is brought in whole, with its own variables and functions kept apart
//   under that name: its top-level code runs first, at power-on, and d.x and d.fn() reach what it
//   has. It can use others in turn. What "3fa9…" means never changes (records.ts says which cartridge
//   it is), and a record can't be altered, so nothing a cartridge is built from can shift under it.
//
// - A cartridge can see another shared program as it stands for everyone:
//
//       see g="81c0de55aa07"         // the garden, say
//       f(){cls(0)for(i=0;i<1024;i++)if(g.a[i])pset(i%32,flr(i/32),g.a[i])
//       if(btnp(4))g.send(5,5)}      // ...and ask to send it a message
//
//   g.name is then that program's own variable, as it stood at the end of the last block, and g.fn()
//   runs its function over what it holds. It can be read, not changed: only messages change a shared
//   program. world.ts says how the programs that see each other are worked out together.
//
// This file turns source into closures (no eval); machine.ts gives it a screen and buttons.

export type Val = number | string | Val[];
export class Fault extends Error { line: number; constructor(msg: string, line = 0) { super(line ? `line ${line}: ${msg}` : msg); this.line = line; } }

// ---- tokens ----
type Tok = { t: "num" | "str" | "id" | "op" | "eof"; v: string; n?: number; line: number; nl: boolean };
const OPS = ["==", "!=", "<=", ">=", "&&", "||", "<<", ">>", "+=", "-=", "*=", "/=", "%=", "++", "--", "+", "-", "*", "/", "%", "<", ">", "=", "!", "~", "&", "|", "^", "?", ":", "(", ")", "[", "]", "{", "}", ",", ";"];
function lex(src: string): Tok[] {
  const out: Tok[] = []; let i = 0, line = 1, nl = true;
  while (i < src.length) {
    const c = src[i];
    if (c === "\n") { line++; nl = true; i++; continue; }
    if (c === " " || c === "\t" || c === "\r") { i++; continue; }
    if (c === "/" && src[i + 1] === "/") { while (i < src.length && src[i] !== "\n") i++; continue; }
    if (/[0-9.]/.test(c) && (c !== "." || /[0-9]/.test(src[i + 1] ?? ""))) {
      const m = /^(0x[0-9a-fA-F]+|[0-9]*\.?[0-9]+(e-?[0-9]+)?)/.exec(src.slice(i))!;
      out.push({ t: "num", v: m[0], n: Number(m[0]), line, nl }); i += m[0].length; nl = false; continue;
    }
    if (/[A-Za-z_]/.test(c)) {
      const m = /^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*/.exec(src.slice(i))!;      // (d.name: something in a cartridge this one uses)
      out.push({ t: "id", v: m[0], line, nl }); i += m[0].length; nl = false; continue;
    }
    if (c === '"' || c === "'") {
      let j = i + 1, s = "";
      while (j < src.length && src[j] !== c) { if (src[j] === "\n") throw new Fault("a string runs past the end of its line", line); s += src[j++]; }
      if (j >= src.length) throw new Fault("a string is never closed", line);
      out.push({ t: "str", v: s, line, nl }); i = j + 1; nl = false; continue;
    }
    const op = OPS.find(o => src.startsWith(o, i));
    if (!op) throw new Fault(`unexpected "${c}"`, line);
    out.push({ t: "op", v: op, line, nl }); i += op.length; nl = false;
  }
  out.push({ t: "eof", v: "", line, nl: true });
  return out;
}

// ---- syntax ----
type Ex =
  | { k: "num"; v: number } | { k: "str"; v: string } | { k: "var"; name: string; line: number }
  | { k: "arr"; items: Ex[] } | { k: "idx"; a: Ex; i: Ex; line: number } | { k: "call"; name: string; args: Ex[]; line: number }
  | { k: "un"; op: string; a: Ex } | { k: "bin"; op: string; a: Ex; b: Ex } | { k: "cond"; c: Ex; a: Ex; b: Ex };
type St =
  | { k: "expr"; e: Ex } | { k: "set"; target: Ex; op: string; e: Ex; line: number } | { k: "block"; body: St[] }
  | { k: "if"; c: Ex; a: St; b?: St } | { k: "while"; c: Ex; body: St } | { k: "for"; init?: St; c?: Ex; step?: St; body: St }
  | { k: "ret"; e?: Ex } | { k: "brk" } | { k: "cont" } | { k: "nop" };
type Fn = { name: string; params: string[]; body: St[]; line: number };
type Use = { alias: string; ref: string; line: number; see: boolean };
export const KEYWORDS = new Set(["if", "else", "while", "for", "return", "break", "continue"]);
// building on other cartridges: how deep it may go, and how many may be brought in, in all
// How much one program can stand on: 256 others brought in as code (16 deep), and 32 seen as they stand.
// A program brought in more than once, by whatever road, is brought in once: there is one copy of it, and
// everything that uses it shares that copy. So the count is of different programs, and a helper that a
// hundred others stand on costs whoever stands on those hundred one. (Seeing is counted apart because it
// costs far more: a program that's seen has to be worked out from every message it was ever sent.)
export const USE_DEPTH = 16, USE_MOST = 256, SEE_MOST = 32;
// what `use x="…"` is answered with: the cartridge's code, and something to say which it is
// (handed back as `from` when that cartridge's own uses are looked up)
// (`by`, `at`: who published it and the block it landed in, which a program that sees it needs to work it out)
export type Used = { code: string; key: unknown; title: string; by?: string; at?: number };
export type Resolve = (ref: string, from: unknown) => Used | null;

function parse(src: string) {
  const T = lex(src); let p = 0;
  const peek = (o = 0) => T[Math.min(T.length - 1, p + o)];
  const is = (v: string, o = 0) => { const t = peek(o); return (t.t === "op" || t.t === "id") && t.v === v; };
  const eat = (v: string) => { if (!is(v)) throw new Fault(`expected "${v}" but found ${peek().t === "eof" ? "the end" : `"${peek().v}"`}`, peek().line); return T[p++]; };
  const fns: Fn[] = [], top: St[] = [], uses: Use[] = [];

  const LEVELS = [["||"], ["&&"], ["|"], ["^"], ["&"], ["==", "!="], ["<", "<=", ">", ">="], ["<<", ">>"], ["+", "-"], ["*", "/", "%"]];
  function expr(): Ex {
    const c = bin(0);
    if (is("?")) { p++; const a = expr(); eat(":"); const b = expr(); return { k: "cond", c, a, b }; }
    return c;
  }
  function bin(l: number): Ex {
    if (l >= LEVELS.length) return unary();
    let a = bin(l + 1);
    while (peek().t === "op" && LEVELS[l].includes(peek().v)) { const op = T[p++].v; a = { k: "bin", op, a, b: bin(l + 1) }; }
    return a;
  }
  function unary(): Ex {
    if (peek().t === "op" && ["-", "!", "~"].includes(peek().v)) { const op = T[p++].v; return { k: "un", op, a: unary() }; }
    return postfix();
  }
  function postfix(): Ex {
    let e = primary();
    // a call or an index has to start on the same line as what it follows
    for (;;) {
      if (is("[") && !peek().nl) { const line = T[p++].line; const i = expr(); eat("]"); e = { k: "idx", a: e, i, line }; continue; }
      if (is("(") && !peek().nl) {
        if (e.k !== "var") throw new Fault("only a function's name can be called", peek().line);
        p++; const args: Ex[] = [];
        if (!is(")")) { args.push(expr()); while (is(",")) { p++; args.push(expr()); } }
        eat(")"); e = { k: "call", name: e.name, args, line: e.line }; continue;
      }
      return e;
    }
  }
  function primary(): Ex {
    const t = peek();
    if (t.t === "num") { p++; return { k: "num", v: t.n! }; }
    if (t.t === "str") { p++; return { k: "str", v: t.v }; }
    if (t.t === "id") { if (KEYWORDS.has(t.v)) throw new Fault(`"${t.v}" can't be used here`, t.line); p++; return { k: "var", name: t.v, line: t.line }; }
    if (is("(")) { p++; const e = expr(); eat(")"); return e; }
    if (is("[")) { p++; const items: Ex[] = []; if (!is("]")) { items.push(expr()); while (is(",")) { p++; if (is("]")) break; items.push(expr()); } } eat("]"); return { k: "arr", items }; }
    throw new Fault(t.t === "eof" ? "the code ends in the middle of something" : `unexpected "${t.v}"`, t.line);
  }
  // an assignment, ++/--, or a bare expression
  function simple(): St {
    const line = peek().line, e = expr();
    if (peek().t === "op" && ["=", "+=", "-=", "*=", "/=", "%="].includes(peek().v)) {
      if (e.k !== "var" && e.k !== "idx") throw new Fault("only a variable or a[i] can be set", line);
      const op = T[p++].v; return { k: "set", target: e, op, e: expr(), line };
    }
    if ((is("++") || is("--")) && !peek().nl) {
      if (e.k !== "var" && e.k !== "idx") throw new Fault("only a variable or a[i] can be counted", line);
      const op = T[p++].v; return { k: "set", target: e, op: op === "++" ? "+=" : "-=", e: { k: "num", v: 1 }, line };
    }
    return { k: "expr", e };
  }
  function isFnDef() {
    if (peek().t !== "id" || KEYWORDS.has(peek().v) || !is("(", 1)) return false;
    let i = 2; while (peek(i).t === "id" || is(",", i)) i++;
    return is(")", i) && is("{", i + 1);
  }
  function stmt(): St {
    const t = peek();
    if (is(";")) { p++; return { k: "nop" }; }
    if (is("{")) { p++; const body: St[] = []; while (!is("}")) { if (peek().t === "eof") throw new Fault("a { is never closed", t.line); body.push(stmt()); } p++; return { k: "block", body }; }
    if (is("if")) { p++; eat("("); const c = expr(); eat(")"); const a = stmt(); let b: St | undefined; if (is("else")) { p++; b = stmt(); } return { k: "if", c, a, b }; }
    if (is("while")) { p++; eat("("); const c = expr(); eat(")"); return { k: "while", c, body: stmt() }; }
    if (is("for")) {
      p++; eat("("); const init = is(";") ? undefined : simple(); eat(";"); const c = is(";") ? undefined : expr(); eat(";");
      const step = is(")") ? undefined : simple(); eat(")"); return { k: "for", init, c, step, body: stmt() };
    }
    if (is("return")) { p++; const n = peek(); const e = n.nl || n.t === "eof" || (n.t === "op" && ["}", ";"].includes(n.v)) ? undefined : expr(); return { k: "ret", e }; }
    if (is("break")) { p++; return { k: "brk" }; }
    if (is("continue")) { p++; return { k: "cont" }; }
    if (isFnDef()) throw new Fault("functions are defined at the top level, not inside other code", t.line);
    return simple();
  }
  while (peek().t !== "eof") {
    // use d="3fa91c20b7e4": bring in an older cartridge under a name; see g="…": a shared program as it stands
    if ((is("use") || is("see")) && peek(1).t === "id" && is("=", 2) && peek(3).t === "str") {
      const alias = T[p + 1].v, line = T[p].line;
      if (alias.includes(".") || KEYWORDS.has(alias)) throw new Fault(`"${alias}" can't be the name a cartridge is used under`, line);
      if (uses.some(u => u.alias === alias)) throw new Fault(`two cartridges are used as ${alias}`, line);
      uses.push({ alias, ref: T[p + 3].v, line, see: T[p].v === "see" }); p += 4; continue;
    }
    if (isFnDef()) {
      const name = T[p].v, line = T[p].line; p += 2; const params: string[] = [];
      if (name.includes(".")) throw new Fault(`a function's own name can't have a dot in it`, line);
      while (!is(")")) { if (peek().t !== "id" || peek().v.includes(".")) throw new Fault("a parameter has to be a name", peek().line); params.push(T[p++].v); if (is(",")) p++; }
      p++; eat("{"); const body: St[] = []; while (!is("}")) { if (peek().t === "eof") throw new Fault(`${name}'s { is never closed`, line); body.push(stmt()); } p++;
      if (fns.some(f => f.name === name)) throw new Fault(`${name} is defined twice`, line);
      fns.push({ name, params, body, line });
    } else top.push(stmt());
  }
  return { fns, top, uses };
}

// every name in a piece of code, visited (and renamed, if `to` gives another): variables that aren't
// a function's own parameters, and the functions called
function walk(fns: Fn[], top: St[], onVar: (name: string, line: number) => string, onCall: (name: string, line: number) => string) {
  let params: string[] = [];
  const ex = (e: Ex): void => {
    switch (e.k) {
      case "var": if (!params.includes(e.name)) e.name = onVar(e.name, e.line); break;
      case "arr": e.items.forEach(ex); break;
      case "idx": ex(e.a); ex(e.i); break;
      case "call": e.name = onCall(e.name, e.line); e.args.forEach(ex); break;
      case "un": ex(e.a); break;
      case "bin": ex(e.a); ex(e.b); break;
      case "cond": ex(e.c); ex(e.a); ex(e.b); break;
    }
  };
  const st = (s: St): void => {
    switch (s.k) {
      case "expr": ex(s.e); break;
      case "set": ex(s.target); ex(s.e); break;
      case "block": s.body.forEach(st); break;
      case "if": ex(s.c); st(s.a); if (s.b) st(s.b); break;
      case "while": ex(s.c); st(s.body); break;
      case "for": if (s.init) st(s.init); if (s.c) ex(s.c); if (s.step) st(s.step); st(s.body); break;
      case "ret": if (s.e) ex(s.e); break;
    }
  };
  for (const f of fns) { params = f.params; f.body.forEach(st); }
  params = []; top.forEach(st);
}
// A cartridge's code with everything it's built from brought in. Each used cartridge's names are kept
// apart by putting the name it's used under in front (d.x, d.fn; and d.k.x for what it uses in turn);
// its top-level code goes before the code of whatever uses it. `direct`: what the cartridge itself uses.
function link(src: string, builtins: Record<string, Builtin>, resolve: Resolve | undefined, from: unknown) {
  let brought = 0;
  const direct: Built[] = [], sees: Seen[] = [];
  // One copy of each program. The names of a program's own go under the road it was first reached by
  // ("a.c."); reached again by another road ("b.c."), that road leads to the same names. A program that's
  // seen is a place of its own: what it's built from is counted and named there as it is in its own world,
  // so its names here are its names there, with the name it's seen under in front.
  type Scope = { used: Map<unknown, string>; seen: Map<unknown, string> };
  const allVars = new Set<string>(), allCalls = new Set<string>(), same = new Map<string, string>();
  const road = (prefix: string, path: string) => { let p = prefix; for (const a of path.split(".")) if (a) { p += a + "."; p = same.get(p) ?? p; } return p; };
  const full = (prefix: string, name: string) => { const i = name.lastIndexOf("."); return road(prefix, name.slice(0, i + 1)) + name.slice(i + 1); };
  // `seen`: this code is another program as it stands. Its variables come from that program's world,
  // so its top-level code isn't run here (nor is that of anything it's built from)
  function load(code: string, prefix: string, from: unknown, depth: number, seen: boolean, scope: Scope): { fns: Fn[]; top: St[] } {
    const ast = parse(code), fns: Fn[] = [], top: St[] = [], vars = allVars, calls = allCalls;
    for (const f of ast.fns) if (builtins[f.name] || KEYWORDS.has(f.name)) throw new Fault(`"${f.name}" is the machine's own: pick another name`, f.line);
    for (const u of ast.uses) {
      const word = u.see ? "see" : "use";
      if (builtins[u.alias]) throw new Fault(`"${u.alias}" is the machine's own: ${word} the cartridge under another name`, u.line);
      if (depth >= USE_DEPTH) throw new Fault("cartridges built from cartridges go too deep here", u.line);
      const d = resolve?.(u.ref, from);
      if (!d) throw new Fault(`${word} ${u.alias}: there's no older cartridge whose id starts with "${u.ref}"`, u.line);
      if (!depth) direct.push({ alias: u.alias, ref: u.ref, key: d.key, title: d.title, see: u.see });
      // brought in already, by another road: this road leads to that one copy
      const at = prefix + u.alias + ".", table = u.see ? scope.seen : scope.used, had = table.get(d.key);
      if (had !== undefined) { same.set(at, had); continue; }
      table.set(d.key, at);
      if (++brought > USE_MOST) throw new Fault(`a cartridge can be built from ${USE_MOST} others at most`, u.line);
      if (u.see && sees.length >= SEE_MOST) throw new Fault(`a cartridge can see ${SEE_MOST} others at most`, u.line);
      if (u.see) sees.push({ prefix: at, key: d.key, title: d.title, code: d.code, by: d.by ?? "", at: d.at ?? 0 });
      let sub; try { sub = load(d.code, at, d.key, depth + 1, seen || u.see, u.see ? { used: new Map(), seen: new Map() } : scope); } catch (e) { throw new Fault(`${word} ${u.alias} (${d.title}): ${(e as Error).message}`, u.line); }
      fns.push(...sub.fns); top.push(...sub.top);
    }
    const mine = new Set(ast.fns.map(f => f.name)), aliases = new Set(ast.uses.map(u => u.alias));
    const outside = (name: string, line: number, have: Set<string>, what: string) => {
      if (!aliases.has(name.split(".")[0])) throw new Fault(`${name}: no cartridge is used as ${name.split(".")[0]} here`, line);
      const n = full(prefix, name);
      if (!have.has(n)) throw new Fault(`there's no ${what} ${name.slice(name.indexOf(".") + 1)} in the cartridge used as ${name.split(".")[0]}`, line);
      return n;
    };
    walk(ast.fns, ast.top,
      // a variable: one of a used cartridge's (it has to be there), or this cartridge's own, kept under its name.
      // (A function's name where a variable goes is passed on as the function it is: compile says what's wrong)
      (name, line) => name.includes(".") ? (calls.has(full(prefix, name)) ? full(prefix, name) : outside(name, line, vars, "variable"))
        : builtins[name] ? name : mine.has(name) ? prefix + name : (vars.add(prefix + name), prefix + name),
      // a call: the machine's, this cartridge's own, or a used cartridge's. A used cartridge can't call
      // into whatever happens to use it: a function it doesn't have is a fault there, as it is on its own
      (name, line) => {
        if (name.includes(".")) {
          // g.send(…), of a program that's seen: asking to send that program a message
          if (name.endsWith(".send")) { const to = sees.find(x => x.prefix === road(prefix, name.slice(0, -4))); if (to) return "send@" + String(to.key); }
          return outside(name, line, calls, "function");
        }
        if (builtins[name]) return name;
        if (mine.has(name)) return prefix + name;
        if (prefix) throw new Fault(`there's no function called ${name}`, line);
        return name;
      });
    for (const f of ast.fns) { f.name = prefix + f.name; calls.add(f.name); }
    return { fns: [...fns, ...ast.fns], top: seen ? [] : [...top, ...ast.top] };
  }
  const all = load(src, "", from, 0, false, { used: new Map(), seen: new Map() });
  return { fns: all.fns, top: all.top, direct, sees };
}
// what a cartridge is built from, directly; and every program it sees (through whatever it's built from
// too): the names its variables go under here, and what's needed to work that program out
export type Built = { alias: string; ref: string; key: unknown; title: string; see: boolean };
export type Seen = { prefix: string; key: unknown; title: string; code: string; by: string; at: number };

// the variables a function reads or sets (its parameters aside), and the functions it calls
function refs(f: Fn) {
  const vars = new Set<string>(), calls = new Set<string>();
  const ex = (e: Ex): void => {
    switch (e.k) {
      case "var": if (!f.params.includes(e.name)) vars.add(e.name); break;
      case "arr": e.items.forEach(ex); break;
      case "idx": ex(e.a); ex(e.i); break;
      case "call": calls.add(e.name); e.args.forEach(ex); break;
      case "un": ex(e.a); break;
      case "bin": ex(e.a); ex(e.b); break;
      case "cond": ex(e.c); ex(e.a); ex(e.b); break;
    }
  };
  const st = (s: St): void => {
    switch (s.k) {
      case "expr": ex(s.e); break;
      case "set": ex(s.target); ex(s.e); break;
      case "block": s.body.forEach(st); break;
      case "if": ex(s.c); st(s.a); if (s.b) st(s.b); break;
      case "while": ex(s.c); st(s.body); break;
      case "for": if (s.init) st(s.init); if (s.c) ex(s.c); if (s.step) st(s.step); st(s.body); break;
      case "ret": if (s.e) ex(s.e); break;
    }
  };
  f.body.forEach(st);
  return { vars, calls };
}

// ---- running: the syntax becomes closures ----
export type Builtin = (args: Val[]) => Val;
export type Rt = { g: Val[]; steps: number; depth: number; ret: Val; alloc: number };
const num = (v: Val) => typeof v === "number" ? v : 0;
const truthy = (v: Val) => typeof v === "number" ? v !== 0 : typeof v === "string" ? v.length > 0 : true;
export function fmt(v: Val): string {
  if (typeof v === "string") return v;
  if (Array.isArray(v)) return "[" + v.length + "]";
  if (!Number.isFinite(v)) return v > 0 ? "inf" : v < 0 ? "-inf" : "nan";
  if (Number.isInteger(v)) return String(v);
  return v.toFixed(2).replace(/0+$/, "").replace(/\.$/, "");
}
const MAX_LEN = 65536, MAX_DEPTH = 120;
// memory: what a frame may make (array slots), and what a cartridge may hold on to at once
export const ALLOC_FRAME = 200_000, HOLD_MAX = 2_000_000;
function binop(op: string, a: Val, b: Val): Val {
  switch (op) {
    case "+": return typeof a === "string" || typeof b === "string" ? (fmt(a) + fmt(b)).slice(0, 256) : num(a) + num(b);
    case "-": return num(a) - num(b);
    case "*": return num(a) * num(b);
    case "/": { const d = num(b); return d === 0 ? 0 : num(a) / d; }
    case "%": { const d = num(b); if (d === 0) return 0; const r = num(a) % d; return r !== 0 && (r < 0) !== (d < 0) ? r + d : r; }
    case "==": return a === b ? 1 : 0;
    case "!=": return a !== b ? 1 : 0;
    case "<": return num(a) < num(b) ? 1 : 0;
    case "<=": return num(a) <= num(b) ? 1 : 0;
    case ">": return num(a) > num(b) ? 1 : 0;
    case ">=": return num(a) >= num(b) ? 1 : 0;
    case "<<": return num(a) << num(b);
    case ">>": return num(a) >> num(b);
    case "&": return num(a) & num(b);
    case "|": return num(a) | num(b);
    case "^": return num(a) ^ num(b);
  }
  return 0;
}

export type Program = {
  init: () => void; call: (name: string, args?: Val[]) => boolean; rt: Rt; has: (name: string) => boolean; charge: (n: number) => void; held: () => number;
  // the variables that the given functions, and whatever they call, read or set: where they sit in rt.g
  reach: (roots: string[]) => number[];
  names: () => string[];                        // every variable's name, by where it sits in rt.g
  uses: Built[];                                // the cartridges this one is built from, or sees, directly
  sees: Seen[];                                 // every program it sees
};
// signals a statement can end with
const NORMAL = 0, BREAK = 1, CONTINUE = 2, RETURN = 3;
export class OutOfSteps extends Fault {}

// `resolve` answers `use x="…"` (without it, a cartridge that uses another doesn't run); `from` says
// which cartridge this is, for a rule about what it may use (records.ts)
export function compile(src: string, builtins: Record<string, Builtin>, resolve?: Resolve, from: unknown = null): Program {
  const ast = link(src, builtins, resolve, from);
  const rt: Rt = { g: [], steps: 0, depth: 0, ret: 0, alloc: 0 };
  const slots = new Map<string, number>();
  const slot = (name: string) => { let s = slots.get(name); if (s === undefined) { s = slots.size; slots.set(name, s); rt.g[s] = 0; } return s; };
  const fnByName = new Map(ast.fns.map(f => [f.name, f]));
  const compiled = new Map<string, { n: number; run: (L: Val[]) => number }>();
  const tick = (n = 1) => { if ((rt.steps -= n) < 0) throw new OutOfSteps("ran out of steps: is there a loop that never ends?"); };
  // what's seen of another program can be read, not changed
  const SEEN = "belongs to another program: it can be read, not changed";
  const seen = (name: string) => ast.sees.some(x => name.startsWith(x.prefix));
  const charge = (n: number) => { if ((rt.alloc += n) > ALLOC_FRAME) throw new Fault("made too many arrays in one frame (memory)"); };

  function cEx(e: Ex, params: string[]): (L: Val[]) => Val {
    switch (e.k) {
      case "num": { const v = e.v; return () => v; }
      case "str": { const v = e.v; return () => v; }
      case "var": {
        const li = params.indexOf(e.name); if (li >= 0) return L => L[li];
        if (builtins[e.name] || fnByName.has(e.name)) throw new Fault(`${e.name} is a function: call it with ()`, e.line);
        const s = slot(e.name), g = rt.g; return () => g[s];
      }
      case "arr": { const items = e.items.map(i => cEx(i, params)); return L => { tick(items.length); charge(items.length + 1); return items.map(f => f(L)); }; }
      case "idx": {
        const a = cEx(e.a, params), i = cEx(e.i, params);
        return L => { const av = a(L), iv = num(i(L)); if (typeof av === "string") return av.charAt(Math.floor(iv)); if (!Array.isArray(av)) return 0; const v = av[Math.floor(iv)]; return v === undefined ? 0 : v; };
      }
      case "call": {
        const args = e.args.map(x => cEx(x, params)), name = e.name, line = e.line;
        if (name.startsWith("send@")) { const to = name.slice(5), b = builtins["send@"]; if (!b) throw new Fault("nothing can be sent from here", line); return L => { tick(); return b([to, ...args.map(f => f(L))]); }; }
        const b = builtins[name];
        if (b) return L => { tick(); return b(args.map(f => f(L))); };
        const f = fnByName.get(name); if (!f) throw new Fault(`there's no function called ${name}`, line);
        return L => {
          tick(); const fn = compiled.get(name)!;
          const frame: Val[] = new Array(fn.n).fill(0); for (let i = 0; i < Math.min(args.length, fn.n); i++) frame[i] = args[i](L);
          for (let i = fn.n; i < args.length; i++) args[i](L);
          if (++rt.depth > MAX_DEPTH) throw new Fault(`${name} calls itself too deeply`, line);
          rt.ret = 0; const s = fn.run(frame); rt.depth--; const r = s === RETURN ? rt.ret : 0; rt.ret = 0; return r;
        };
      }
      case "un": {
        const a = cEx(e.a, params);
        if (e.op === "-") return L => -num(a(L));
        if (e.op === "!") return L => truthy(a(L)) ? 0 : 1;
        return L => ~num(a(L));
      }
      case "bin": {
        const a = cEx(e.a, params), b = cEx(e.b, params), op = e.op;
        if (op === "&&") return L => { const x = a(L); return truthy(x) ? b(L) : x; };
        if (op === "||") return L => { const x = a(L); return truthy(x) ? x : b(L); };
        return L => binop(op, a(L), b(L));
      }
      case "cond": { const c = cEx(e.c, params), a = cEx(e.a, params), b = cEx(e.b, params); return L => truthy(c(L)) ? a(L) : b(L); }
    }
  }
  function cSt(s: St, params: string[]): (L: Val[]) => number {
    switch (s.k) {
      case "nop": return () => NORMAL;
      case "expr": { const e = cEx(s.e, params); return L => { e(L); return NORMAL; }; }
      case "set": {
        const v = cEx(s.e, params), op = s.op === "=" ? "" : s.op[0];
        if (s.target.k === "var") {
          const name = s.target.name;
          if (builtins[name] || fnByName.has(name)) throw new Fault(`${name} is a function and can't be set`, s.line);
          const li = params.indexOf(name);
          if (li >= 0) return L => { L[li] = op ? binop(op, L[li], v(L)) : v(L); return NORMAL; };
          if (seen(name)) { const line = s.line; return () => { throw new Fault(`${name} ${SEEN}`, line); }; }
          const sl = slot(name), g = rt.g; return L => { g[sl] = op ? binop(op, g[sl], v(L)) : v(L); return NORMAL; };
        }
        const t = s.target as Extract<Ex, { k: "idx" }>, a = cEx(t.a, params), i = cEx(t.i, params), line = s.line;
        return L => {
          const av = a(L), ii = Math.floor(num(i(L)));
          if (!Array.isArray(av)) throw new Fault("only an array can be set with [ ]", line);
          if (Object.isFrozen(av)) throw new Fault(`that array ${SEEN}`, line);
          if (!(ii >= 0 && ii <= av.length && ii < MAX_LEN)) throw new Fault(`a[${ii}] is out of reach (the array has ${av.length})`, line);
          if (ii === av.length) charge(1);
          av[ii] = op ? binop(op, av[ii] ?? 0, v(L)) : v(L); return NORMAL;
        };
      }
      case "block": { const body = s.body.map(x => cSt(x, params)); return L => { for (const b of body) { const r = b(L); if (r) return r; } return NORMAL; }; }
      case "if": { const c = cEx(s.c, params), a = cSt(s.a, params), b = s.b ? cSt(s.b, params) : null; return L => truthy(c(L)) ? a(L) : b ? b(L) : NORMAL; }
      case "while": {
        const c = cEx(s.c, params), body = cSt(s.body, params);
        return L => { while (truthy(c(L))) { tick(); const r = body(L); if (r === BREAK) break; if (r === RETURN) return r; } return NORMAL; };
      }
      case "for": {
        const init = s.init ? cSt(s.init, params) : null, c = s.c ? cEx(s.c, params) : null, step = s.step ? cSt(s.step, params) : null, body = cSt(s.body, params);
        return L => { if (init) init(L); while (!c || truthy(c(L))) { tick(); const r = body(L); if (r === BREAK) break; if (r === RETURN) return r; if (step) step(L); } return NORMAL; };
      }
      case "ret": { const e = s.e ? cEx(s.e, params) : null; return L => { rt.ret = e ? e(L) : 0; return RETURN; }; }
      case "brk": return () => BREAK;
      case "cont": return () => CONTINUE;
    }
  }
  for (const f of ast.fns) { const body = cSt({ k: "block", body: f.body }, f.params); compiled.set(f.name, { n: f.params.length, run: body }); }
  const top = cSt({ k: "block", body: ast.top }, []);
  return {
    rt, charge, uses: ast.direct, sees: ast.sees,
    // how many array slots the cartridge holds on to now (everything reachable from its variables)
    held: () => { const seen = new Set<Val[]>(); let n = 0; const stack: Val[] = [...rt.g]; while (stack.length) { const v = stack.pop()!; if (!Array.isArray(v) || seen.has(v)) continue; seen.add(v); n += v.length + 1; if (n > HOLD_MAX) return n; for (const x of v) if (Array.isArray(x)) stack.push(x); } return n; },
    has: (name: string) => compiled.has(name),
    init: () => { rt.depth = 0; top([]); },
    call: (name: string, args: Val[] = []) => {
      const f = compiled.get(name); if (!f) return false;
      const L: Val[] = new Array(f.n).fill(0); for (let i = 0; i < Math.min(args.length, f.n); i++) L[i] = args[i];
      rt.depth = 0; rt.ret = 0; f.run(L); return true;
    },
    names: () => [...slots.keys()],
    reach: (roots: string[]) => {
      const seen = new Set<string>(), out = new Set<number>(), todo = roots.filter(r => fnByName.has(r));
      while (todo.length) {
        const name = todo.pop()!; if (seen.has(name)) continue; seen.add(name);
        const r = refs(fnByName.get(name)!);
        for (const v of r.vars) { const s = slots.get(v); if (s !== undefined) out.add(s); }
        for (const c of r.calls) if (fnByName.has(c)) todo.push(c);
      }
      return [...out].sort((a, b) => a - b);
    },
  };
}
