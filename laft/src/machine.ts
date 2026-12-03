// The 512 machine: a 128×128 screen in 16 colours, six buttons, a beeper, and a clock of 30 frames a
// second. Everything a cartridge can do goes through the functions here, and all of them give the
// same answer in every browser: whole-pixel drawing, sine and arctangent as polynomials, dice from a
// seed, never Math.random or Math.sin.
//
// A cartridge with m() or b() is a shared program. It runs twice over: once as the world (world.ts),
// which has no screen and no buttons and is driven only by the network's blocks and messages, and once
// as what you look at, where f() draws the world's variables and send() asks to send it a message.
import { compile, fmt, Fault, HOLD_MAX, type Val, type Program, type Resolve } from "./lang.ts";

export const W = 128, H = 128, FPS = 30;
export const STEPS_INIT = 4_000_000, STEPS_FRAME = 600_000;
export const PALETTE = ["#07060c", "#1b1d3a", "#4a2547", "#136b5e", "#8a4b2c", "#4b4f63", "#a7a9be", "#f3efe4", "#e8434e", "#f39a3c", "#f7d84a", "#59c35f", "#3ba3e6", "#8a7bd6", "#ef7fb4", "#f6c9a2"];
// buttons: 0 left, 1 right, 2 up, 3 down, 4 A, 5 B
export const BUTTONS = 6;

// ---- a 3×5 font ----
const GLYPHS: Record<string, string> = {
  "0": "111101101101111", "1": "010110010010111", "2": "111001111100111", "3": "111001111001111", "4": "101101111001001", "5": "111100111001111", "6": "111100111101111", "7": "111001010010010", "8": "111101111101111", "9": "111101111001111",
  A: "010101111101101", B: "110101110101110", C: "011100100100011", D: "110101101101110", E: "111100110100111", F: "111100110100100", G: "011100101101011", H: "101101111101101", I: "111010010010111", J: "001001001101010", K: "101101110101101", L: "100100100100111", M: "101111111101101", N: "110101101101101", O: "010101101101010", P: "110101110100100", Q: "010101101110011", R: "110101110101101", S: "011100010001110", T: "111010010010010", U: "101101101101111", V: "101101101101010", W: "101101111111101", X: "101101010101101", Y: "101101010010010", Z: "111001010100111",
  ".": "000000000000010", ",": "000000000010100", ":": "000010000010000", "!": "010010010000010", "?": "111001010000010", "-": "000000111000000", "+": "000010111010000", "/": "001001010100100", "(": "010100100100010", ")": "010001001001010", "=": "000111000111000", "%": "101001010100101", "'": "010010000000000", '"': "101101000000000", "*": "000101010101000", "<": "001010100010001", ">": "100010001010100", "#": "101111101111101", "[": "110100100100110", "]": "011001001001011", "_": "000000000000111", "^": "010101000000000", "@": "111101111100011", "$": "011110010011110", "&": "010101010101011",
};

// ---- maths that comes out the same everywhere ----
const TAU = 6.283185307179586;
// sine of a fraction of a turn
export function sinT(t: number) {
  let x = t - Math.floor(t);                    // 0..1
  let sgn = 1; if (x > 0.5) { x -= 0.5; sgn = -1; }
  if (x > 0.25) x = 0.5 - x;                    // 0..0.25
  const a = x * TAU, a2 = a * a;
  return sgn * a * (1 - a2 / 6 * (1 - a2 / 20 * (1 - a2 / 42 * (1 - a2 / 72 * (1 - a2 / 110)))));
}
export const cosT = (t: number) => sinT(t + 0.25);
// the angle of (x, y), as a fraction of a turn (0..1)
export function atan2T(y: number, x: number) {
  if (x === 0 && y === 0) return 0;
  const ax = Math.abs(x), ay = Math.abs(y), swap = ay > ax, r = swap ? ax / ay : ay / ax;
  const r2 = r * r; let a = r * (0.99997726 + r2 * (-0.33262347 + r2 * (0.19354346 + r2 * (-0.11643287 + r2 * (0.05265332 + r2 * -0.0117212)))));
  if (swap) a = TAU / 4 - a;
  if (x < 0) a = TAU / 2 - a;
  if (y < 0) a = -a;
  const t = a / TAU; return t < 0 ? t + 1 : t;
}
export function dice(seed: string) {
  let a = 0x9e3779b9, b = 0x243f6a88, c = 0xb7e15162, d = 0x85a308d3;
  for (let i = 0; i < seed.length; i++) { const ch = seed.charCodeAt(i); a = Math.imul(a ^ ch, 0x85ebca6b); b = Math.imul(b ^ a, 0xc2b2ae35); c = Math.imul(c ^ b, 0x27d4eb2f) + ch | 0; d = Math.imul(d ^ c, 0x165667b1); a ^= d >>> 15; b ^= a >>> 13; c ^= b >>> 16; d ^= c >>> 11; }
  const next = () => { a |= 0; b |= 0; c |= 0; d |= 0; const t = (a + b | 0) + d | 0; d = d + 1 | 0; a = b ^ b >>> 9; b = c + (c << 3) | 0; c = c << 21 | c >>> 11; c = c + t | 0; return (t >>> 0) / 4294967296; };
  for (let i = 0; i < 12; i++) next();
  return next;
}

export type Machine = ReturnType<typeof boot>;
export type Sound = { frame: number; note: number; len: number; wave: number };
// what a shared program can ask about: the block, who sent the message being read, who is looking,
// the world's clock (blocks since it began), and the line being typed under the screen.
// And for a plain face (below): what's typed in each field, by its label; the button just pressed, by
// its label; and the names of people, by the number who() gives for them. A page fills these in for
// the copy being looked at. The world never has any of them.
export type At = { blk: number; who: number; me: number; t: number; typed: string; fields: Record<string, string>; press: string; names: Record<string, string> };

// A PLAIN FACE. A cartridge's f() can say what's on its face in words, as well as (or without) drawing
// dots: head(), say() and row() put words there, field() and button() put something to type in and
// something to press. What it said on the last frame is the machine's `page`, for whatever is showing
// the program to lay out: a web page, a terminal, a voice. It's all on the looking side. Nothing here
// can change what a shared program holds; only a message does that, as ever.
export type Said = { k: "head" | "say"; s: string } | { k: "row"; c: string[] } | { k: "field"; label: string } | { k: "button"; label: string };
export const SAY_MOST = 400, SAY_LONG = 240, ROW_MOST = 8;

// Power a cartridge on. `seed`: its dice. Throws a Fault if the code doesn't compile.
// `world`: run it as the world itself, with no screen, no buttons and no sound.
// `use`, `from`: what answers the cartridge's `use x="…"`, and which cartridge this is (lang.ts, records.ts).
// `hold`: don't power it on yet (start() does, once whatever it sees of other programs has been put in place).
export function boot(code: string, seed = "512", o: { world?: boolean; at?: Partial<At>; use?: Resolve; from?: unknown; hold?: boolean } = {}) {
  const world = !!o.world, at: At = { blk: 0, who: 0, me: 0, t: 0, typed: "", fields: {}, press: "", names: {}, ...o.at };
  // its plain face: what f() has said this frame; and whether it has ever drawn a dot, or said a word
  const said: Said[] = []; let drawn = false, spoke = false;
  const words = (v: Val) => { const s = fmt(v ?? ""); return s.length > SAY_LONG ? s.slice(0, SAY_LONG) : s; };
  const tell = (x: Said) => { spoke = true; if (said.length < SAY_MOST) said.push(x); return 0; };
  let outbox: { to: string | null; vals: Val[] } | null = null, endless = false;
  const sendable = (a: Val[]) => a.slice(0, 8).map(v => typeof v === "string" ? v.slice(0, 120) : typeof v === "number" && Number.isFinite(v) ? v : 0);
  const screen = new Uint8Array(W * H);
  const n = (v: Val) => typeof v === "number" ? v : 0;
  const ix = (v: Val) => Math.floor(n(v));
  let held = 0, before = 0, frame = 0, score = 0, ended = false, fault: string | null = null, camX = 0, camY = 0;
  const sounds: Sound[] = [];
  // (the dice can be set again for each thing the world does: made only if they're thrown)
  let roll = dice(seed), reseed: string | null = null;
  const rnd = () => { if (reseed !== null) { roll = dice(reseed); reseed = null; } return roll(); };
  let charge = (_n: number) => {};
  const put = (x: number, y: number, c: number) => { drawn = true; x -= camX; y -= camY; if (x >= 0 && y >= 0 && x < W && y < H) screen[y * W + x] = c & 15; };
  const fill = (x0: number, y0: number, x1: number, y1: number, c: number) => {
    drawn = true; x0 -= camX; x1 -= camX; y0 -= camY; y1 -= camY;
    x0 = Math.max(0, x0); y0 = Math.max(0, y0); x1 = Math.min(W - 1, x1); y1 = Math.min(H - 1, y1);
    for (let y = y0; y <= y1; y++) screen.fill(c & 15, y * W + x0, y * W + x1 + 1);
  };
  // (an object with nothing behind it: a cartridge that calls toString() or constructor() finds no such function)
  const B: Record<string, (a: Val[]) => Val> = Object.assign(Object.create(null), {
    cls: a => { drawn = true; screen.fill(ix(a[0] ?? 0) & 15); return 0; },
    pset: a => { put(ix(a[0]), ix(a[1]), ix(a[2])); return 0; },
    pget: a => { const x = ix(a[0]) - camX, y = ix(a[1]) - camY; return x >= 0 && y >= 0 && x < W && y < H ? screen[y * W + x] : 0; },
    rect: a => { const x = ix(a[0]), y = ix(a[1]), w = ix(a[2]), h = ix(a[3]); if (w > 0 && h > 0) fill(x, y, x + w - 1, y + h - 1, ix(a[4])); return 0; },
    box: a => { const x = ix(a[0]), y = ix(a[1]), w = ix(a[2]), h = ix(a[3]), c = ix(a[4]); if (w > 0 && h > 0) { fill(x, y, x + w - 1, y, c); fill(x, y + h - 1, x + w - 1, y + h - 1, c); fill(x, y, x, y + h - 1, c); fill(x + w - 1, y, x + w - 1, y + h - 1, c); } return 0; },
    circ: a => { const cx = ix(a[0]), cy = ix(a[1]), r = Math.min(256, ix(a[2])), c = ix(a[3]); for (let dy = -r; dy <= r; dy++) { const dx = Math.floor(Math.sqrt(r * r - dy * dy + r * 0.8)); fill(cx - dx, cy + dy, cx + dx, cy + dy, c); } return 0; },
    ring: a => { const cx = ix(a[0]), cy = ix(a[1]), r = Math.min(256, ix(a[2])), c = ix(a[3]); let x = r, y = 0, e = 1 - r; while (x >= y) { for (const [px, py] of [[x, y], [y, x], [-y, x], [-x, y], [-x, -y], [-y, -x], [y, -x], [x, -y]]) put(cx + px, cy + py, c); y++; if (e < 0) e += 2 * y + 1; else { x--; e += 2 * (y - x) + 1; } } return 0; },
    line: a => { let x0 = ix(a[0]), y0 = ix(a[1]); const x1 = ix(a[2]), y1 = ix(a[3]), c = ix(a[4]); const dx = Math.abs(x1 - x0), dy = -Math.abs(y1 - y0), sx = x0 < x1 ? 1 : -1, sy = y0 < y1 ? 1 : -1; let e = dx + dy; for (let k = 0; k < 600; k++) { put(x0, y0, c); if (x0 === x1 && y0 === y1) break; const e2 = 2 * e; if (e2 >= dy) { e += dy; x0 += sx; } if (e2 <= dx) { e += dx; y0 += sy; } } return 0; },
    text: a => { const s = fmt(a[0] ?? "").toUpperCase(); let x = ix(a[1]); const y = ix(a[2]), c = ix(a[3] ?? 7); for (const ch of s) { const g = GLYPHS[ch]; if (g) for (let k = 0; k < 15; k++) if (g[k] === "1") put(x + k % 3, y + Math.floor(k / 3), c); x += 4; } return s.length * 4; },
    cam: a => { camX = ix(a[0] ?? 0); camY = ix(a[1] ?? 0); return 0; },
    btn: a => (held >> ix(a[0])) & 1,
    btnp: a => ((held & ~before) >> ix(a[0])) & 1,
    rnd: a => a.length ? rnd() * n(a[0]) : rnd(),
    flr: a => Math.floor(n(a[0])), ceil: a => Math.ceil(n(a[0])), abs: a => Math.abs(n(a[0])), sgn: a => Math.sign(n(a[0])),
    min: a => Math.min(n(a[0]), n(a[1])), max: a => Math.max(n(a[0]), n(a[1])), mid: a => { const x = n(a[0]), y = n(a[1]), z = n(a[2]); return Math.max(Math.min(x, y), Math.min(Math.max(x, y), z)); },
    sqrt: a => Math.sqrt(Math.max(0, n(a[0]))), sin: a => sinT(n(a[0])), cos: a => cosT(n(a[0])), atan2: a => atan2T(n(a[0]), n(a[1])),
    len: a => Array.isArray(a[0]) ? a[0].length : typeof a[0] === "string" ? a[0].length : 0,
    arr: a => { const k = Math.max(0, Math.min(65536, ix(a[0]))), v = a[1] ?? 0; charge(k * (Array.isArray(v) ? v.length + 2 : 1) + 1); return Array.from({ length: k }, () => Array.isArray(v) ? v.slice() : v); },
    del: a => { if (Array.isArray(a[0])) { if (Object.isFrozen(a[0])) throw new Fault("that array belongs to another program: it can be read, not changed"); const i = ix(a[1]); if (i >= 0 && i < a[0].length) return a[0].splice(i, 1)[0]; } return 0; },
    t: () => world ? at.t : frame,
    score: a => { if (endless) return 0; score = n(a[0]); return score; },
    over: () => { if (!endless) ended = true; return 0; },
    beep: a => { if (sounds.length < 64) sounds.push({ frame, note: ix(a[0]), len: Math.max(1, Math.min(60, ix(a[1] ?? 4))), wave: ix(a[2] ?? 0) & 3 }); return 0; },
    // text, taken apart and put together: a piece of it, a letter's number, the letter for a number, and a number read from text
    sub: a => { const s = typeof a[0] === "string" ? a[0] : "", i = Math.max(0, ix(a[1] ?? 0) || 0); return a.length > 2 ? s.slice(i, i + Math.max(0, ix(a[2]) || 0)) : s.slice(i); },
    ord: a => typeof a[0] === "string" && a[0].length ? a[0].charCodeAt(0) : 0,
    chr: a => { const c = ix(a[0]); return c >= 0 && c <= 0xffff && (c < 0xd800 || c > 0xdfff) ? String.fromCharCode(c) : ""; },
    num: a => { if (typeof a[0] === "number") return a[0]; const s = typeof a[0] === "string" ? a[0].trim() : ""; return /^-?(\d+\.?\d*|\.\d+)$/.test(s) && Number.isFinite(Number(s)) ? Number(s) : 0; },
    // a plain face: words, a row of them, something to type in (it gives back what's typed) and something to press (1 on the frame after it's pressed)
    head: a => tell({ k: "head", s: words(a[0]) }),
    say: a => tell({ k: "say", s: words(a.map(v => fmt(v ?? "")).join(" ")) }),
    row: a => tell({ k: "row", c: a.slice(0, ROW_MOST).map(words) }),
    field: a => { const label = words(a[0]); tell({ k: "field", label }); const v = at.fields[label]; return typeof v === "string" ? v.slice(0, 120) : ""; },
    button: a => { const label = words(a[0]); tell({ k: "button", label }); return label !== "" && at.press === label ? 1 : 0; },
    name: a => { const v = at.names[String(n(a[0]))]; return typeof v === "string" ? v.slice(0, 60) : ""; },
    // shared programs
    blk: () => at.blk, who: () => at.who, me: () => at.me,
    typed: () => world ? "" : at.typed,
    send: a => { if (world) return 0; outbox = { to: null, vals: sendable(a) }; return 1; },
    // g.send(…): the same, to a program this one sees (the language turns it into this; no cartridge can write "send@")
    "send@": a => { if (world) return 0; outbox = { to: String(a[0]), vals: sendable(a.slice(1)) }; return 1; },
  } as Record<string, (a: Val[]) => Val>);
  // the world has nothing to draw on, nothing to press and nothing to hear
  if (world) { for (const k of ["cls", "pset", "pget", "rect", "box", "circ", "ring", "line", "cam", "beep", "score", "over", "head", "say", "row", "button"]) B[k] = () => 0; B.text = a => fmt(a[0] ?? "").length * 4; B.field = B.name = () => ""; }
  const prog: Program = compile(code, B, o.use, o.from ?? null);
  const shared = prog.has("m") || prog.has("b");
  endless = shared || prog.sees.length > 0;     // a shared program, or one that sees another, has no score and is never over
  charge = prog.charge;
  // every so often, what it's holding is measured: too much and it stops, on the same frame everywhere
  const weigh = () => { if (prog.held() > HOLD_MAX) throw new Fault("is holding on to too much memory"); };
  const guard = (f: () => void) => { if (fault) return; try { f(); } catch (e) { fault = e instanceof Fault ? e.message : `the cartridge stopped: ${String((e as Error)?.message ?? e)}`; } };
  let on = false;
  const start = () => { if (on) return; on = true; prog.rt.steps = STEPS_INIT; prog.rt.alloc = -STEPS_INIT / 4; guard(() => { prog.init(); weigh(); }); };
  if (!o.hold) start();
  return {
    screen,
    // one frame, with these buttons held (bit i: button i)
    step(buttons: number) {
      if (ended || fault) return;
      before = held; held = buttons & 63;
      prog.rt.steps = STEPS_FRAME; prog.rt.alloc = 0;
      sounds.length = 0; said.length = 0;
      guard(() => { prog.call("f"); if (frame % 15 === 14) weigh(); });
      frame++; at.press = "";                   // (a press is for one frame)
    },
    get frame() { return frame; }, get score() { return score; }, get ended() { return ended; }, get fault() { return fault; },
    sounds,
    // its plain face: what f() said on the last frame, and whether it has ever said a word, or drawn a dot
    page: said, get spoke() { return spoke; }, get drawn() { return drawn; },
    hasFrame: prog.has("f"),
    // ---- shared programs ----
    shared, at, has: prog.has, weigh: prog.held,
    uses: prog.uses,                            // the cartridges it's built from, or sees, directly
    sees: prog.sees,                            // every program it sees, and where their variables go here
    start,                                      // power it on, if it was held back
    adopt() { on = true; },                     // ...or take it as already running (its variables are about to be put back)
    g: prog.rt.g,                               // its variables
    rtAlloc: () => prog.rt.alloc,               // what the last call made
    names: prog.names(),
    reach: prog.reach(["m", "b"]),              // the ones the world owns: whatever m() and b() touch
    // what f() last asked to send (and take it away)
    take() { const v = outbox; outbox = null; return v; },
    // run one of its functions as the world does: with fresh dice and so many steps. null, or why it stopped
    call(name: string, args: Val[], diceSeed: string, steps: number): string | null {
      reseed = diceSeed; prog.rt.steps = steps; prog.rt.alloc = 0;
      try { prog.call(name, args); return null; } catch (e) { return e instanceof Fault ? e.message : `stopped: ${String((e as Error)?.message ?? e)}`; }
    },
  };
}

// play a cartridge with recorded buttons: what it comes to (for checking a score)
export function replay(code: string, seed: string, inputs: number[], maxFrames: number, use?: Resolve, from?: unknown) {
  const m = boot(code, seed, { use, from });
  for (let i = 0; i < maxFrames && !m.ended && !m.fault; i++) m.step(inputs[i] ?? 0);
  return { score: m.score, frames: m.frame, ended: m.ended, fault: m.fault };
}
