// The deep as a small pixel scene: the floor you're on, what your lamp reaches, and what you've seen
// before by its light. Flat colours, low resolution, scaled up crisp. Drawn from the run alone.
import { FW, FH, FLOOR, tileAt, lightOf, hash32 as hash, type Run } from "./dungeon";
import type { Look } from "../../games/look";
import { drawCharacter } from "../../games/sprite";
import { isWinter } from "../../games/season";

export const T = 16, VW = 13, VH = 9; // the view: part of the floor, following you
type RGB = string;
const C = {
  void: "#0b0a0e", wall: "#3e3949", wallTop: "#575066", wallEdge: "#1b1921", floor: "#3a3541", floorLine: "#332f3a",
  rope: "#a7834f", light: "rgba(255,236,190,.10)", stairs: "#15131a", step: "#302c38",
  chest: "#8a5a32", chestDark: "#6a4224", band: "#e2b04a",
  draught: "#d0483a", glass: "#e9dccb", whet: "#8f8a92",
  hat: "#3b4a5c", skin: "#e9b58b", coat: "#d8483a", legs: "#3a3f4a", lamp: "#f3b45c",
};
// little sprites, a character per pixel
const SPRITES: Record<string, { map: string[]; pal: Record<string, RGB> }> = {
  ghost: { map: ["  hhhh  ", " hhhhhh ", "  ssss  ", "  ssss  ", " cccc ll", "ccccccll", " cccc   ", " cccc   ", "  g  g  ", "  g  g  "], pal: { h: "#bcd3f2", s: "#e6f0ff", c: "#9fbde8", g: "#7f9bc7", l: "#fff1c2" } },
  you: { map: ["  hhhh  ", " hhhhhh ", "  ssss  ", "  ssss  ", " cccc ll", "ccccccll", " cccc   ", " cccc   ", "  g  g  ", "  g  g  "], pal: { h: C.hat, s: C.skin, c: C.coat, g: C.legs, l: C.lamp } },
  rat: { map: ["        ", "        ", "        ", "        ", "   rrr  ", "  rrrrre", "t rrrrrr", " tt r r "], pal: { r: "#8b7f74", e: "#1a1a1a", t: "#c9a5a0" } },
  bat: { map: ["        ", "w      w", "ww bb ww", "wwwbbwww", " w bb w ", "   ee   "], pal: { w: "#8c74b0", b: "#5e4a7c", e: "#ff6b6b" } },
  goblin: { map: ["   gg   ", "  gggg  ", " geggeg ", "  gggg  ", "  bbbb  ", " gbbbbg ", "  bbbb  ", "  g  g  "], pal: { g: "#6f9a3f", e: "#f1d24a", b: "#6a4a30" } },
  skeleton: { map: ["  bbbb  ", "  beeb  ", "  bbbb  ", "   bb   ", " bbbbbb ", " b bb b ", "   bb   ", "  b  b  ", "  b  b  "], pal: { b: "#e3dccb", e: "#1d1b22" } },
  spider: { map: ["        ", "l  bb  l", " l bb l ", "llbbbbll", " lbeebl ", "l bbbb l", " l    l "], pal: { b: "#4a3f55", e: "#ff5a5a", l: "#77698a" } },
  ogre: { map: ["  oooo  ", " oeoeoo ", " oooooo ", "oooooooo", "obbbbbbo", "obbbbbbo", " bbbbbb ", " oo  oo ", " oo  oo "], pal: { o: "#8f9a5a", e: "#2a2418", b: "#6b5038" } },
  wraith: { map: ["  wwww  ", " wwwwww ", " weewwe ", " wwwwww ", "wwwwwwww", "wwwwwwww", " wwwwww ", " w ww w ", "w  w  w "], pal: { w: "rgba(176,196,222,.75)", e: "#151520" } },
  warden: { map: ["  kkkk  ", " kkkkkk ", " kekkek ", " kkkkkk ", "aaaaaaaa", "aakkkkaa", " akkkka ", " kk  kk ", " kk  kk "], pal: { k: "#5b5f6b", e: "#f2a33a", a: "#8c919e" } },
  chest: { map: ["          ", " cccccccc ", "cddddddddc", "cbbbbbbbbc", "cccckkcccc", "cccccccccc", "cccccccccc"], pal: { c: C.chest, d: C.chestDark, b: C.band, k: C.band } },
  open: { map: [" dddddddd ", "dccccccccd", "d        d", "cddddddddc", "cccccccccc", "cccccccccc", "cccccccccc"], pal: { c: C.chest, d: C.chestDark } },
  eye: { map: ["  bbbbbb  ", " bbbbbbbb ", "cbbbbbbbbc", "cccckkcccc", "cccckkcccc", "cccccccccc", "cccccccccc"], pal: { c: "#3c3550", b: "#5a4f78", k: "#f6e7a8" } },
  grave: { map: ["  ssss  ", " ssssss ", " sssdss ", " ssddds ", " sssdss ", " ssssss ", "gggggggg"], pal: { s: "#9c97a3", d: "#6d6874", g: "#2a2730" } },
  draught: { map: ["  gg  ", "  gg  ", " rrrr ", "rrrrrr", "rrrrrr", " rrrr "], pal: { g: C.glass, r: C.draught } },
  whetstone: { map: ["        ", "  wwww  ", " wwwwww ", "wwwwwwww"], pal: { w: C.whet } },
};

// how far you see: the lamp's full reach while there's plenty of oil, closing in as it runs low; a
// torch throws its light further
export const reachOf = (r: Run) => r.torch > 0 ? 7 : 2.5 + 3 * Math.min(1, lightOf(r) / 0.75);
export function visible(run: Run, radius = reachOf(run)): Set<string> {
  const out = new Set<string>(), f = run.floor;
  for (let y = 0; y < FH; y++) for (let x = 0; x < FW; x++) {
    const dx = x - run.x, dy = y - run.y;
    if (dx * dx + dy * dy > radius * radius) continue;
    // a straight line from you to it, stopping at the first wall
    const n = Math.max(Math.abs(dx), Math.abs(dy)); let clear = true;
    for (let i = 1; i < n; i++) { const px = Math.round(run.x + dx * i / n), py = Math.round(run.y + dy * i / n); if (tileAt(f, px, py) !== FLOOR) { clear = false; break; } }
    if (clear) out.add(`${x},${y}`);
  }
  return out;
}

export type Ghost = { key: string; by?: string; name: string; steps: { x: number; y: number }[]; end: "down" | "out" | "fell" };
export function createScene(canvas: HTMLCanvasElement) {
  canvas.width = VW * T; canvas.height = VH * T;
  const ctx = canvas.getContext("2d")!;
  ctx.imageSmoothingEnabled = false;
  const rect = (x: number, y: number, w: number, h: number, c: string) => { ctx.fillStyle = c; ctx.fillRect(Math.round(x), Math.round(y), w, h); };
  const sprite = (name: string, tx: number, ty: number, dy = 0, dx = 0, flash = 0) => {
    const s = SPRITES[name]; if (!s) return;
    const w = s.map[0].length, h = s.map.length, ox = tx * T + ((T - w) >> 1) + dx, oy = ty * T + T - 2 - h + dy;
    rect(ox + 1, ty * T + T - 2, w - 2, 1, "rgba(0,0,0,.35)");
    s.map.forEach((row, y) => [...row].forEach((ch, x) => { if (ch !== " ") rect(ox + x, oy + y, 1, 1, s.pal[ch]); }));
    // struck: a white flash over it
    if (flash > 0) { ctx.globalAlpha = flash; s.map.forEach((row, y) => [...row].forEach((ch, x) => { if (ch !== " ") rect(ox + x, oy + y, 1, 1, "#ffffff"); })); ctx.globalAlpha = 1; }
  };

  // ── fighting, shown: you lunge and swing, what you hit flashes and is knocked back, numbers rise,
  // the dead go up in dust; what hits you lunges at you ──
  type Lunge = { dx: number; dy: number; t0: number };
  let youLunge: Lunge | null = null;
  const foeFx = new Map<number, Lunge & { flash: number }>();
  const texts: { x: number; y: number; text: string; color: string; t0: number }[] = [];
  const dust: { x: number; y: number; t0: number }[] = [];
  const slashes: { x: number; y: number; dx: number; dy: number; t0: number }[] = [];
  const ease = (t0: number, now: number, ms: number) => { const k = (now - t0) / ms; return k >= 1 ? 0 : Math.sin(Math.min(1, k) * Math.PI); };
  // you, in your own colours, wearing what you've brought up (the same look as at Stillwater)
  let look: Look | null = null;
  // the shared character (games/sprite.ts), facing the way you last moved, the lamp in your hand
  let facingLeft = false, lastX = -1, myKey = "";
  const dotA = (base: number) => (x: number, y: number, c: string, a = 1) => { ctx.globalAlpha = base * a; ctx.fillStyle = c; ctx.fillRect(Math.round(x), Math.round(y), 1, 1); ctx.globalAlpha = 1; };
  function you(tx: number, ty: number, now: number) {
    if (lastX >= 0 && Math.abs(tx - lastX) > 1e-3) facingLeft = tx < lastX;
    lastX = tx;
    const walking = now < walkingUntil;
    const l = youLunge ? ease(youLunge.t0, now, 200) : 0, ox = youLunge ? Math.round(youLunge.dx * l * 4) : 0, oy = youLunge ? Math.round(youLunge.dy * l * 4) : 0;
    const pts = drawCharacter(dotA(1), Math.round(tx * T) + 3 + ox, Math.round(ty * T) + 1 + oy - (walking && Math.floor(now / 65) % 2 ? 1 : 0), { key: myKey, look: look ?? undefined, pose: "stand", left: facingLeft, now, step: walking ? (Math.floor(now / 130) % 2) as 0 | 1 : undefined });
    const lx = pts.front.x - (facingLeft ? 1 : 0), ly = pts.front.y;
    const torch = !!run && run.torch > 0;
    if (torch) { rect(lx, ly - 1, 1, 5, "#6b4a30"); const fl = Math.floor(now / 120) % 2; rect(lx - 1, ly - 3 - fl, 3, 2, "#f08436"); rect(lx, ly - 4 - fl, 1, 2, "#f8d35e"); }
    else { rect(lx - 1, ly, 3, 1, "#5a4a36"); rect(lx - 1, ly + 1, 3, 2, C.lamp); rect(lx, ly + 1, 1, 1, "#fff0b8"); }
    // a hand-held light (a lantern, a candle) glows too
    const h = look?.wear.hand;
    if (h && /lantern|candle|orb|disc|lamp/.test(h.name)) { const g = ctx.createRadialGradient(pts.back.x + 1, pts.back.y + 1, 0, pts.back.x + 1, pts.back.y + 1, 9); g.addColorStop(0, `rgba(255,240,200,${0.25 + Math.sin(now / 300) * 0.06})`); g.addColorStop(1, "rgba(0,0,0,0)"); ctx.fillStyle = g; ctx.fillRect(pts.back.x - 9, pts.back.y - 9, 20, 20); }
  }
  let winter = isWinter(Date.now() / 1000);
  setInterval(() => { winter = isWinter(Date.now() / 1000); }, 60_000);
  let run: Run | null = null, seen = new Set<string>(), hurtAt = 0, raf = 0;
  // ghosts: people who went through this floor before, walking it again exactly as they did
  let ghosts: Ghost[] = [], heads: { key: string; name: string; x: number; y: number }[] = [];
  let cam: { x: number; y: number } | null = null;
  const view = () => ({ x: Math.round(Math.max(0, Math.min(FW * T - VW * T, cam!.x - (VW * T) / 2 + T / 2))), y: Math.round(Math.max(0, Math.min(FH * T - VH * T, cam!.y - (VH * T) / 2 + T / 2))) });

  // where things are drawn: sliding from square to square rather than jumping, a step at a time
  // (a step takes STEP_MS; anything further than a couple of squares, like a new floor, just jumps)
  const STEP_MS = 130;
  let shown: { x: number; y: number } | null = null, lastNow = 0, walkingUntil = 0;
  const foeShown = new Map<number, { x: number; y: number }>();
  const slide = (p: { x: number; y: number } | null | undefined, tx: number, ty: number, dt: number) => {
    if (!p || Math.abs(p.x - tx) + Math.abs(p.y - ty) > 2.5) return { x: tx, y: ty };
    const d = Math.hypot(tx - p.x, ty - p.y);
    if (d < 1e-3) return { x: tx, y: ty };
    const k = Math.min(1, dt / STEP_MS / d);
    return { x: p.x + (tx - p.x) * k, y: p.y + (ty - p.y) * k };
  };
  function draw(now: number) {
    const dt = lastNow ? Math.min(100, now - lastNow) : 0; lastNow = now;
    if (run) {
      const was = shown; shown = slide(shown, run.x, run.y, dt);
      if (was && (Math.abs(was.x - shown.x) + Math.abs(was.y - shown.y)) > 1e-4) walkingUntil = now + 60;
      for (const m of run.floor.monsters) foeShown.set(m.id, slide(foeShown.get(m.id), m.x, m.y, dt));
    }
    rect(0, 0, canvas.width, canvas.height, C.void);
    if (!run) { raf = requestAnimationFrame(draw); return; }
    const f = run.floor, vis = visible(run);
    const want = { x: (shown?.x ?? run.x) * T, y: (shown?.y ?? run.y) * T };
    if (!cam || Math.abs(cam.x - want.x) + Math.abs(cam.y - want.y) > 8 * T) cam = { ...want };
    cam.x += (want.x - cam.x) * 0.2; cam.y += (want.y - cam.y) * 0.2;
    const o = view();
    ctx.save(); ctx.translate(-o.x, -o.y);
    // each square lit by the lamp by how far it is from you; what's out of reach only remembered, dim
    const reach = reachOf(run);
    const lit = (x: number, y: number) => vis.has(`${x},${y}`) ? Math.max(0.42, 1 - Math.hypot(x - run!.x, y - run!.y) / (reach + 1.5)) : 0.2;
    const shade = (c: number[], b: number) => `rgb(${Math.round(c[0] * b + 26 * b * b)},${Math.round(c[1] * b + 14 * b * b)},${Math.round(c[2] * b)})`;
    for (let y = 0; y < FH; y++) for (let x = 0; x < FW; x++) {
      if (!seen.has(`${x},${y}`)) continue;
      const px = x * T, py = y * T, b = lit(x, y);
      if (tileAt(f, x, y) === FLOOR) {
        const v = (hash(x, y) % 3) * 4;
        rect(px, py, T, T, shade([92 + v, 84 + v, 96 + v], b));
        rect(px, py + T - 1, T, 1, shade([74, 67, 80], b)); rect(px + T - 1, py, 1, T, shade([74, 67, 80], b));
      } else if (tileAt(f, x, y + 1) === FLOOR) {
        // a wall face, seen from the room: a lit top edge, courses of stone, a dark foot
        rect(px, py, T, T, shade([70, 63, 80], b)); rect(px, py, T, 3, shade([118, 108, 130], b));
        rect(px, py + 8, T, 1, shade([56, 50, 64], b)); rect(px + ((x & 1) ? 4 : 11), py + 3, 1, 5, shade([56, 50, 64], b)); rect(px + ((x & 1) ? 10 : 5), py + 9, 1, 5, shade([56, 50, 64], b));
        rect(px, py + T - 2, T, 2, shade([30, 27, 36], b));
      } else rect(px, py, T, T, shade([24, 22, 29], b));
    }
    // the rope down from daylight, and the stairs on
    const rp = f.rope, sp = f.stairs;
    if (seen.has(`${rp.x},${rp.y}`)) { rect(rp.x * T + 2, rp.y * T + 2, T - 4, T - 4, C.light); rect(rp.x * T + 7, rp.y * T - 6, 2, T + 2, C.rope); rect(rp.x * T + 6, rp.y * T + 9, 4, 2, C.rope); }
    if (sp && seen.has(`${sp.x},${sp.y}`)) { const b = lit(sp.x, sp.y); rect(sp.x * T + 2, sp.y * T + 2, T - 4, T - 3, "#0c0b10"); for (let i = 0; i < 3; i++) { rect(sp.x * T + 2, sp.y * T + 3 + i * 4, T - 4 - i * 3, 3, shade([70, 63, 80], b * (1 - i * 0.25))); rect(sp.x * T + 2, sp.y * T + 3 + i * 4, T - 4 - i * 3, 1, shade([120, 110, 132], b * (1 - i * 0.25))); } }
    for (const t of f.things) {
      if (!seen.has(`${t.x},${t.y}`)) continue;
      // graves and opened chests stay where they are; other things only while they're there
      if (t.kind === "grave") sprite("grave", t.x, t.y);
      else if (t.kind === "chest") sprite(t.taken ? "open" : t.id?.endsWith(".eye") ? "eye" : "chest", t.x, t.y);
      else if (!t.taken && vis.has(`${t.x},${t.y}`)) sprite(t.kind, t.x, t.y);
      if (t.kind === "chest" && t.id?.endsWith(".eye") && !t.taken) { const g = ctx.createRadialGradient(t.x * T + 8, t.y * T + 9, 1, t.x * T + 8, t.y * T + 9, 14 + Math.sin(now / 400) * 2); g.addColorStop(0, "rgba(246,231,168,.35)"); g.addColorStop(1, "rgba(246,231,168,0)"); ctx.fillStyle = g; ctx.fillRect(t.x * T - 8, t.y * T - 8, 32, 32); }
    }
    // winter: candles burning on the first floor, by the rope down, left by whoever came before
    if (winter && f.depth === 1) {
      const spots = [[1, 0], [-1, 0], [0, 1], [1, 1], [-1, 1]].map(([dx, dy]) => ({ x: f.rope.x + dx, y: f.rope.y + dy })).filter(p => tileAt(f, p.x, p.y) === FLOOR && seen.has(`${p.x},${p.y}`)).slice(0, 3);
      spots.forEach((p, i) => {
        const cx = p.x * T + 4 + (i * 5) % 8, cy = p.y * T + 9, fl = Math.floor(now / 140 + i) % 2;
        rect(cx, cy, 2, 4, "#efe6cf"); rect(cx, cy + 4, 2, 1, "#b9ad90");
        rect(cx, cy - 2 - fl, 2, 2, "#f8d35e"); rect(cx, cy - 1, 2, 1, "#f08436");
        const g = ctx.createRadialGradient(cx + 1, cy - 1, 0, cx + 1, cy - 1, 12); g.addColorStop(0, "rgba(255,200,110,.22)"); g.addColorStop(1, "rgba(255,200,110,0)"); ctx.fillStyle = g; ctx.fillRect(cx - 12, cy - 13, 26, 26);
      });
    }
    for (const m of f.monsters) if (m.hp > 0 && vis.has(`${m.x},${m.y}`)) {
      const fx = foeFx.get(m.id), l = fx ? ease(fx.t0, now, 220) : 0, fl = fx ? Math.max(0, 1 - (now - fx.t0) / fx.flash) : 0;
      const ms = foeShown.get(m.id) ?? m, mx = Math.round((ms.x - m.x) * T), my = Math.round((ms.y - m.y) * T);
      sprite(m.kind, m.x, m.y, my + (m.awake ? Math.round(Math.sin(now / 180 + m.id) * 0.6) : 0) + (fx ? Math.round(fx.dy * l * 3) : 0), mx + (fx ? Math.round(fx.dx * l * 3) : 0), fl * 0.85);
      if (!m.awake && m.guard) { const k = Math.floor(now / 600) % 3; ctx.fillStyle = "rgba(220,220,235,.8)"; ctx.font = "6px monospace"; ctx.fillText("z", m.x * T + 12 + k, m.y * T + 2 - k * 2); }
    }
    heads = [];
    ghosts.forEach((g, i) => {
      const step = 230, walk = g.steps.length * step, cycle = walk + 2600, t = (now + (hash(g.key) % cycle)) % cycle;
      const k = Math.min(g.steps.length - 1, Math.floor(t / step)), u = Math.min(1, (t % step) / step * 1.6);
      const a = g.steps[k], b = g.steps[Math.min(g.steps.length - 1, k + 1)];
      const x = t < walk ? a.x + (b.x - a.x) * u : g.steps[g.steps.length - 1].x, y = t < walk ? a.y + (b.y - a.y) * u : g.steps[g.steps.length - 1].y;
      if (!seen.has(`${Math.round(x)},${Math.round(y)}`)) return;
      // at the end of the walk: going on down, climbing out, or falling where they fell
      const fade = t < walk ? 1 : Math.max(0, 1 - (t - walk) / 1400);
      if (!fade) return;
      // a cold light of their own
      const gx = x * T + 8, gy = y * T + 9, gl = ctx.createRadialGradient(gx, gy, 1, gx, gy, 13);
      gl.addColorStop(0, `rgba(170,200,255,${0.22 * fade})`); gl.addColorStop(1, "rgba(170,200,255,0)");
      ctx.fillStyle = gl; ctx.fillRect(gx - 13, gy - 13, 26, 26);
      // the same person they were, pale: sinking where they fell, rising where they climbed out
      const dy = t >= walk && g.end === "fell" ? Math.round((1 - fade) * 4) : t >= walk && g.end === "out" ? -Math.round((1 - fade) * 10) : 0;
      const prev = g.steps[Math.max(0, k - 1)];
      drawCharacter(dotA(0.72 * fade * (0.85 + Math.sin(now / 300 + i) * 0.15)), x * T + 3, y * T + 1 + dy, { key: g.by ?? g.key, pose: "stand", ghost: true, left: (b.x < a.x) || (a.x < prev.x && b.x === a.x), now });
      heads.push({ key: g.key, name: g.name, x: (x * T + 8 - o.x) / (VW * T), y: (y * T - o.y) / (VH * T) });
    });
    you(shown?.x ?? run.x, shown?.y ?? run.y, now);
    // the swing: a quick arc of light in front of you
    for (const sl of slashes) {
      const k = (now - sl.t0) / 160; if (k > 1) continue;
      const cx = sl.x * T + 8 + sl.dx * 9, cy = sl.y * T + 8 + sl.dy * 9;
      for (let i = 0; i < 5; i++) { const a = (i / 4 - 0.5) * 1.6 + Math.atan2(sl.dy, sl.dx) + (k - 0.5) * 1.2; rect(cx + Math.cos(a) * 5 - sl.dx * 3, cy + Math.sin(a) * 5 - sl.dy * 3, 1, 1, `rgba(255,245,220,${0.9 * (1 - k)})`); }
    }
    // dust where something died
    for (const d of dust) {
      const k = (now - d.t0) / 500; if (k > 1) continue;
      for (let i = 0; i < 10; i++) { const a = i / 10 * 6.283 + d.x; rect(d.x * T + 8 + Math.cos(a) * k * 9, d.y * T + 10 + Math.sin(a) * k * 6 - k * 4, 1, 1, `rgba(200,190,175,${0.8 * (1 - k)})`); }
    }
    // numbers rising: what you did, and what was done to you
    ctx.font = "bold 7px ui-monospace, Menlo, monospace"; ctx.textAlign = "center";
    for (const t of texts) {
      const k = (now - t.t0) / 900; if (k > 1) continue;
      const x = t.x * T + 8, y = t.y * T + 2 - k * 10;
      ctx.globalAlpha = k < 0.7 ? 1 : 1 - (k - 0.7) / 0.3;
      ctx.fillStyle = "#14121a"; for (const [ox, oy] of [[1, 0], [-1, 0], [0, 1], [0, -1]]) ctx.fillText(t.text, x + ox, y + oy);
      ctx.fillStyle = t.color; ctx.fillText(t.text, x, y);
      ctx.globalAlpha = 1;
    }
    while (texts.length && now - texts[0].t0 > 1000) texts.shift();
    while (dust.length && now - dust[0].t0 > 600) dust.shift();
    while (slashes.length && now - slashes[0].t0 > 200) slashes.shift();
    // the lamp's warm light, flickering a little
    // (a torch: bigger, warmer, and it dances more)
    const torch = run.torch > 0, cx = (shown?.x ?? run.x) * T + 8, cy = (shown?.y ?? run.y) * T + 8;
    const rad = reach * 13.5 + Math.sin(now / 130) * (torch ? 4 : 2) + Math.sin(now / 47) * (torch ? 3 : 1.5);
    const g = ctx.createRadialGradient(cx, cy, 4, cx, cy, rad);
    g.addColorStop(0, torch ? "rgba(255,170,80,.22)" : "rgba(255,196,120,.12)"); g.addColorStop(1, "rgba(255,150,70,0)");
    ctx.fillStyle = g; ctx.fillRect(cx - rad, cy - rad, rad * 2, rad * 2);
    ctx.restore();
    if (now - hurtAt < 320) { ctx.fillStyle = `rgba(200,40,40,${0.28 * (1 - (now - hurtAt) / 320)})`; ctx.fillRect(0, 0, canvas.width, canvas.height); }
    raf = requestAnimationFrame(draw);
  }
  raf = requestAnimationFrame(draw);

  return {
    // show a run; `seen` is everything the lamp has reached on this floor
    show(r: Run | null, s: Set<string>) { run = r; seen = s; },
    setGhosts(g: Ghost[]) { ghosts = g; },
    setLook(l: Look | null, key = "") { look = l; myKey = key; },
    heads: () => heads,
    hurt() { hurtAt = performance.now(); },
    // a swing of yours: at (x, y) from where you stand; dmg 0 is a miss
    swing(from: { x: number; y: number }, at: { x: number; y: number; id: number }, dmg: number, killed: boolean) {
      const now = performance.now(), dx = Math.sign(at.x - from.x), dy = Math.sign(at.y - from.y);
      youLunge = { dx, dy, t0: now }; slashes.push({ x: from.x, y: from.y, dx, dy, t0: now });
      if (dmg > 0) { foeFx.set(at.id, { dx, dy, t0: now + 60, flash: 200 }); texts.push({ x: at.x, y: at.y, text: String(dmg), color: killed ? "#f3b45c" : "#fff3c9", t0: now + 60 }); }
      else texts.push({ x: at.x, y: at.y, text: "miss", color: "#a9a3b5", t0: now + 60 });
      if (killed) dust.push({ x: at.x, y: at.y, t0: now + 120 });
    },
    // something going for you: it lunges, and what it did shows over you
    struck(by: { x: number; y: number; id: number }, you: { x: number; y: number }, dmg: number) {
      const now = performance.now() + 240;
      foeFx.set(by.id, { dx: Math.sign(you.x - by.x), dy: Math.sign(you.y - by.y), t0: now, flash: 1 });
      texts.push({ x: you.x, y: you.y, text: dmg > 0 ? `-${dmg}` : "miss", color: dmg > 0 ? "#ff6b5e" : "#a9a3b5", t0: now + 80 });
    },
    // the square under a point on the canvas (in CSS pixels)
    at(clientX: number, clientY: number) {
      const b = canvas.getBoundingClientRect(), o = cam ? view() : { x: 0, y: 0 };
      return { x: Math.floor(((clientX - b.left) / b.width * VW * T + o.x) / T), y: Math.floor(((clientY - b.top) / b.height * VH * T + o.y) / T) };
    },
    stop() { cancelAnimationFrame(raf); },
  };
}
