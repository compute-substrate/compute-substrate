// Drawing Roam: none of this is saved or checked, so it can be as rich as the device allows. The
// ground is painted once (smooth shores, grass that changes with the wet, sand, deep and shallow
// water); everything else is drawn each frame, sorted so nearer things stand in front.
import * as S from "./sim";
import { drawCharacter } from "../../games/sprite";

export const TS = 24;                       // pixels a tile, before zoom
const W = S.W, H = S.H, U = S.U;
const hash = (x: number, y: number) => { let h = (x * 374761393 + y * 668265263) | 0; h = (h ^ (h >>> 13)) * 1274126177 | 0; return ((h ^ (h >>> 16)) >>> 0) / 4294967296; };
const mix = (a: number[], b: number[], t: number) => a.map((v, i) => v + (b[i] - v) * t);

// ── the ground: painted a chunk at a time, as it comes into view, and kept ──
const CH = 16;                               // tiles a chunk, each way
const chunks = new Map<number, HTMLCanvasElement>();
const DEEP = [22, 58, 92], SHALLOW = [58, 128, 150], FOAM = [190, 222, 222], SAND = [214, 196, 146], SAND_D = [190, 168, 118];
const GRASS = [96, 148, 70], GRASS_L = [128, 170, 82], FOREST = [52, 98, 56], ROCK = [118, 116, 112], ROCK_L = [160, 156, 148];
function paintChunk(kx: number, ky: number): HTMLCanvasElement {
  const w = S.theWorld(), cv = document.createElement("canvas"), N = CH * TS;
  cv.width = N; cv.height = N;
  const g = cv.getContext("2d")!, img = g.createImageData(N, N), d = img.data;
  // elevation and wetness, smoothly between tile centres, so shores curve
  const at = (a: Uint8Array, fx: number, fy: number) => {
    const x0 = Math.max(0, Math.min(W - 1, Math.floor(fx))), y0 = Math.max(0, Math.min(H - 1, Math.floor(fy)));
    const x1 = Math.min(W - 1, x0 + 1), y1 = Math.min(H - 1, y0 + 1), tx = Math.max(0, Math.min(1, fx - x0)), ty = Math.max(0, Math.min(1, fy - y0));
    return (a[y0 * W + x0] * (1 - tx) + a[y0 * W + x1] * tx) * (1 - ty) + (a[y1 * W + x0] * (1 - tx) + a[y1 * W + x1] * tx) * ty;
  };
  const ox = kx * N, oy = ky * N;
  for (let ly = 0; ly < N; ly++) for (let lx = 0; lx < N; lx++) {
    const px = ox + lx, py = oy + ly, fx = px / TS - 0.5, fy = py / TS - 0.5, e = at(w.shade, fx, fy), m = at(w.wet, fx, fy);
    const n = hash(px, py), n2 = hash(px >> 2, py >> 2), n3 = hash(px >> 4, py >> 4);
    let c: number[];
    if (e < 92) {
      c = mix(SHALLOW, DEEP, Math.max(0, Math.min(1, (92 - e) / 40)));
      if (e > 88.5) c = mix(c, FOAM, (e - 88.5) / 3.5 * 0.6);
      c = c.map(v => v + (n2 - 0.5) * 6);
    } else if (e < 104) {
      c = mix(SAND, SAND_D, n2 * 0.5 + (e < 96 ? 0.4 : 0)).map(v => v + (n - 0.5) * 14);
    } else if (e > 218) {
      c = mix(ROCK, ROCK_L, n2 * 0.6 + n3 * 0.4);
      if (n > 0.93) c = c.map(v => v - 24);
    } else {
      const f = Math.max(0, Math.min(1, (m - 120) / 40));
      c = mix(mix(GRASS, GRASS_L, n3 * 0.7), FOREST, f).map(v => v + (n2 - 0.5) * 16 + (n > 0.9 ? 14 : n < 0.06 ? -14 : 0));
      if (hash(px >> 1, py >> 1) > 0.985) c = c.map(v => v + 26);
    }
    const i = (ly * N + lx) * 4;
    d[i] = c[0]; d[i + 1] = c[1]; d[i + 2] = c[2]; d[i + 3] = 255;
  }
  g.putImageData(img, 0, 0);
  // little flowers here and there on the grass
  for (let y = ky * CH; y < (ky + 1) * CH; y++) for (let x = kx * CH; x < (kx + 1) * CH; x++) {
    if (w.tiles[y * W + x] !== S.T.Grass || hash(x, y) > 0.12) continue;
    for (let k = 0; k < 3; k++) { g.fillStyle = ["#f0e6a0", "#f3f0ea", "#e6a0c8"][Math.floor(hash(x + k, y * 7) * 3)]; g.fillRect(x * TS - ox + Math.floor(hash(x * 3 + k, y) * 20) + 2, y * TS - oy + Math.floor(hash(x, y * 3 + k) * 20) + 2, 2, 2); }
  }
  return cv;
}
const chunk = (kx: number, ky: number) => { const k = ky * 100 + kx; let c = chunks.get(k); if (!c) chunks.set(k, c = paintChunk(kx, ky)); return c; };
// paint ahead (during a loading screen): the chunks around a spot
export function paintAround(x: number, y: number) {
  const kx = Math.floor(x / S.U / CH), ky = Math.floor(y / S.U / CH);
  for (let j = -1; j <= 1; j++) for (let i = -1; i <= 1; i++) if (kx + i >= 0 && ky + j >= 0 && kx + i < W / CH && ky + j < H / CH) chunk(kx + i, ky + j);
}
function drawGround(g: CanvasRenderingContext2D, cx: number, cy: number, vw: number, vh: number) {
  const N = CH * TS;
  for (let ky = Math.max(0, Math.floor(cy / N)); ky <= Math.min(H / CH - 1, Math.floor((cy + vh) / N)); ky++)
    for (let kx = Math.max(0, Math.floor(cx / N)); kx <= Math.min(W / CH - 1, Math.floor((cx + vw) / N)); kx++) g.drawImage(chunk(kx, ky), kx * N, ky * N);
}

// ── things standing on the ground ──
type Put = (x: number, y: number, c: string, a?: number) => void;
function tree(g: CanvasRenderingContext2D, x: number, y: number, big: boolean, felled: boolean, t: number, seed: number) {
  // shadow
  g.fillStyle = "rgba(10,30,15,.28)"; g.beginPath(); g.ellipse(x + 4, y + 4, big ? 15 : 11, big ? 7 : 5, 0, 0, Math.PI * 2); g.fill();
  if (felled) { g.fillStyle = "#6b4a2c"; g.beginPath(); g.ellipse(x, y, 6, 4, 0, 0, Math.PI * 2); g.fill(); g.fillStyle = "#c9a26b"; g.beginPath(); g.ellipse(x, y - 1, 4.5, 2.6, 0, 0, Math.PI * 2); g.fill(); return; }
  g.fillStyle = "#5a3d25"; g.fillRect(x - 2.5, y - (big ? 14 : 10), 5, big ? 16 : 12);
  const sway = Math.sin(t / 900 + seed * 6) * 1.2, s = big ? 1.35 : 1, top = y - (big ? 24 : 18);
  const leaf = seed > 0.66 ? ["#2f6b3a", "#3f8446", "#5aa25a"] : seed > 0.33 ? ["#2c5f3c", "#3a7a44", "#529650"] : ["#3a6a2e", "#4f8a38", "#6aa84a"];
  for (const [dx, dy, r, c] of [[-6, 4, 9, 0], [6, 4, 9, 0], [0, -3, 11, 1], [-4, -6, 7, 2], [3, -8, 5, 2]] as const) {
    g.fillStyle = leaf[c]; g.beginPath(); g.arc(x + (dx + sway * (c + 1) / 2) * s, top + dy * s, r * s, 0, Math.PI * 2); g.fill();
  }
}
function herb(g: CanvasRenderingContext2D, x: number, y: number, t: number, seed: number) {
  const bob = Math.sin(t / 600 + seed * 9) * 0.8;
  g.fillStyle = "rgba(10,30,15,.22)"; g.beginPath(); g.ellipse(x, y + 3, 7, 3, 0, 0, Math.PI * 2); g.fill();
  g.fillStyle = "#3e7f3a"; for (const dx of [-4, 0, 4]) { g.beginPath(); g.ellipse(x + dx, y - 2 + bob, 3, 6, dx / 8, 0, Math.PI * 2); g.fill(); }
  g.fillStyle = "#c98cf0"; for (const [dx, dy] of [[-4, -8], [1, -10], [5, -7]]) { g.beginPath(); g.arc(x + dx, y + dy + bob, 2.2, 0, Math.PI * 2); g.fill(); }
}
function fire(g: CanvasRenderingContext2D, x: number, y: number, t: number) {
  const glow = g.createRadialGradient(x, y - 6, 2, x, y - 6, 70 + Math.sin(t / 130) * 4);
  glow.addColorStop(0, "rgba(255,190,90,.45)"); glow.addColorStop(1, "rgba(255,150,60,0)");
  g.fillStyle = glow; g.fillRect(x - 80, y - 86, 160, 160);
  g.fillStyle = "#77736c"; for (let k = 0; k < 8; k++) { const a = k / 8 * Math.PI * 2; g.beginPath(); g.arc(x + Math.cos(a) * 11, y + Math.sin(a) * 6, 3.2, 0, Math.PI * 2); g.fill(); }
  g.fillStyle = "#5a3d25"; g.save(); g.translate(x, y); g.rotate(0.5); g.fillRect(-9, -2, 18, 4); g.rotate(-1); g.fillRect(-9, -2, 18, 4); g.restore();
  for (const [c, h, w] of [["#e8582c", 16, 8], ["#f3a33c", 12, 6], ["#ffe08a", 7, 3]] as const) {
    const f = Math.sin(t / 90 + h) * 2;
    g.fillStyle = c; g.beginPath(); g.moveTo(x - w, y); g.quadraticCurveTo(x - w / 2, y - h / 2, x + f / 2, y - h - f); g.quadraticCurveTo(x + w / 2, y - h / 2, x + w, y); g.fill();
  }
}
function foe(g: CanvasRenderingContext2D, f: S.Foe, x: number, y: number, t: number, moving: boolean, flash: boolean, left: boolean) {
  const k = S.KINDS[f.kind], hurt = f.hp < k.hp;
  g.save(); g.translate(x, y); if (left) g.scale(-1, 1);
  g.fillStyle = "rgba(0,0,0,.25)"; g.beginPath(); g.ellipse(0, 3, f.kind === "bear" ? 14 : 10, 4, 0, 0, Math.PI * 2); g.fill();
  const leg = moving ? Math.sin(t / 70) * 2 : 0;
  if (f.kind === "slime") {
    const sq = 1 + Math.sin(t / 160 + f.id) * 0.12;
    g.fillStyle = flash ? "#fff" : "rgba(110,200,90,.92)"; g.beginPath(); g.ellipse(0, -6 / sq, 10 * sq, 8 / sq, 0, Math.PI, 0); g.lineTo(10 * sq, 0); g.lineTo(-10 * sq, 0); g.fill();
    g.fillStyle = "rgba(255,255,255,.5)"; g.beginPath(); g.ellipse(-4, -9 / sq, 3, 2, -0.4, 0, Math.PI * 2); g.fill();
    g.fillStyle = "#1b2a1a"; g.fillRect(2, -8 / sq, 2, 3); g.fillRect(6, -8 / sq, 2, 3);
  } else {
    const big = f.kind === "bear", body = flash ? "#fff" : big ? "#6b4a32" : "#8a8f96", dark = flash ? "#ddd" : big ? "#4e3524" : "#5f646b";
    const bw = big ? 15 : 12, bh = big ? 9 : 6, hy = big ? -14 : -11;
    g.fillStyle = dark; for (const [lx, ph] of [[-bw + 4, 1], [-bw + 9, -1], [bw - 8, -1], [bw - 3, 1]]) g.fillRect(lx, -4 + ph * leg * 0.5, 3, 6 - ph * leg * 0.3);
    g.fillStyle = body; g.beginPath(); g.ellipse(0, -bh - 2, bw, bh, 0, 0, Math.PI * 2); g.fill();
    g.beginPath(); g.ellipse(bw - 1, hy, big ? 7 : 5.5, big ? 6 : 4.5, 0, 0, Math.PI * 2); g.fill();
    if (!big) { g.beginPath(); g.moveTo(bw + 3, hy - 1); g.lineTo(bw + 10, hy + 1); g.lineTo(bw + 3, hy + 3); g.fill(); g.beginPath(); g.moveTo(-bw, -bh - 2); g.lineTo(-bw - 7, -bh - 6 - Math.sin(t / 120) * 2); g.lineTo(-bw + 1, -bh); g.fill(); }
    g.fillStyle = dark; g.beginPath(); g.moveTo(bw - 3, hy - 4); g.lineTo(bw - 1, hy - (big ? 9 : 9)); g.lineTo(bw + 1, hy - 4); g.fill();
    g.fillStyle = "#f3d36a"; g.fillRect(bw + 1, hy - 2, 2, 2);
  }
  g.restore();
  if (hurt) { g.fillStyle = "rgba(0,0,0,.5)"; g.fillRect(x - 12, y - 30, 24, 4); g.fillStyle = "#e0503c"; g.fillRect(x - 12, y - 30, 24 * f.hp / k.hp, 4); }
}

// floating words and numbers, chips, and arcs: what happened, drawn for a moment
export type Float = { x: number; y: number; text: string; color: string; born: number; big?: boolean };
export type Bit = { x: number; y: number; vx: number; vy: number; color: string; born: number; life: number };
export type Arc = { x: number; y: number; face: number; born: number };

export type View = { s: S.Session; a: number; foesPrev: Map<number, [number, number]>; time: number; floats: Float[]; bits: Bit[]; arcs: Arc[]; flash: Map<number, number>; zoom: number; key: string; look?: any; hover: number | null };
export function draw(g: CanvasRenderingContext2D, cw: number, ch: number, v: View) {
  const s = v.s, w = S.theWorld(), z = v.zoom, t = v.time;
  const lerp = (a: number, b: number) => a + (b - a) * v.a;
  const yx = lerp(s.px, s.x) / U * TS, yy = lerp(s.py, s.y) / U * TS;
  // camera: on you, inside the world
  const vw = cw / z, vh = ch / z;
  const cx = Math.max(0, Math.min(W * TS - vw, yx - vw / 2)), cy = Math.max(0, Math.min(H * TS - vh, yy - vh / 2));
  g.save(); g.scale(z, z); g.translate(-cx, -cy);
  g.fillStyle = "#16384f"; g.fillRect(cx, cy, vw, vh);
  g.imageSmoothingEnabled = true;
  drawGround(g, cx, cy, vw, vh);
  // water moving: soft light lines drifting over the visible water
  const tx0 = Math.max(0, Math.floor(cx / TS)), ty0 = Math.max(0, Math.floor(cy / TS)), tx1 = Math.min(W - 1, Math.ceil((cx + vw) / TS)), ty1 = Math.min(H - 1, Math.ceil((cy + vh) / TS));
  g.strokeStyle = "rgba(220,240,245,.16)"; g.lineWidth = 1.2;
  for (let y = ty0; y <= ty1; y++) for (let x = tx0; x <= tx1; x++) {
    if (w.tiles[y * W + x] !== S.T.Water || hash(x, y) > 0.35) continue;
    const ph = (t / 2400 + hash(y, x)) % 1, px = x * TS + hash(x * 5, y) * 14, py = y * TS + 4 + ph * 16;
    g.globalAlpha = Math.sin(ph * Math.PI); g.beginPath(); g.moveTo(px, py); g.quadraticCurveTo(px + 5, py - 2, px + 10, py); g.stroke();
  }
  g.globalAlpha = 1;
  // everything that stands, drawn top to bottom
  const items: { y: number; draw: () => void }[] = [];
  for (let y = ty0 - 1; y <= ty1 + 2; y++) for (let x = tx0 - 1; x <= tx1 + 1; x++) {
    if (x < 0 || y < 0 || x >= W || y >= H) continue;
    const i = w.treeAt[y * W + x];
    if (i >= 0) items.push({ y: y * TS + TS * 0.8, draw: () => tree(g, x * TS + TS / 2, y * TS + TS * 0.8, w.trees[i].big, s.treeBack[i] > s.tick, t, hash(x, y)) });
  }
  w.herbs.forEach((h, i) => { if (s.herbBack[i] <= s.tick && h.x >= tx0 - 1 && h.x <= tx1 + 1 && h.y >= ty0 - 1 && h.y <= ty1 + 1) items.push({ y: h.y * TS + TS * 0.7, draw: () => herb(g, h.x * TS + TS / 2, h.y * TS + TS * 0.7, t, hash(h.x, h.y)) }); });
  for (const c of w.camps) if (c.x >= tx0 - 4 && c.x <= tx1 + 4 && c.y >= ty0 - 4 && c.y <= ty1 + 4) items.push({ y: c.y * TS + TS / 2, draw: () => fire(g, c.x * TS + TS / 2, c.y * TS + TS * 0.6, t) });
  for (const f of s.foes) {
    if (f.dead) continue;
    const p = v.foesPrev.get(f.id) ?? [f.x, f.y], fx = lerp(p[0], f.x) / U * TS, fy = lerp(p[1], f.y) / U * TS;
    if (fx < cx - 40 || fx > cx + vw + 40 || fy < cy - 40 || fy > cy + vh + 40) continue;
    const moving = p[0] !== f.x || p[1] !== f.y;
    items.push({ y: fy, draw: () => foe(g, f, fx, fy, t, moving, (v.flash.get(f.id) ?? 0) > t, (f.x - p[0]) < 0 || (!moving && s.x < f.x)) });
  }
  // you
  const moving = s.x !== s.px || s.y !== s.py, left = [6, 7, 8].includes(s.face);
  items.push({ y: yy, draw: () => {
    g.fillStyle = "rgba(0,0,0,.25)"; g.beginPath(); g.ellipse(yx, yy + 2, 10, 4, 0, 0, Math.PI * 2); g.fill();
    const P = 2.4, put: Put = (px, py, c, al = 1) => { g.globalAlpha = al; g.fillStyle = c; g.fillRect(yx - 5.5 * P + px * P, yy - 13.5 * P + py * P, P + 0.05, P + 0.05); g.globalAlpha = 1; };
    g.imageSmoothingEnabled = false;
    drawCharacter(put, 0, 0, { key: v.key, look: v.look, pose: "stand", left, now: t, step: moving ? (Math.floor(t / 140) % 2) as 0 | 1 : undefined });
  } });
  items.sort((a, b) => a.y - b.y).forEach(i => i.draw());
  // what's under your finger or pointer
  if (v.hover !== null) {
    const id = v.hover, f = id < s.foes.length ? s.foes[id] : null;
    let hx = 0, hy = 0;
    if (f) { hx = f.x / U * TS; hy = f.y / U * TS; }
    else if (id < s.foes.length + w.trees.length) { const tr = w.trees[id - s.foes.length]; hx = tr.x * TS + TS / 2; hy = tr.y * TS + TS * 0.8; }
    else { const h = w.herbs[id - s.foes.length - w.trees.length]; hx = h.x * TS + TS / 2; hy = h.y * TS + TS * 0.7; }
    g.strokeStyle = "rgba(255,240,200,.7)"; g.lineWidth = 1.5; g.setLineDash([3, 3]); g.beginPath(); g.ellipse(hx, hy + 2, 13, 6, 0, 0, Math.PI * 2); g.stroke(); g.setLineDash([]);
  }
  // swings
  for (const a of v.arcs) {
    const age = (t - a.born) / 180; if (age > 1) continue;
    const ang = Math.atan2([0, -1, -1, 0, 1, 1, 1, 0, -1][a.face], [0, 0, 1, 1, 1, 0, -1, -1, -1][a.face]);
    g.strokeStyle = `rgba(255,255,255,${0.8 * (1 - age)})`; g.lineWidth = 3; g.beginPath(); g.arc(a.x, a.y - 14, 18, ang - 1 + age * 1.4, ang - 0.2 + age * 1.4); g.stroke();
  }
  // chips and leaves
  for (const b of v.bits) {
    const age = (t - b.born) / b.life; if (age > 1) continue;
    const k = (t - b.born) / 1000;
    g.globalAlpha = 1 - age; g.fillStyle = b.color; g.fillRect(b.x + b.vx * k, b.y + b.vy * k + 120 * k * k, 2.5, 2.5);
  }
  g.globalAlpha = 1;
  // words
  g.textAlign = "center";
  for (const f of v.floats) {
    const age = (t - f.born) / (f.big ? 2200 : 1300); if (age > 1) continue;
    g.font = `${f.big ? 700 : 600} ${f.big ? 15 : 12}px -apple-system, "Segoe UI", sans-serif`;
    g.globalAlpha = Math.min(1, (1 - age) * 2); g.lineWidth = 3; g.strokeStyle = "rgba(10,10,14,.75)";
    const y = f.y - 26 - age * 22; g.strokeText(f.text, f.x, y); g.fillStyle = f.color; g.fillText(f.text, f.x, y);
  }
  g.globalAlpha = 1;
  g.restore();
  // the edges a little darker, like light falling off
  const vg = g.createRadialGradient(cw / 2, ch / 2, Math.min(cw, ch) * 0.35, cw / 2, ch / 2, Math.max(cw, ch) * 0.75);
  vg.addColorStop(0, "rgba(0,0,0,0)"); vg.addColorStop(1, "rgba(5,10,20,.42)");
  g.fillStyle = vg; g.fillRect(0, 0, cw, ch);
  return { cx, cy };
}
