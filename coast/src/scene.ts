// The coast as a small pixel scene: the shore around a spot, painted once from the world, with the
// moving parts drawn over it each frame (water glinting, foam on the shore, the fire, people fishing,
// the float bobbing, and dipping when something bites). Low resolution, scaled up crisp.
import type { Look } from "../../games/look";
import { drawCharacter } from "../../games/sprite";
import { isWinter } from "../../games/season";
import { W, H, hash32, isWater, LAND, ROCK, SAND, SHALLOWS, REEDS, LEDGE, OPEN, type World } from "./world";

export const T = 16, VW = 22, VH = 13;
type RGB = [number, number, number];
const hex = (h: string): RGB => [parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16)];
const P = {
  deep: hex("#1c3a52"), mid: hex("#23506a"), shallower: hex("#4b97a6"),
  foam: hex("#dcefe8"), glint: hex("#a9dbe2"),
  sand: hex("#d9c38c"), sandDark: hex("#c3a873"), wet: hex("#b39a6a"),
  grass: hex("#6d9a4c"), grassDark: hex("#5b8640"), grassLight: hex("#88b25f"),
  rock: hex("#8d877d"), rockDark: hex("#6b675f"), rockLight: hex("#aaa499"),
  reed: hex("#3e6b45"), reedTip: hex("#b0904f"),
  log: hex("#5b3e2b"), flame1: hex("#f8d35e"), flame2: hex("#f08436"), flame3: hex("#c2461f"),
  skin: hex("#e9b58b"), hat: hex("#3b4a5c"), legs: hex("#3a3f4a"), rod: hex("#6b4a30"), line: hex("#ece6d9"),
  floatR: hex("#d8483a"), floatW: hex("#f3efe6"), cape: hex("#e8c26a"), capeEdge: hex("#9c7a2c"),
  axe: hex("#c9d0d4"), haft: hex("#7a5232"), chip: hex("#e6c98f"), shadow: hex("#4f7537"),
};
// each tree's colours: crown dark, mid and light, and its trunk
const TREE_LOOK: Record<string, { d: RGB; m: RGB; l: RGB; trunk: RGB; mark?: RGB; berry?: RGB }> = {
  birch: { d: hex("#5f9440"), m: hex("#86b955"), l: hex("#b0d77a"), trunk: hex("#ece8dc"), mark: hex("#3a3a36") },
  oak: { d: hex("#2f5f2c"), m: hex("#457c38"), l: hex("#64994a"), trunk: hex("#6b4a30") },
  willow: { d: hex("#5c8a3a"), m: hex("#80ab4c"), l: hex("#a8c96a"), trunk: hex("#6e5a3c") },
  yew: { d: hex("#1f4630"), m: hex("#2d5e3d"), l: hex("#44784f"), trunk: hex("#5a3a2a"), berry: hex("#d8483a") },
};

export type Person = { spot: { x: number; y: number }; self: boolean; color: RGB; key?: string; chop?: boolean; look?: Look };
export const tintRGB = (s: string): RGB => { let h = 0; for (const c of s) h = (h * 31 + c.charCodeAt(0)) >>> 0; const hue = h % 360; return hsl(hue, 0.5, 0.55); };
function hsl(h: number, s: number, l: number): RGB {
  const k = (n: number) => (n + h / 30) % 12, a = s * Math.min(l, 1 - l);
  const f = (n: number) => l - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1)));
  return [Math.round(f(0) * 255), Math.round(f(8) * 255), Math.round(f(4) * 255)];
}

// where someone fishing a spot sits: the nearest dry square to it (not under a tree)
export function standFor(w: World, spot: { x: number; y: number }) {
  let best = { x: spot.x, y: spot.y }, bd = 1e9;
  for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
    const x = spot.x + dx, y = spot.y + dy;
    if (x < 0 || y < 0 || x >= W || y >= H || isWater(w.tile(x, y)) || w.tree(x, y)) continue;
    const d = dx * dx + dy * dy;
    if (d < bd) { bd = d; best = { x, y }; }
  }
  return best;
}

// where someone chopping a tree stands: beside it, to one side if there's room
export function standByTree(w: World, t: { x: number; y: number }) {
  for (const [dx, dy] of [[-1, 0], [1, 0], [0, 1], [-1, 1], [1, 1], [0, -1]]) {
    const x = t.x + dx, y = t.y + dy;
    if (x >= 0 && y >= 0 && x < W && y < H && !isWater(w.tile(x, y)) && !w.tree(x, y)) return { x, y };
  }
  return { x: t.x - 1, y: t.y };
}
export const standOf = (w: World, p: Person) => p.chop ? standByTree(w, p.spot) : standFor(w, p.spot);

export function createScene(canvas: HTMLCanvasElement, w: World) {
  // the whole coast painted once, a pixel at a time
  const big = new ImageData(W * T, H * T);
  const put = (img: ImageData, x: number, y: number, c: RGB) => { if (x < 0 || y < 0 || x >= img.width || y >= img.height) return; const i = (y * img.width + x) * 4; img.data[i] = c[0]; img.data[i + 1] = c[1]; img.data[i + 2] = c[2]; img.data[i + 3] = 255; };
  const r = (x: number, y: number, k = 0) => hash32(x, y, k) / 4294967296;
  // the shape of the shore at pixel level: how much land there is around each point (blended
  // between squares, with a little noise), so shores are rounded and depths shade into each other
  const landAt = (tx: number, ty: number) => (tx < 0 || ty < 0 || tx >= W || ty >= H ? 0 : isWater(w.tile(tx, ty)) ? 0 : 1);
  const sandAt = (tx: number, ty: number) => (w.tile(Math.max(0, Math.min(W - 1, tx)), Math.max(0, Math.min(H - 1, ty))) === SAND ? 1 : 0);
  const distAt = (tx: number, ty: number) => Math.min(8, w.dist(Math.max(0, Math.min(W - 1, tx)), Math.max(0, Math.min(H - 1, ty))));
  const blend = (f: (x: number, y: number) => number, fx: number, fy: number) => {
    const x0 = Math.floor(fx), y0 = Math.floor(fy), u = fx - x0, v = fy - y0;
    const sm = (t: number) => t * t * (3 - 2 * t);
    const a = f(x0, y0), b = f(x0 + 1, y0), c = f(x0, y0 + 1), d = f(x0 + 1, y0 + 1);
    return (a + (b - a) * sm(u)) * (1 - sm(v)) + (c + (d - c) * sm(u)) * sm(v);
  };
  // flat colours, few of them: the shape of the shore does the work, not texture
  for (let py = 0; py < H * T; py++) for (let px = 0; px < W * T; px++) {
    const fx = px / T - 0.5, fy = py / T - 0.5;
    const lnd = blend(landAt, fx, fy) + (r(px >> 2, py >> 2, 5) - 0.5) * 0.1;
    let c: RGB;
    if (lnd > 0.5) {
      const sandy = blend(sandAt, fx, fy) + (r(px >> 2, py >> 2, 6) - 0.5) * 0.2;
      c = lnd < 0.55 ? P.wet : sandy > 0.5 ? P.sand : P.grass;
    } else {
      // water in three bands, with a fine checkered edge where two bands meet
      const d = blend(distAt, fx, fy), edge = (px + py) & 1 ? 0.12 : -0.12;
      c = d + edge < 1.5 ? P.shallower : d + edge < 3.2 ? P.mid : P.deep;
      if (lnd > 0.46) c = P.foam;
    }
    put(big, px, py, c);
  }
  for (let ty = 0; ty < H; ty++) for (let tx = 0; tx < W; tx++) {
    const t = w.tile(tx, ty);
    // now and then a tuft of grass
    if (t === LAND && r(tx, ty, 10) < 0.35) {
      const gx = tx * T + 3 + ((r(tx, ty, 11) * 10) | 0), gy = ty * T + 4 + ((r(tx, ty, 12) * 9) | 0);
      put(big, gx, gy, P.grassDark); put(big, gx + 1, gy - 1, P.grassDark); put(big, gx + 2, gy, P.grassDark);
    }
    // rocky ground: one boulder, sometimes two, lit from the top left
    if (t === ROCK) for (let k = 0; k < 2; k++) {
      if (k && r(tx, ty, 80) < 0.6) continue;
      const cx = tx * T + 4 + r(tx, ty, 81 + k) * 8, cy = ty * T + 5 + r(tx, ty, 83 + k) * 7, rx = 3 + r(tx, ty, 85 + k) * 3, ry = rx * 0.8;
      for (let y = Math.floor(cy - ry - 1); y <= cy + ry + 1; y++) for (let x = Math.floor(cx - rx - 1); x <= cx + rx + 1; x++) {
        const dx = (x - cx) / rx, dy = (y - cy) / ry;
        if (dx * dx + dy * dy > 1) continue;
        put(big, x, y, dx + dy < -0.6 ? P.rockLight : dx + dy > 0.6 ? P.rockDark : P.rock);
      }
    }
    // reeds: a few stems with brown tips
    if (t === REEDS) for (let k = 0; k < 4; k++) {
      const sx = tx * T + 2 + ((r(tx, ty, 30 + k) * 12) | 0), h = 5 + ((r(tx, ty, 40 + k) * 4) | 0), base = ty * T + 13 - ((r(tx, ty, 50 + k) * 4) | 0);
      for (let i = 0; i < h; i++) put(big, sx, base - i, i >= h - 2 ? P.reedTip : P.reed);
    }
    // the ledge: a dark rock just under the surface
    if (t === LEDGE && r(tx, ty, 60) < 0.5) { const lx = tx * T + 4 + ((r(tx, ty, 61) * 7) | 0), ly = ty * T + 5 + ((r(tx, ty, 62) * 6) | 0); for (let i = 0; i < 4; i++) for (let j = 0; j < 2; j++) put(big, lx + i, ly + j, P.mid); }
  }
  // the trees: a trunk, and a crown shaded from the top left, each kind its own shape
  for (const t of w.trees) {
    const L = TREE_LOOK[t.kind.name], cx = t.x * T + 8, base0 = t.y * T + 15, k = r(t.x, t.y, 90);
    const crown = (x: number, y: number, rx: number, ry: number) => {
      for (let py = Math.floor(y - ry); py <= y + ry; py++) for (let px = Math.floor(x - rx); px <= x + rx; px++) {
        const dx = (px - x) / rx, dy = (py - y) / ry, d = dx * dx + dy * dy;
        if (d > 1 - (r(px, py, 91) < 0.25 ? 0.15 : 0)) continue;
        put(big, px, py, dx + dy < -0.55 ? L.l : dx + dy > 0.45 || d > 0.8 ? L.d : L.m);
      }
    };
    // a shadow on the ground
    for (let px = -5; px <= 5; px++) put(big, cx + px, base0, P.shadow);
    if (t.kind.name === "birch") {
      for (let y = base0 - 9; y < base0; y++) { put(big, cx, y, L.trunk); put(big, cx + 1, y, L.trunk); if ((y + t.x) % 3 === 0) put(big, cx + (y & 1), y, L.mark!); }
      crown(cx + 0.5, base0 - 12, 4.5, 5.5);
    } else if (t.kind.name === "oak") {
      for (let y = base0 - 7; y < base0; y++) for (let x = -1; x <= 1; x++) put(big, cx + x, y, L.trunk);
      crown(cx - 2, base0 - 11, 5, 4.5); crown(cx + 3, base0 - 10, 4.5, 4); crown(cx, base0 - 14, 5.5, 4.5);
    } else if (t.kind.name === "willow") {
      for (let y = base0 - 8; y < base0; y++) { put(big, cx, y, L.trunk); put(big, cx + 1, y, L.trunk); }
      crown(cx + 0.5, base0 - 13, 6.5, 4);
      // hanging strands
      for (let i = -6; i <= 6; i += 2) { const len = 5 + ((r(t.x + i, t.y, 92) * 5) | 0); for (let j = 0; j < len; j++) put(big, cx + i + (j > len - 2 && k < 0.5 ? 1 : 0), base0 - 11 + j, j % 3 === 2 ? L.d : L.m); }
    } else {
      for (let y = base0 - 5; y < base0; y++) for (let x = 0; x <= 1; x++) put(big, cx + x, y, L.trunk);
      // a dark cone, layered
      for (let row = 0; row < 15; row++) { const half = Math.round(1 + row * 0.42); for (let x = -half; x <= half + 1; x++) put(big, cx + x, base0 - 20 + row, x < -half + 2 ? L.l : x > half - 1 ? L.d : L.m); }
      for (let i = 0; i < 4; i++) put(big, cx - 3 + ((r(t.x, t.y, 93 + i) * 8) | 0), base0 - 14 + ((r(t.x, t.y, 97 + i) * 10) | 0), L.berry!);
    }
  }
  const base = document.createElement("canvas");
  base.width = big.width; base.height = big.height;
  base.getContext("2d")!.putImageData(big, 0, 0);

  canvas.width = VW * T; canvas.height = VH * T;
  const ctx = canvas.getContext("2d")!;
  ctx.imageSmoothingEnabled = false;
  const px = (x: number, y: number, c: RGB, a = 1) => { ctx.fillStyle = `rgba(${c[0]},${c[1]},${c[2]},${a})`; ctx.fillRect(Math.round(x), Math.round(y), 1, 1); };
  const rect = (x: number, y: number, ww: number, hh: number, c: RGB) => { ctx.fillStyle = `rgb(${c[0]},${c[1]},${c[2]})`; ctx.fillRect(Math.round(x), Math.round(y), ww, hh); };

  let cam = { x: w.fire.x * T, y: w.fire.y * T }, target = { ...cam };
  let people: Person[] = [], picked: { x: number; y: number } | null = null;
  let biteAt = 0, frame = 0, cookAt = -1e9;
  // winter, by this machine's clock (only how it looks; what bites goes by the blocks' clock)
  let winter = isWinter(Date.now() / 1000);
  setInterval(() => { winter = isWinter(Date.now() / 1000); }, 60_000);
  const axeUp = new Map<string, boolean>();
  let knock: ((vol: number) => void) | null = null;
  // where each person's head is on the canvas, as a fraction of its width and height, for names and
  // speech drawn over it
  let heads: { key: string; x: number; y: number; self: boolean }[] = [];

  // a person: the shared character (games/sprite.ts), sitting to fish or standing to chop, facing
  // their water or their tree; a held light glows a little
  const dot = (x: number, y: number, c: string, a = 1) => { ctx.globalAlpha = a; ctx.fillStyle = c; ctx.fillRect(Math.round(x), Math.round(y), 1, 1); ctx.globalAlpha = 1; };
  function glow(p: Person, at: { x: number; y: number }, now: number) {
    const h = p.look?.wear.hand; if (!h || !/lantern|candle|orb|disc|lamp/.test(h.name)) return;
    const g = ctx.createRadialGradient(at.x + 1, at.y + 1, 0, at.x + 1, at.y + 1, 9);
    g.addColorStop(0, `rgba(255,236,180,${0.3 + Math.sin(now / 300) * 0.07})`); g.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = g; ctx.fillRect(at.x - 9, at.y - 9, 20, 20);
  }
  // where a person's head is, in canvas pixels, for names and speech over it
  const topOf = (p: Person) => { const s = standOf(w, p); return { x: s.x * T + 8, y: s.y * T + (p.chop ? 1 : 3) }; };

  // someone chopping: standing beside the tree, swinging an axe; chips fly when a log comes
  function chopper(p: Person, now: number) {
    const s = standByTree(w, p.spot), left = p.spot.x < s.x || (p.spot.x === s.x && hash32(s.x, s.y) % 2 === 0);
    const ox = s.x * T + 3, oy = s.y * T + 1;
    const pts = drawCharacter(dot, ox, oy, { key: p.key ?? "", look: p.look, pose: "stand", left, now });
    glow(p, pts.back, now);
    // the axe: raised, then into the trunk
    const phase = ((now + hash32(s.x, s.y) % 900) / 900) % 1, up = phase < 0.55, dir = left ? -1 : 1;
    // the moment the axe bites: a knock (loud for you, soft for anyone else on screen)
    const k = p.key ?? "", wasUp = axeUp.get(k);
    if (wasUp && !up) knock?.(p.self ? 1 : 0.3);
    axeUp.set(k, up);
    const hand = pts.front, head = up ? { x: hand.x + dir * 1, y: hand.y - 9 } : { x: hand.x + dir * 6, y: hand.y + 1 };
    for (let i = 0; i <= 6; i++) px(hand.x + (head.x - hand.x) * i / 6, hand.y + (head.y - hand.y) * i / 6, P.haft);
    rect(head.x - (left ? 2 : 0), head.y - 1, 3, 3, P.axe);
    const logged = p.self && now - biteAt < 1400;
    if ((!up && phase < 0.62) || logged) {
      const k = logged ? (now - biteAt) / 1400 : 0.3, tx = hand.x + dir * 7, ty = hand.y;
      for (let i = 0; i < (logged ? 8 : 3); i++) px(tx + dir * Math.cos(i * 0.9) * k * 10, ty - Math.sin(i * 1.3 + 0.4) * k * 9 + k * k * 10, P.chip, logged ? 1 - k : 0.9);
    }
  }

  // cooking: you put the rod down, walk to the fire, hold your fish over it a while, and walk back.
  // (Your line stays in the water the whole time: cooking is part of the post, not a stop.)
  const COOK_MS = 6500;
  let cookPos: { x: number; y: number } | null = null;
  function cookWalk(p: Person, now: number) {
    const s = standFor(w, p.spot), t = now - cookAt;
    const home = { x: s.x * T + 3, y: s.y * T + 1 }, fire = { x: (w.fire.x - 1) * T + 4, y: w.fire.y * T - 2 };
    const go = Math.min(1, t / 1300), back = Math.max(0, (t - (COOK_MS - 1300)) / 1300), k = back > 0 ? 1 - back : go;
    const e = k * k * (3 - 2 * k), walking = (go < 1 || back > 0);
    const x = home.x + (fire.x - home.x) * e, y = home.y + (fire.y - home.y) * e - (walking && Math.floor(now / 150) % 2 ? 1 : 0);
    cookPos = { x: x + 5, y };
    drawCharacter(dot, x, y, { key: p.key ?? "", look: p.look, pose: "stand", left: back > 0 ? home.x < fire.x : fire.x < home.x, now });
  }

  // someone fishing: sitting on the shore, facing the water, rod out over it
  function person(p: Person, now: number) {
    if (p.chop) return chopper(p, now);
    if (p.self && now - cookAt < COOK_MS) return cookWalk(p, now);
    const s = standFor(w, p.spot), left = p.spot.x < s.x;
    const pts = drawCharacter(dot, s.x * T + 3, s.y * T + 3, { key: p.key ?? "", look: p.look, pose: "sit", left, now });
    glow(p, pts.back, now);
    // the rod, up and out over the water
    const hand = pts.front, dir = left ? -1 : 1, tip = { x: hand.x + dir * 7, y: hand.y - 10 };
    for (let i = 0; i <= 8; i++) px(hand.x + (tip.x - hand.x) * i / 8, hand.y + (tip.y - hand.y) * i / 8, P.rod);
    // the float on the spot, bobbing; dipping and splashing when something bites
    const bite = p.self && now - biteAt < 1800;
    const fx = p.spot.x * T + 8, fy = p.spot.y * T + 8 + (bite ? (Math.sin(now / 60) > 0 ? 2 : 0) : Math.round(Math.sin(now / 500 + p.spot.x)));
    // the line, sagging a little
    for (let i = 0; i <= 24; i++) { const t = i / 24; px(tip.x + (fx - tip.x) * t, tip.y + (fy - 2 - tip.y) * t + Math.sin(t * Math.PI) * 4, P.line, 0.75); }
    rect(fx, fy - 2, 2, 1, P.floatW); rect(fx, fy - 1, 2, 2, P.floatR);
    if (bite) { const k = ((now - biteAt) / 1800) * 8 + 2; for (let a = 0; a < 16; a++) px(fx + 1 + Math.cos(a / 16 * 6.283) * k, fy + Math.sin(a / 16 * 6.283) * k * 0.5, P.foam, 1 - (now - biteAt) / 1800); }
  }

  function fire(now: number) {
    const x = w.fire.x * T + 4, y = w.fire.y * T + 7;
    rect(x, y + 6, 8, 2, P.log); rect(x + 1, y + 5, 6, 1, P.log);
    const fl = (k: number) => hash32(Math.floor(now / 140), k) / 4294967296;
    // cooking: the fire flares, a fish on a stick over it, and smoke going up
    const cooking = now - cookAt < 6000, flare = cooking ? 3 : 0;
    for (let i = 0; i < 6; i++) {
      const hh = 2 + flare + ((fl(i) * 5) | 0);
      for (let j = 0; j < hh; j++) px(x + 1 + i, y + 5 - j, j > hh - 2 ? P.flame1 : j > 1 ? P.flame2 : P.flame3);
    }
    if (cooking) {
      for (let i = 0; i < 12; i++) px(x - 3 + i, y - 1 - Math.floor(i / 4), P.log); // the stick
      for (let i = 0; i < 5; i++) { px(x + 2 + i, y - 2, P.reedTip); px(x + 3 + i, y - 3, P.reedTip); } // the fish, browning
      for (let k = 0; k < 6; k++) { const t = ((now - cookAt) / 900 + k / 6) % 1; px(x + 4 + Math.sin(t * 6 + k) * 3, y - 6 - t * 22, P.foam, 0.5 * (1 - t)); px(x + 5 + Math.sin(t * 6 + k) * 3, y - 6 - t * 22, P.foam, 0.35 * (1 - t)); }
    }
    // a warm glow
    const g = ctx.createRadialGradient(x + 4, y + 3, 1, x + 4, y + 3, cooking ? 34 : winter ? 32 : 24);
    g.addColorStop(0, "rgba(255,190,90,.28)"); g.addColorStop(1, "rgba(255,170,80,0)");
    ctx.fillStyle = g; ctx.fillRect(x - 24, y - 24, 56, 56);
  }

  function draw(now: number) {
    cam.x += (target.x - cam.x) * 0.12; cam.y += (target.y - cam.y) * 0.12;
    const ox = Math.round(Math.max(0, Math.min(W * T - VW * T, cam.x - (VW * T) / 2 + T / 2)));
    const oy = Math.round(Math.max(0, Math.min(H * T - VH * T, cam.y - (VH * T) / 2 + T / 2)));
    ctx.drawImage(base, ox, oy, VW * T, VH * T, 0, 0, VW * T, VH * T);
    ctx.save(); ctx.translate(-ox, -oy);
    const t0x = Math.floor(ox / T), t0y = Math.floor(oy / T);
    for (let ty = t0y; ty <= t0y + VH; ty++) for (let tx = t0x; tx <= t0x + VW; tx++) {
      const t = w.tile(tx, ty);
      if (!isWater(t)) continue;
      // now and then a glint drifting on the water
      const ph = hash32(tx, ty, 1) / 4294967296;
      if (ph > 0.3) continue;
      const life = (now / 3200 + ph * 3) % 1;
      if (life > 0.3) continue;
      const gx = tx * T + (hash32(tx, ty, 5) % 11) + Math.floor(life * 6), gy = ty * T + (hash32(tx, ty, 9) % 14);
      px(gx, gy, P.glint, 0.8 - life * 2); px(gx + 1, gy, P.glint, 0.8 - life * 2); px(gx + 2, gy, P.glint, 0.5 - life * 1.5);
    }
    fire(now);
    for (const p of people) if (!p.self) person(p, now);
    for (const p of people) if (p.self) person(p, now);
    if (now - cookAt >= COOK_MS) cookPos = null;
    heads = people.filter(p => p.key).map(p => { const t = p.self && cookPos ? cookPos : topOf(p); return { key: p.key!, self: p.self, x: (t.x - ox) / (VW * T), y: (t.y - 2 - oy) / (VH * T) }; });
    if (picked && !people.some(p => p.self)) {
      const blink = Math.floor(now / 500) % 2;
      ctx.strokeStyle = `rgba(255,255,255,${blink ? 0.9 : 0.5})`; ctx.lineWidth = 1;
      ctx.strokeRect(picked.x * T + 0.5, picked.y * T + 0.5, T - 1, T - 1);
    }
    ctx.restore();
    // winter: snow falling over the view, a little settled on the land, and the fire glowing warmer
    if (winter) {
      ctx.fillStyle = "rgba(255,255,255,.06)"; ctx.fillRect(0, 0, canvas.width, canvas.height);
      for (let i = 0; i < 70; i++) {
        const sp = 0.012 + (hash32(i, 1) % 100) / 9000, x0 = hash32(i, 2) % (VW * T), y = ((now * sp + (hash32(i, 3) % (VH * T))) % (VH * T + 6)) - 3;
        const x = (x0 + Math.sin(now / 900 + i) * 4 + VW * T) % (VW * T), big = i % 5 === 0;
        ctx.fillStyle = `rgba(255,255,255,${big ? 0.9 : 0.65})`; ctx.fillRect(Math.round(x), Math.round(y), big ? 2 : 1, big ? 2 : 1);
      }
    }
    frame++;
  }
  let raf = 0;
  const loop = (now: number) => { draw(now); raf = requestAnimationFrame(loop); };
  raf = requestAnimationFrame(loop);

  return {
    // looking at a spot: the view leans out over the water, so you see what you're fishing
    focus(x: number, y: number) {
      if (w.tree(x, y)) { target = { x: x * T, y: y * T }; return; } // a tree: just look at it
      const st = standFor(w, { x, y });
      target = { x: (x + (x - st.x) * 2.5) * T, y: (y + (y - st.y) * 2.5) * T };
    },
    setPeople(p: Person[]) { people = p; },
    pick(p: { x: number; y: number } | null) { picked = p; },
    bite() { biteAt = performance.now(); },
    onKnock(f: (vol: number) => void) { knock = f; },
    // something going on the fire: it flares and smokes a while
    cook() { cookAt = performance.now(); },
    heads: () => heads,
    // the square under a point on the canvas (in CSS pixels)
    at(clientX: number, clientY: number) {
      const b = canvas.getBoundingClientRect();
      const ox = Math.round(Math.max(0, Math.min(W * T - VW * T, cam.x - (VW * T) / 2 + T / 2)));
      const oy = Math.round(Math.max(0, Math.min(H * T - VH * T, cam.y - (VH * T) / 2 + T / 2)));
      return { x: Math.floor(((clientX - b.left) / b.width * VW * T + ox) / T), y: Math.floor(((clientY - b.top) / b.height * VH * T + oy) / T) };
    },
    stop() { cancelAnimationFrame(raf); },
  };
}

// the whole coast, small: for choosing where to go
// water you haven't the level for is shaded over
export function drawMap(canvas: HTMLCanvasElement, w: World, people: Person[], picked: { x: number; y: number } | null, level = 99) {
  const S = 6;
  canvas.width = W * S; canvas.height = H * S;
  const c = canvas.getContext("2d")!;
  const col: Record<number, string> = { [LAND]: "#6d9a4c", [ROCK]: "#8d877d", [SAND]: "#d9c38c", [SHALLOWS]: "#4b97a6", [REEDS]: "#4f8a6c", [LEDGE]: "#337a90", [OPEN]: "#23506a" };
  const need: Record<number, number> = { [SHALLOWS]: 1, [REEDS]: 10, [LEDGE]: 25, [OPEN]: 40 };
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    const t = w.tile(x, y); c.fillStyle = t === OPEN && w.dist(x, y) > 5 ? "#1c3a52" : col[t]; c.fillRect(x * S, y * S, S, S);
    const water = t === OPEN || w.dist(x, y) > 2 ? OPEN : t;
    if (isWater(t) && w.dist(x, y) <= 4 && (need[water] ?? 1) > level) { c.fillStyle = "rgba(10,20,30,.45)"; c.fillRect(x * S, y * S, S, S); if ((x + y) % 2 === 0) { c.fillStyle = "rgba(255,255,255,.08)"; c.fillRect(x * S + 2, y * S + 2, 2, 2); } }
  }
  for (const t of w.trees) { c.fillStyle = TREE_LOOK[t.kind.name].d.length ? `rgb(${TREE_LOOK[t.kind.name].m.join(",")})` : "#2f5f2c"; c.fillRect(t.x * S + 1, t.y * S + 1, S - 2, S - 2); c.fillStyle = "rgba(0,0,0,.25)"; c.fillRect(t.x * S + 1, t.y * S + S - 2, S - 2, 1); }
  c.fillStyle = "#f08436"; c.beginPath(); c.arc(w.fire.x * S + 3, w.fire.y * S + 3, 3, 0, 7); c.fill();
  for (const p of people) { c.fillStyle = p.self ? "#d8483a" : `rgb(${p.color.join(",")})`; c.beginPath(); c.arc(p.spot.x * S + 3, p.spot.y * S + 3, p.self ? 3.5 : 2.6, 0, 7); c.fill(); c.strokeStyle = "#fff"; c.lineWidth = 1; c.stroke(); }
  if (picked) { c.strokeStyle = "#fff"; c.lineWidth = 1.5; c.strokeRect(picked.x * S - 1, picked.y * S - 1, S + 2, S + 2); }
}
