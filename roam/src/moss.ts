// Old Mossback, as he's seen: a troll who is part of the landscape. Asleep he's a mossy hillock with a
// birch on it (look twice and it has shoulders, and a nose); up, he's twice a traveller's height, most
// of it shoulders, and the birch comes with him. Built the way the island's rocks and trees are: faceted
// lumps, each face one tone. What he does comes from the rules (sim.ts: MOSS); how it looks is all here.
//
// Two shapes, and a way between them: the standing one can sit down and fold itself to the outline of
// the hill, and at that moment one is put away and the other brought out.
import * as THREE from "three";
import { enhance } from "./gfx";
import { MOSS, U } from "./sim";

const hash = (a: number, b: number) => { const s = Math.sin(a * 127.1 + b * 311.7) * 43758.5453; return s - Math.floor(s); };
const C = (h: string) => new THREE.Color(h);
const GREEN = [C("#4f7d34"), C("#6f9f41"), C("#93bd52")], STONE = [C("#5e5852"), C("#8d867c"), C("#aaa191")], SKIN = [C("#7d776b"), C("#a79e8d"), C("#c9bda4")], LEAF = [C("#7fae48"), C("#a6cb5a"), C("#c6de7a")];
type Face = { x: number; y: number; z: number; up: number; front: number; h: number; h2: number };
type Paint = (c: THREE.Color, f: Face) => void;
const ramp = (c: THREE.Color, set: THREE.Color[], t: number, h: number) => { t = Math.max(0, Math.min(1, t)); if (t < 0.5) c.copy(set[0]).lerp(set[1], t * 2); else c.copy(set[1]).lerp(set[2], t * 2 - 1); c.multiplyScalar(0.9 + 0.2 * h); };
// moss over stone: green on whatever faces the sky, grey where it's steep or low
const mossy = (low = -0.35): Paint => (c, f) => { const m = f.up * 0.9 + (f.y - low) * 0.55 + (f.h - 0.5) * 0.5; if (m > 0.32) ramp(c, GREEN, 0.2 + f.up * 0.5 + f.h2 * 0.4, f.h); else ramp(c, STONE, 0.3 + f.y * 0.3 + f.h2 * 0.4, f.h); };
const stone: Paint = (c, f) => ramp(c, STONE, 0.35 + f.y * 0.25 + f.h2 * 0.35, f.h);
// his hide: grey as rock, lighter on the belly and the face, moss creeping over anything turned up or back
const hide = (moss = 0.5): Paint => (c, f) => { const m = f.up * 0.8 - f.front * 0.45 + (f.h - 0.5) * 0.45 + moss - 0.5; if (m > 0.42) ramp(c, GREEN, 0.15 + f.up * 0.5 + f.h2 * 0.4, f.h); else ramp(c, SKIN, 0.3 + f.front * 0.35 + f.y * 0.15 + f.h2 * 0.25, f.h); };
const face: Paint = (c, f) => ramp(c, SKIN, 0.45 + f.front * 0.3 + f.y * 0.15 + f.h2 * 0.2, f.h);
const leaf: Paint = (c, f) => ramp(c, LEAF, 0.25 + f.up * 0.4 + f.y * 0.2 + f.h2 * 0.3, f.h);
// a faceted lump: a ball pulled out of true a little, each face painted by where it is and which way it's turned
function lump(r: number, detail: number, s: [number, number, number], paint: Paint, seed: number, rough = 0.1) {
  const g = new THREE.IcosahedronGeometry(r, detail), p = g.attributes.position;
  for (let i = 0; i < p.count; i++) {
    const x = p.getX(i), y = p.getY(i), z = p.getZ(i), k = 1 + (hash(Math.round(x * 97) + seed, Math.round(y * 89) * 3 + Math.round(z * 83) * 7) - 0.5) * rough * 2;
    p.setXYZ(i, x * k * s[0], y * k * s[1], z * k * s[2]);
  }
  const col = new Float32Array(p.count * 3), c = new THREE.Color(), a = new THREE.Vector3(), b = new THREE.Vector3(), d = new THREE.Vector3(), n = new THREE.Vector3();
  for (let f = 0; f < p.count; f += 3) {
    a.fromBufferAttribute(p, f); b.fromBufferAttribute(p, f + 1); d.fromBufferAttribute(p, f + 2);
    n.copy(b).sub(a).cross(d.clone().sub(a)).normalize();
    paint(c, { x: (a.x + b.x + d.x) / 3 / (r * s[0]), y: (a.y + b.y + d.y) / 3 / (r * s[1]), z: (a.z + b.z + d.z) / 3 / (r * s[2]), up: n.y, front: n.z, h: hash(f + seed * 13, seed + 5), h2: hash(f * 3 + 1, seed * 7 + 2) });
    for (let k = 0; k < 3; k++) { col[(f + k) * 3] = c.r; col[(f + k) * 3 + 1] = c.g; col[(f + k) * 3 + 2] = c.b; }
  }
  g.setAttribute("color", new THREE.BufferAttribute(col, 3)); g.computeVertexNormals();
  return g;
}
const ease = (x: number) => x <= 0 ? 0 : x >= 1 ? 1 : x * x * (3 - 2 * x);
const mix = (a: number, b: number, t: number) => a + (b - a) * t;
const turn = (from: number, to: number, most: number) => { let d = to - from; while (d > Math.PI) d -= Math.PI * 2; while (d < -Math.PI) d += Math.PI * 2; return from + Math.max(-most, Math.min(most, d)); };

// how long he takes getting up (a shudder through the hill first), sitting down, and settling
const SHUDDER = 0.7, RISE = 2.3, SIT = 2.1, SETTLE = 0.7;
export const MOSS_TALL = 3.9;

export function mossback(heightAt: (x: number, z: number) => number, x: number, z: number) {
  // (lit and shadowed as the land is; whitened in winter, the hill more than the troll who's shaken most of it off)
  const rock = enhance(new THREE.MeshStandardMaterial({ vertexColors: true, flatShading: true, roughness: 0.95 }), { clouds: true, snow: 0.55 });
  const skin = enhance(new THREE.MeshStandardMaterial({ vertexColors: true, flatShading: true, roughness: 0.95 }), { clouds: true, snow: 0.25 });
  const plain = (hex: string, o: THREE.MeshStandardMaterialParameters = {}) => new THREE.MeshStandardMaterial({ color: hex, flatShading: true, roughness: 0.9, ...o });
  const BARK = plain("#ece8dc"), MARK = plain("#3b352f"), STALK = plain("#efe9da"), CAP = plain("#d6463a"), STEM = enhance(plain("#4f8a3c"), { snow: 0.55 }), BELL = plain("#e79ad6", { emissive: new THREE.Color("#5a2a52") }), BLADE = [enhance(plain("#6f9f41"), { snow: 0.6 }), enhance(plain("#8fbf4f"), { snow: 0.6 })], DARK = plain("#2f2a25"), BROW = plain("#4b463f"), TOOTH = plain("#efe7d2");
  const at = <T extends THREE.Object3D>(m: T, px: number, py: number, pz: number, rx = 0, ry = 0, rz = 0) => { m.position.set(px, py, pz); m.rotation.set(rx, ry, rz); return m; };
  const part = (g: THREE.BufferGeometry, mat: THREE.Material, px: number, py: number, pz: number, rx = 0, ry = 0, rz = 0) => { const m = new THREE.Mesh(g, mat); m.castShadow = true; m.receiveShadow = true; return at(m, px, py, pz, rx, ry, rz); };

  // the birch that grows on his back, a few mushrooms, a few flowers: what makes him a hill
  function birch(h = 1.55) {
    const g = new THREE.Group(); g.add(part(new THREE.CylinderGeometry(0.045, 0.085, h, 6), BARK, 0, h / 2, 0));
    for (let i = 0; i < 5; i++) g.add(at(new THREE.Mesh(new THREE.BoxGeometry(0.1, 0.035, 0.05), MARK), (hash(i, 3) - 0.5) * 0.05, 0.25 + i * h * 0.15, 0.05 * (i % 2 ? 1 : -1), 0, hash(i, 9) * 3));
    const crown = new THREE.Group(); g.add(crown);
    for (const [cx, cy, cz, r] of [[0, h + 0.1, 0, 0.42], [0.22, h - 0.28, 0.1, 0.33], [-0.2, h - 0.4, -0.08, 0.3], [0.02, h + 0.48, -0.03, 0.27]]) crown.add(part(lump(r, 1, [1, 0.95, 1], leaf, Math.round(cx * 50 + cy * 9)), rock, cx, cy, cz));
    return g;
  }
  const mushroom = (s = 1) => { const g = new THREE.Group(); g.add(at(new THREE.Mesh(new THREE.CylinderGeometry(0.025 * s, 0.035 * s, 0.14 * s, 6), STALK), 0, 0.07 * s, 0), part(new THREE.SphereGeometry(0.085 * s, 7, 4, 0, Math.PI * 2, 0, Math.PI / 2), CAP, 0, 0.13 * s, 0)); return g; };
  const flower = (s = 1) => { const g = new THREE.Group(); g.add(at(new THREE.Mesh(new THREE.CylinderGeometry(0.012, 0.016, 0.36 * s, 5), STEM), 0, 0.18 * s, 0)); for (let i = 0; i < 4; i++) g.add(at(new THREE.Mesh(new THREE.IcosahedronGeometry(0.045 * s, 0), BELL), (i % 2 ? 0.03 : -0.03) * s, (0.2 + i * 0.065) * s, 0)); return g; };
  const tuft = (s = 1) => { const g = new THREE.Group(); for (let i = 0; i < 5; i++) g.add(at(new THREE.Mesh(new THREE.ConeGeometry(0.035 * s, (0.2 + hash(i, 4) * 0.16) * s, 4), BLADE[i % 2]), (hash(i, 1) - 0.5) * 0.16 * s, 0.1 * s, (hash(i, 2) - 0.5) * 0.16 * s, (hash(i, 6) - 0.5) * 0.5, 0, (hash(i, 7) - 0.5) * 0.5)); return g; };
  type Spot = [string, number, number, number, number];
  const dress = (g: THREE.Group, spots: Spot[]) => { for (const [kind, px, py, pz, s] of spots) g.add(at(kind === "m" ? mushroom(s) : kind === "f" ? flower(s) : tuft(s), px, py, pz)); };

  // ── asleep: the hillock ──
  const hill = new THREE.Group(), mound = new THREE.Group(), grown = new THREE.Group(); hill.add(mound, grown);
  mound.add(part(lump(1.3, 2, [1.28, 0.74, 1.08], mossy(-0.5), 11, 0.07), rock, 0, 0.6, -0.1));                 // the back
  mound.add(part(lump(0.66, 1, [1.05, 0.8, 1.0], mossy(-0.4), 23), rock, -1.06, 0.44, 0.52));                   // a shoulder
  mound.add(part(lump(0.66, 1, [1.05, 0.8, 1.0], mossy(-0.4), 29), rock, 1.06, 0.44, 0.52));                    // the other
  mound.add(part(lump(0.56, 1, [1.08, 0.82, 1.05], mossy(-0.2), 31), rock, 0, 0.42, 1.12, 0.22));               // the head, bowed
  mound.add(part(lump(0.21, 1, [0.85, 0.82, 1.75], stone, 37), rock, 0, 0.2, 1.72, 0.3));                       // the nose, resting on the grass
  mound.add(part(lump(0.42, 1, [1.25, 0.6, 1.2], stone, 41), rock, -0.86, 0.2, 1.36, 0, 0.3));                  // a hand, like a boulder
  mound.add(part(lump(0.42, 1, [1.25, 0.6, 1.2], stone, 43), rock, 0.86, 0.2, 1.36, 0, -0.3));
  for (const s of [-1, 1]) mound.add(at(new THREE.Mesh(new THREE.BoxGeometry(0.16, 0.022, 0.03), DARK), s * 0.2, 0.5, 1.63, 0.2, 0, s * -0.22));   // eyes, shut
  for (const s of [-1, 1]) mound.add(part(lump(0.16, 0, [0.5, 1.2, 0.9], stone, 47 + s), rock, s * 0.58, 0.56, 0.98, 0, 0, s * -0.7));           // ears
  const hillBirch = at(birch(), -0.32, 1.38, -0.28, 0.06, 0.4, 0.12); grown.add(hillBirch);
  dress(grown, [["m", 0.5, 1.4, 0.18, 1.1], ["m", 0.66, 1.3, 0.3, 0.8], ["m", -0.95, 0.93, 0.72, 1], ["f", 0.2, 1.52, -0.42, 1], ["f", 0.84, 1.14, -0.4, 0.9], ["f", -0.62, 1.34, 0.2, 0.9], ["t", 0.05, 1.52, 0.1, 1], ["t", -0.2, 0.86, 1.2, 0.9], ["t", 1.02, 0.95, 0.62, 1], ["t", -0.7, 1.4, -0.3, 1.1], ["t", 0.42, 1.45, -0.2, 1]]);
  // (a few stones round him, which stay where they are whichever he is and whichever way he's turned)
  const ground = new THREE.Group(), cf = Math.cos(MOSS.face), sf = Math.sin(MOSS.face);
  for (const [sx, sz, r, sd] of [[-1.9, 0.9, 0.2, 3], [1.75, 1.2, 0.16, 5], [1.95, -0.2, 0.26, 7], [-1.7, -0.6, 0.22, 9], [0.5, 2.25, 0.13, 13]]) { const wx = x + sx * cf + sz * sf, wz = z - sx * sf + sz * cf; ground.add(part(lump(r, 0, [1.2, 0.7, 1], stone, sd), rock, wx, heightAt(wx, wz) + r * 0.3, wz, 0, MOSS.face)); }

  // ── up: legs, a belly, the hump of his shoulders with everything that grows there, a head, two arms ──
  const troll = new THREE.Group(), body = new THREE.Group(); troll.add(body);
  const legs = [-1, 1].map(s => part(lump(0.44, 1, [1, 1.35, 1.05], hide(0.2), 51 + s), skin, s * 0.56, 0.62, 0));
  const feet = [-1, 1].map(s => part(lump(0.36, 1, [1.15, 0.5, 1.6], stone, 55 + s), rock, s * 0.6, 0.17, 0.22));
  const belly = part(lump(1.12, 2, [1.16, 1.14, 0.98], hide(0.42), 61, 0.06), skin, 0, 1.98, 0.02);
  const hump = part(lump(0.98, 2, [1.56, 0.78, 1.06], hide(0.9), 67, 0.07), skin, 0, 2.86, -0.2);
  const top = new THREE.Group();   // what grows on him
  const trollBirch = at(birch(), -0.5, 3.42, -0.42, -0.1, 0.4, 0.2); top.add(trollBirch);
  dress(top, [["m", 0.62, 3.5, -0.05, 1.1], ["m", 0.8, 3.42, 0.08, 0.8], ["m", -1.15, 3.2, 0.1, 1], ["f", 0.3, 3.58, -0.5, 1], ["f", 1.1, 3.25, -0.4, 0.9], ["t", 0.1, 3.6, -0.15, 1.1], ["t", -0.85, 3.42, -0.3, 1], ["t", 1.2, 3.22, -0.05, 1], ["t", 0.5, 3.52, -0.55, 1], ["t", -0.1, 3.5, -0.75, 1]]);
  const head = new THREE.Group(), glow = new THREE.MeshBasicMaterial({ color: "#ffcf6a" }), AMBER = new THREE.Color("#ffcf6a"), SHUT = new THREE.Color("#2f2a25");
  head.add(part(lump(0.5, 1, [1.08, 0.95, 1.0], face, 71), skin, 0, 0, 0), part(lump(0.2, 1, [0.9, 1.0, 1.9], face, 73), skin, 0, -0.1, 0.5, 0.5));   // and the nose
  const eyes: THREE.Mesh[] = [], brows: THREE.Mesh[] = [];
  for (const s of [-1, 1]) {
    eyes.push(at(new THREE.Mesh(new THREE.SphereGeometry(0.062, 8, 6), glow), s * 0.2, 0.13, 0.43)); brows.push(at(new THREE.Mesh(new THREE.BoxGeometry(0.22, 0.06, 0.08), BROW), s * 0.2, 0.25, 0.42, 0.1, 0, s * 0.1));
    head.add(part(lump(0.17, 0, [0.45, 1.25, 0.9], face, 77 + s), skin, s * 0.55, 0.1, -0.05, 0, 0, s * -0.75), at(new THREE.Mesh(new THREE.ConeGeometry(0.05, 0.14, 5), TOOTH), s * 0.19, -0.27, 0.4, -0.15, 0, 0));   // an ear, and a blunt tooth
  }
  head.add(...eyes, ...brows, at(new THREE.Mesh(new THREE.BoxGeometry(0.52, 0.035, 0.06), DARK), 0, -0.34, 0.37, 0.25));   // the mouth
  // each arm hangs from its shoulder, and ends in a fist like a boulder
  const arms = [-1, 1].map(s => {
    const a = new THREE.Group();
    a.add(part(lump(0.36, 1, [1, 2.0, 1], hide(0.55), 81 + s), skin, s * 0.12, -0.7, 0.05, 0, 0, s * 0.1), part(lump(0.31, 1, [1, 1.7, 1], hide(0.2), 85 + s), skin, s * 0.2, -1.5, 0.22, -0.2), part(lump(0.44, 1, [1.1, 0.95, 1.15], stone, 89 + s), rock, s * 0.22, -2.02, 0.36));
    return a;
  });
  body.add(...legs, ...feet, belly, hump, top, head, ...arms);

  const root = new THREE.Group(); root.add(hill, troll);
  const gy = heightAt(x, z); root.position.set(x, gy - 0.05, z); root.rotation.y = MOSS.face; root.userData.moss = true; troll.visible = false; head.rotation.order = "YXZ";

  // ── where the fists will land: a ring on the ground, laid over whatever shape the ground is, and a low
  // curtain of light standing on it (long grass hides a line on the ground; it doesn't hide that) ──
  const R = MOSS.slam / U, SEG = 72, ring = new THREE.Group();
  const laid = (r0: number, r1: number, rings: number) => {
    const pos: number[] = [], idx: number[] = [];
    for (let j = 0; j <= rings; j++) for (let i = 0; i <= SEG; i++) { const r = mix(r0, r1, j / rings), a = i / SEG * Math.PI * 2, px = x + Math.sin(a) * r, pz = z + Math.cos(a) * r; pos.push(px, heightAt(px, pz) + 0.09, pz); }
    for (let j = 0; j < rings; j++) for (let i = 0; i < SEG; i++) { const a = j * (SEG + 1) + i, b = a + SEG + 1; idx.push(a, a + 1, b, b, a + 1, b + 1); }
    const g = new THREE.BufferGeometry(); g.setAttribute("position", new THREE.Float32BufferAttribute(pos, 3)); g.setIndex(idx); return g;
  };
  const warn = (opacity: number) => new THREE.MeshBasicMaterial({ color: "#ffb45a", transparent: true, opacity, depthWrite: false, side: THREE.DoubleSide, polygonOffset: true, polygonOffsetFactor: -2, polygonOffsetUnits: -2 });
  const edge = new THREE.Mesh(laid(R - 0.2, R, 1), warn(0)), fill = new THREE.Mesh(laid(1.2, R - 0.2, 5), warn(0));
  // (the curtain: bright where it stands on the ring, gone a little above it. Added to what's behind it, so its top simply isn't there)
  const HIGH = 0.75, veil = (() => {
    const pos: number[] = [], col: number[] = [], idx: number[] = [], c = new THREE.Color("#ff9a3c");
    for (let i = 0; i <= SEG; i++) { const a = i / SEG * Math.PI * 2, px = x + Math.sin(a) * R, pz = z + Math.cos(a) * R, y = heightAt(px, pz); pos.push(px, y + 0.03, pz, px, y + HIGH, pz); col.push(c.r, c.g, c.b, 0, 0, 0); }
    for (let i = 0; i < SEG; i++) { const a = i * 2; idx.push(a, a + 2, a + 1, a + 1, a + 2, a + 3); }
    const g = new THREE.BufferGeometry(); g.setAttribute("position", new THREE.Float32BufferAttribute(pos, 3)); g.setAttribute("color", new THREE.Float32BufferAttribute(col, 3)); g.setIndex(idx);
    return new THREE.Mesh(g, new THREE.MeshBasicMaterial({ vertexColors: true, transparent: true, opacity: 0, blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide, fog: false }));
  })();
  edge.renderOrder = fill.renderOrder = 3; veil.renderOrder = 4; ring.add(fill, edge, veil); ring.visible = false; ground.add(ring);

  // ── what he's doing ──
  let goal = 0, since = -99, shown: "hill" | "troll" = "hill", heading = MOSS.face;
  let swatAt = -99, side = 1, windAt = -99, windFor = 2, slamAt = -99, hurtAt = -99, shrugAt = -99, blinkAt = 3;
  const still = { legs: legs.map(l => l.position.clone()), feet: feet.map(f => f.position.clone()), arms: [-1, 1].map(s => new THREE.Vector3(s * 1.36, 2.72, 0.1)) };
  function show(which: "hill" | "troll") { shown = which; grown.visible = which === "hill"; troll.visible = which === "troll"; }

  // the standing shape, posed: `sit` 0 (on his feet) to 1 (sat, folded to the outline of the hill)
  let raised = 0, lowered = 0;
  function pose(now: number, dt: number, sit: number, o: { tired: number; look: number; roused: boolean }) {
    const up = 1 - sit, tired = o.tired * up;
    const breath = Math.sin(now * (o.roused ? 2.4 : 1.15)), b = breath * 0.012 * (1 + tired);
    // fists up (the warning), fists down (they've landed), and the getting back up from it
    const tw = now - windAt, ts = now - slamAt, winding = windAt > slamAt;
    // (each eased toward where it should be, so fists that are called off part way up come down again and don't jump)
    raised += ((winding ? ease(tw / 0.75) : 1 - ease(ts / 0.1)) - raised) * Math.min(1, dt * 24); lowered += ((winding ? 0 : ts < 0.1 ? ease(ts / 0.1) : ts < 0.5 ? 1 : 1 - ease((ts - 0.5) / 1.15)) - lowered) * Math.min(1, dt * 24);
    const raise = raised * up, down = lowered * up;
    const shake = winding ? Math.sin(now * 31) * 0.012 * ease(tw / windFor) * up : 0;
    // a swat: one arm back and up, then down across
    const tq = now - swatAt, swat = tq < 0 || tq > 0.85 ? 0 : tq < 0.12 ? -ease(tq / 0.12) : tq < 0.3 ? mix(-1, 1, ease((tq - 0.12) / 0.18)) : 1 - ease((tq - 0.3) / 0.55);
    const flinch = Math.max(0, 1 - (now - hurtAt) / 0.25) * up;
    const tg = now - shrugAt, shrug = tg < 0 || tg > 1.4 ? 0 : Math.sin(tg / 1.4 * Math.PI) * up;
    // a sway on the way down, when he's had enough
    const sway = Math.sin(sit * Math.PI) * Math.sin(now * 5.2) * 0.05;

    body.position.set(0, -0.14 * down - 0.03 * flinch, -0.06 * flinch);
    body.rotation.set((0.07 + 0.2 * tired - 0.16 * raise + 0.44 * down - 0.05 * flinch + shake) * up + 0.02 * sit, swat * 0.16 * up, sway);
    for (let i = 0; i < 2; i++) {
      const s = i ? 1 : -1;
      legs[i].position.set(mix(still.legs[i].x, s * 0.62, sit), mix(still.legs[i].y, 0.22, sit), mix(0, 0.15, sit)); legs[i].scale.setScalar(mix(1, 0.7, sit));
      feet[i].position.set(mix(still.feet[i].x, s * 0.7, sit), mix(still.feet[i].y, 0.1, sit), mix(0.22, 0.62, sit)); feet[i].scale.setScalar(mix(1, 0.8, sit));
      const mine = side === s ? swat : 0, a = arms[i];
      a.position.set(mix(still.arms[i].x, s * 1.02, sit), mix(still.arms[i].y, 0.45, sit) + 0.16 * shrug + b * 2, mix(0.1, 0.2, sit));
      a.scale.setScalar(mix(1, 0.66, sit));
      a.rotation.set(mix(0.05 * breath + 0.1 * tired - 2.5 * raise - 0.95 * down + (mine < 0 ? 1.75 * mine : -0.2 * mine) - 0.12 * flinch, -1.2, sit), 0, -s * mix(0.28 * raise + 0.1 * shrug + (mine > 0 ? 0.3 * mine : 0), 0.15, sit));
    }
    belly.position.set(0, mix(1.98, 0.72, sit), mix(0.02, -0.1, sit)); belly.scale.set(mix(1 + b, 1.15, sit), mix(1 - b, 0.62, sit), mix(1 + b, 1.1, sit));
    hump.position.set(0, mix(2.86, 0.9, sit) + b, mix(-0.2, -0.15, sit)); hump.scale.set(mix(1, 0.9, sit), mix(1, 0.7, sit), 1);
    // (what grows on him ends up just where it grows on the hill)
    top.position.set(mix(0, 0.18, sit), mix(0, -2.04, sit) + b * up, mix(0, 0.14, sit));
    head.position.set(0, mix(2.98, 0.45, sit) + b - 0.05 * tired, mix(0.62, 1.1, sit)); head.scale.setScalar(mix(1, 0.8, sit));
    head.rotation.set(mix(0.08 + 0.32 * tired - 0.3 * raise + 0.22 * down - 0.1 * flinch, 0.45, sit), (o.look + Math.sin(tg * 9) * 0.35 * shrug) * up, 0);
    // his eyes: bright when he's fresh, half shut when he's worn down, shut when he's sat
    const blink = now - blinkAt; if (blink > 0.16) blinkAt = now + 2.5 + hash(Math.floor(now), 3) * 4;
    const open = Math.max(0.06, (1 - 0.62 * o.tired) * (1 - ease(sit * 1.6)) * (blink > 0 && blink < 0.16 ? 0.1 : 1));
    for (const e of eyes) e.scale.set(1, open, 1);
    for (const br of brows) br.position.y = 0.25 - 0.07 * (1 - open) - 0.03 * raise;
    glow.color.copy(SHUT).lerp(AMBER, Math.min(1, open * 1.3)).multiplyScalar(1 + 0.7 * open * (1 - 0.5 * o.tired));
    trollBirch.rotation.set(-0.1 + 0.16 * sit + Math.sin(now * 1.3) * 0.015 * up, 0.4, 0.2 - 0.08 * sit + (swat * 0.03 + shake * 2) * up);
  }

  return {
    root, ground,
    // is it the troll that's there to be seen (and not the hill)?
    get standing() { return shown === "troll"; },
    // asleep or up: at once (`snap`: as you come upon him), or in his own time
    set(up: boolean, now: number, snap = false) {
      const g = up ? 1 : 0;
      if (snap) { goal = g; since = -99; show(up ? "troll" : "hill"); heading = MOSS.face; windAt = slamAt = swatAt = hurtAt = shrugAt = -99; raised = lowered = 0; return; }
      if (g !== goal) { goal = g; since = now; if (!up) windAt = slamAt - 1; }
    },
    swat(now: number) { swatAt = now; side = -side; },
    wind(now: number, secs: number) { windAt = now; windFor = secs; },
    slam(now: number) { slamAt = now; },
    hurt(now: number) { hurtAt = now; },
    shrug(now: number) { shrugAt = now; windAt = slamAt - 1; },
    // `tired`: 0 fresh, 1 worn right down. `toward`: where the one he's minding is (an angle), or null. What's
    // handed back: "rose" or "sat" on the frame one shape gives way to the other (for dust, and the sound of it)
    // `winding`: do the rules have his fists up? (if they've been called off without coming down: he fell on you first, or lost interest)
    update(now: number, dt: number, o: { tired: number; toward: number | null; roused: boolean; winding: boolean }): "rose" | "sat" | null {
      const t = now - since; let sit = goal ? 0 : 1, turned: "rose" | "sat" | null = null;
      if (!o.winding && windAt > slamAt && now - windAt > 0.2) windAt = slamAt - 1;
      hill.scale.set(1, 1, 1); hill.rotation.set(0, 0, 0);
      if (goal === 1) {
        if (t < SHUDDER) { const k = t / SHUDDER; hill.rotation.z = Math.sin(now * 37) * 0.012 * k; hill.scale.y = 1 + 0.05 * k * k; sit = 1; if (shown !== "hill") show("hill"); }
        else { if (shown === "hill") { show("troll"); turned = "rose"; } sit = 1 - ease((t - SHUDDER) / RISE); }
      } else {
        if (t < SIT) { if (shown !== "troll") show("troll"); sit = ease(t / SIT); }
        else {
          if (shown === "troll") { show("hill"); turned = "sat"; }
          // (the hill settling: a breath out, and then only breathing)
          const k = (t - SIT) / SETTLE; if (k < 1) hill.scale.y = 1 + 0.07 * Math.cos(k * Math.PI * 2.5) * (1 - k) ** 2;
        }
      }
      // As he sits the mound comes up out of the ground round him and closes over him (and as he gets up, sinks back into it)
      const over = shown === "hill" ? 1 : ease((sit - 0.6) / 0.4);
      mound.visible = over > 0; mound.scale.setScalar(mix(0.4, 1, over)); mound.position.y = -0.5 * (1 - over);
      if (shown === "hill") {
        // asleep: he breathes, slowly, and the birch goes with it
        const br = Math.sin(now * 0.85); hill.scale.y *= 1 + 0.012 * br; hill.scale.x = hill.scale.z = 1 - 0.004 * br;
        hillBirch.rotation.z = 0.12 + Math.sin(now * 1.3) * 0.012;
        heading = MOSS.face; ring.visible = false;
      } else {
        // he turns to whoever's at him, slowly; and back to where he sleeps before he sits
        heading = turn(heading, goal && o.toward !== null && sit < 0.2 ? o.toward : MOSS.face, dt * (goal ? 1.5 : 2.5));
        let look = 0; if (o.toward !== null && goal) { look = o.toward - heading; while (look > Math.PI) look -= Math.PI * 2; while (look < -Math.PI) look += Math.PI * 2; look = Math.max(-0.7, Math.min(0.7, look)); }
        pose(now, dt, sit, { tired: o.tired, look, roused: o.roused });
        // the ring: there while his fists are up, quicker and brighter as they're about to come down, gone as they land
        const tw = now - windAt, on = windAt > slamAt && tw < windFor + 0.4 && goal === 1;
        ring.visible = on;
        if (on) {
          const k = Math.min(1, tw / windFor), beat = 0.5 + 0.5 * Math.sin(tw * (7 + 16 * k * k)), come = ease(tw / 0.2);
          (edge.material as THREE.MeshBasicMaterial).opacity = come * (0.55 + 0.4 * beat); (fill.material as THREE.MeshBasicMaterial).opacity = come * (0.06 + 0.2 * k * k);
          (veil.material as THREE.MeshBasicMaterial).opacity = come * (0.2 + 0.2 * k + 0.3 * beat * (0.4 + 0.6 * k));
        }
      }
      root.rotation.y = heading;
      return turned;
    },
  };
}
