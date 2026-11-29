// Things to be seen, and only seen. Now and then a whale blows off one of the island's shores, rolls,
// shows its tail, and once in its passing throws itself clear of the water. Toward evening, some days, a
// white stag walks out of the trees, grazes a while where the woods meet the grass, and goes back in.
// Some nights the stars fall, and most nights one or two do. Like the ships and the sky, all of it goes
// by the clock on the wall, so whoever is on the island at that moment is watching the same whale, the
// same stag, the same star. None of it is in the rules: nothing is gained by seeing any of it, and
// nothing can be done to it. It's there to have been there for.
import * as THREE from "three";
import * as S from "./sim";
import { hash2, paint } from "./gfx";
import { heightAt } from "./land";
import { DAY, type SkyState } from "./sky";

export type Kind = "whale" | "stag" | "stars";
export type Sight = { kind: Kind; day: number; t0: number; dur: number };
const WHALE = 200, STAG = 230;
// What an island day holds (a day is twenty minutes: sky.ts). The whale comes in the morning or about
// noon, the stag in the long afternoon, and is gone by dusk; the stars fall in the middle of the night.
export function sightsOf(day: number): Sight[] {
  const out: Sight[] = [], at = (u: number) => (day + u) * DAY;
  if (hash2(day, 9201) < 0.42) out.push({ kind: "whale", day, t0: at(0.06 + hash2(day, 9202) * 0.24), dur: WHALE });
  if (hash2(day, 9301) < 0.38) out.push({ kind: "stag", day, t0: at(0.46 + hash2(day, 9302) * 0.1), dur: STAG });
  if (hash2(day, 9401) < 0.34) out.push({ kind: "stars", day, t0: at(0.82), dur: 0.13 * DAY });
  return out;
}
// (for a look: how many seconds to set the clock on so that one of that kind is `u` of the way through right now)
export function sightIn(wall: number, kind: Kind, u = 0.3) { for (let d = Math.floor(wall / DAY); ; d++) { const s = sightsOf(d).find(x => x.kind === kind); if (s && s.t0 + s.dur * u >= wall) return s.t0 + s.dur * u - wall; } }

const COMPASS = ["north", "north-east", "east", "south-east", "south", "south-west", "west", "north-west"];
// which way (x, z) lies, by the map: north is up it
const wayOf = (x: number, z: number, points = 8) => COMPASS[(Math.round(Math.atan2(x, -z) / (Math.PI * 2 / points)) + points) % points * (8 / points)];
const ease = (x: number) => x <= 0 ? 0 : x >= 1 ? 1 : x * x * (3 - 2 * x);
const mix = (a: number, b: number, t: number) => a + (b - a) * t;

// ── where the open sea is: each long stretch of the map's edge that's water. A whale keeps to one of them ──
type Sea = { x: number; z: number; ax: number; az: number; nx: number; nz: number; half: number; side: string };
let seaList: Sea[] | null = null;
function seas(): Sea[] {
  if (seaList) return seaList;
  const w = S.theWorld(), wet = (x: number, y: number) => w.tiles[y * S.W + x] === S.T.Water, out: Sea[] = [];
  const runs = (n: number, is: (i: number) => boolean) => { const r: [number, number][] = []; for (let i = 0, a = -1; i <= n; i++) { if (i < n && is(i)) { if (a < 0) a = i; } else if (a >= 0) { if (i - a >= 12) r.push([a, i]); a = -1; } } return r; };
  for (const [a, b] of runs(S.W, i => wet(i, 0))) out.push({ x: (a + b) / 2 - S.W / 2, z: -S.H / 2, ax: 1, az: 0, nx: 0, nz: -1, half: (b - a) / 2, side: "north" });
  for (const [a, b] of runs(S.W, i => wet(i, S.H - 1))) out.push({ x: (a + b) / 2 - S.W / 2, z: S.H / 2, ax: 1, az: 0, nx: 0, nz: 1, half: (b - a) / 2, side: "south" });
  for (const [a, b] of runs(S.H, i => wet(0, i))) out.push({ x: -S.W / 2, z: (a + b) / 2 - S.H / 2, ax: 0, az: 1, nx: -1, nz: 0, half: (b - a) / 2, side: "west" });
  for (const [a, b] of runs(S.H, i => wet(S.W - 1, i))) out.push({ x: S.W / 2, z: (a + b) / 2 - S.H / 2, ax: 0, az: 1, nx: 1, nz: 0, half: (b - a) / 2, side: "east" });
  return seaList = out;
}
// a whale's passing: along one of those shores, a little way out, from one end to the other
export function whaleOf(day: number) {
  const all = seas(), sea = all[Math.floor(hash2(day, 9203) * all.length) % all.length], out = 11 + hash2(day, 9204) * 6, span = Math.min(sea.half * 1.3, 26), way = hash2(day, 9205) < 0.5 ? 1 : -1;
  const cx = sea.x + sea.nx * out, cz = sea.z + sea.nz * out;
  return { side: sea.side, from: new THREE.Vector2(cx - sea.ax * way * span / 2, cz - sea.az * way * span / 2), to: new THREE.Vector2(cx + sea.ax * way * span / 2, cz + sea.az * way * span / 2), leap: 2 + Math.floor(hash2(day, 9206) * 6) };
}

// ── where a stag walks: out where the woods meet the grass, away from the camps, a few steps at a time ──
// (open ground: grass, or a gap in the woods, with no tree on it or beside it, since a stag under the
// branches is a stag nobody sees from above; not built on; and a good way from any fire)
let homes: number[] | null = null, clear: Uint8Array | null = null;
function open(x: number, y: number) {
  if (x < 3 || y < 3 || x >= S.W - 3 || y >= S.H - 3) return false;
  if (!clear) {
    const w = S.theWorld(); clear = new Uint8Array(S.W * S.H);
    for (let ty = 3; ty < S.H - 3; ty++) for (let tx = 3; tx < S.W - 3; tx++) {
      const i = ty * S.W + tx, t = w.tiles[i];
      let ok = (t === S.T.Grass || t === S.T.Forest) && !w.plot[i] && w.camps.every(c => (c.x - tx) ** 2 + (c.y - ty) ** 2 > 49);
      for (let dy = -2; dy <= 2 && ok; dy++) for (let dx = -2; dx <= 2 && ok; dx++) { const k = w.treeAt[(ty + dy) * S.W + tx + dx]; if (k >= 0 && (Math.max(Math.abs(dx), Math.abs(dy)) <= 1 || w.trees[k].big)) ok = false; }
      clear[i] = ok ? 1 : 0;
    }
  }
  return clear[y * S.W + x] === 1;
}
type Walk = { pts: THREE.Vector3[]; stay: number[]; walk: number[]; camp: number; way: string };
let stagWas: { day: number; r: Walk } | null = null;
export function stagOf(day: number): Walk {
  if (stagWas?.day === day) return stagWas.r;
  const w = S.theWorld();
  if (!homes) {
    homes = [];
    // (it comes out where the woods meet the grass: open ground with trees close by, and room to move)
    for (let y = 4; y < S.H - 4; y++) for (let x = 4; x < S.W - 4; x++) {
      if (w.tiles[y * S.W + x] !== S.T.Grass || !open(x, y)) continue;
      let woods = 0, room = 0;
      for (let dy = -3; dy <= 3; dy++) for (let dx = -3; dx <= 3; dx++) { if (w.tiles[(y + dy) * S.W + x + dx] === S.T.Forest) woods++; if (Math.abs(dx) <= 1 && Math.abs(dy) <= 1 && open(x + dx, y + dy)) room++; }
      if (woods >= 5 && room >= 7) homes.push(y * S.W + x);
    }
  }
  const home = homes[Math.floor(hash2(day, 9303) * homes.length) % homes.length], pts: [number, number][] = [[home % S.W, Math.floor(home / S.W)]], stay: number[] = [];
  let a = hash2(day, 9304) * Math.PI * 2;
  for (let step = 0; step < 13; step++) {
    const [x, y] = pts[pts.length - 1];
    let best: [number, number, number] | null = null, bs = -9;
    for (let k = 0; k < 8; k++) for (const len of [3, 2]) {
      const b = k * Math.PI / 4, dx = Math.round(Math.sin(b)), dy = Math.round(-Math.cos(b));
      let clear = true; for (let n = 1; n <= len && clear; n++) clear = open(x + dx * n, y + dy * n);
      if (!clear) continue;
      // (it likes to keep going the way it was, and to stay by the trees)
      const score = hash2(day * 31 + step, k * 2 + len) + 0.7 * Math.cos(b - a) + (len === 3 ? 0.15 : 0);
      if (score > bs) { bs = score; best = [x + dx * len, y + dy * len, b]; }
    }
    if (best) { pts.push([best[0], best[1]]); a = best[2]; } else pts.push([x, y]);
    stay.push(8 + hash2(day, 9320 + step) * 8);
  }
  stay.push(8);
  // the time each stretch takes: stood at a place, then walked to the next. The standing is drawn out or in so the whole comes to its few minutes
  const walk = pts.slice(1).map((p, i) => Math.hypot(p[0] - pts[i][0], p[1] - pts[i][1]) / 1.05), k = (STAG - walk.reduce((n, v) => n + v, 0)) / stay.reduce((n, v) => n + v, 0);
  const world = pts.map(([x, y]) => { const wx = x + 0.5 - S.W / 2, wz = y + 0.5 - S.H / 2; return new THREE.Vector3(wx, heightAt(wx, wz), wz); });
  let camp = 0, cd = Infinity; w.camps.forEach((c, i) => { const d = (c.x - pts[0][0]) ** 2 + (c.y - pts[0][1]) ** 2; if (d < cd) { cd = d; camp = i; } });
  const r: Walk = { pts: world, stay: stay.map(v => v * k), walk, camp, way: wayOf(pts[0][0] - w.camps[camp].x, pts[0][1] - w.camps[camp].y) };
  stagWas = { day, r };
  return r;
}
// where it is `t` seconds in: the place, which way it faces, whether it's walking, and how far its head is down to graze
function stagAt(r: Walk, t: number) {
  let facing = r.pts.length > 1 ? Math.atan2(r.pts[1].x - r.pts[0].x, r.pts[1].z - r.pts[0].z) : 0;
  for (let i = 0; i < r.pts.length; i++) {
    const here = r.pts[i], next = r.pts[i + 1];
    if (t < r.stay[i] || !next) {
      // stood: head up at first, down to graze through the middle (every other stop, it only stands and looks about)
      const u = Math.min(1, t / r.stay[i]), graze = i % 3 === 2 ? 0 : ease(u / 0.22) * (1 - ease((u - 0.8) / 0.2));
      return { at: here, facing, moving: false, graze, u };
    }
    t -= r.stay[i];
    const moved = next.x !== here.x || next.z !== here.z;
    if (moved) facing = Math.atan2(next.x - here.x, next.z - here.z);
    if (t < r.walk[i]) { const u = ease(t / r.walk[i]), x = mix(here.x, next.x, u), z = mix(here.z, next.z, u); return { at: new THREE.Vector3(x, heightAt(x, z), z), facing, moving: true, graze: 0, u }; }
    t -= r.walk[i];
  }
  return { at: r.pts[r.pts.length - 1], facing, moving: false, graze: 0, u: 1 };
}

type Emit = (at: THREE.Vector3, o: { n: number; colors: string[]; speed?: number; up?: number; size?: number; life?: number; gravity?: number; spread?: number; glow?: number }) => void;
export type Told = { begin: (kind: Kind, where: string) => void; blow: (near: number) => void; song: (near: number) => void; splash: (near: number, big: boolean) => void };

export function makeSights(scene: THREE.Scene, o: { mist: Emit; glow: Emit; told: Told }) {
  const flat = (color: THREE.ColorRepresentation, p: THREE.MeshStandardMaterialParameters = {}) => new THREE.MeshStandardMaterial({ color, roughness: 0.8, flatShading: true, ...p });
  const put = <T extends THREE.Object3D>(m: T, x = 0, y = 0, z = 0) => { m.position.set(x, y, z); return m; };
  const mesh = (g: THREE.BufferGeometry, m: THREE.Material, x = 0, y = 0, z = 0) => { const b = put(new THREE.Mesh(g, m), x, y, z); b.castShadow = true; return b; };

  // ── the whale: a long dark back, a pale belly, a small fin, wide flukes. Mostly it's under the water ──
  const whale = new THREE.Group(), hull = new THREE.Group(); whale.add(hull); whale.rotation.order = "YXZ"; whale.visible = false; whale.userData.sight = "whale";
  {
    const rim: [number, number][] = [[0.02, 4.1], [0.5, 3.85], [0.95, 3.2], [1.22, 2.1], [1.3, 0.6], [1.14, -0.9], [0.78, -2.3], [0.42, -3.3], [0.2, -4.0], [0.12, -4.5]];
    const skinM = new THREE.MeshStandardMaterial({ vertexColors: true, roughness: 0.42, flatShading: true }), darkM = flat("#27323f", { roughness: 0.45, side: THREE.DoubleSide });
    // (turned so its length lies along z, nose first; a little flatter than it's wide)
    const body = new THREE.LatheGeometry(rim.map(([r, y]) => new THREE.Vector2(r, y)), 14).rotateX(Math.PI / 2).scale(1, 0.86, 1);
    hull.add(mesh(paint(body.toNonIndexed(), "#c9d2d6", "#27323f", -0.75, -0.05, 0.05), skinM));
    hull.add(mesh(new THREE.ConeGeometry(0.34, 0.5, 4).scale(0.3, 1, 1.5), darkM, 0, 0.98, -1.5));
    const fluke = new THREE.BufferGeometry(); fluke.setAttribute("position", new THREE.Float32BufferAttribute([0, 0, -4.2, 1.9, 0.05, -5.35, 0, 0, -4.85, 0, 0, -4.2, 0, 0, -4.85, -1.9, 0.05, -5.35], 3)); fluke.computeVertexNormals();
    hull.add(mesh(fluke, darkM));
    for (const sx of [-1, 1]) { const fin = mesh(new THREE.SphereGeometry(1, 8, 6).scale(1.5, 0.07, 0.42), darkM, sx * 1.9, -0.5, 1.7); fin.rotation.set(0, sx * 0.45, sx * -0.5); hull.add(fin); }
    whale.traverse(x => { x.userData.sight = "whale"; x.frustumCulled = false; });
    scene.add(whale);
  }
  // rings left on the water where it came up
  const ringM = () => new THREE.MeshBasicMaterial({ color: "#ffffff", transparent: true, opacity: 0, depthWrite: false });
  const rings = [0, 1, 2].map(() => { const m = new THREE.Mesh(new THREE.RingGeometry(0.82, 1, 28).rotateX(-Math.PI / 2), ringM()); m.renderOrder = 3; m.visible = false; m.userData.at = -99; scene.add(m); return m; });
  let ringNext = 0;
  const ringAt = (x: number, z: number, wall: number, big = 1) => { const m = rings[ringNext++ % rings.length]; m.position.set(x, 0.07, z); m.userData.at = wall; m.userData.big = big; };
  // how it lies in the water `ph` seconds into one of its comings-up: how high its middle is, how far its nose is up, how far over it's rolled
  const P = 17;
  function lie(how: "roll" | "tail" | "leap", ph: number) {
    if (how === "leap") {
      if (ph < 1.1) { const u = ease(ph / 1.1); return { y: mix(-5.5, 1.9, Math.sin(u * Math.PI / 2)), pitch: 1.05, roll: 0 }; }
      if (ph < 2.1) { const u = (ph - 1.1) / 1.0; return { y: mix(1.9, 0.1, u * u), pitch: mix(1.05, 0.15, ease(u)), roll: 1.35 * ease(u) }; }
      const u = Math.min(1, (ph - 2.1) / 2.2); return { y: mix(0.1, -4.5, ease(u)), pitch: 0.1, roll: 1.35 };
    }
    const u = ph / 3.6;
    if (how === "roll" || ph < 3.0) return { y: u < 1 ? -1.85 + 1.55 * Math.sin(Math.PI * Math.min(u, how === "tail" ? 0.84 : 1)) : -4.5, pitch: 0.32 - 0.78 * Math.min(1, u), roll: 0 };
    // down for longer: its nose goes under, its tail comes up out of the water and slides in after it
    const d = ph - 3.0, tip = ease(d / 1.5), sink = ease((d - 1.2) / 2.4);
    return { y: mix(-1.08, -1.5, tip) - 6 * sink, pitch: mix(-0.33, -1.12, tip), roll: 0 };
  }

  // ── the stag: white, tall at the shoulder, antlered. Built to stand, to graze, and to walk ──
  const stag = new THREE.Group(); stag.visible = false; stag.userData.sight = "stag";
  const coat = new THREE.MeshStandardMaterial({ color: "#f3f1ea", roughness: 0.85, emissive: "#aebde6", emissiveIntensity: 0.14 }), horn = flat("#e6d9ae", { emissive: "#8a7a4a", emissiveIntensity: 0.2 }), hoof = flat("#4a4038");
  const ball = (r: number, sx = 1, sy = 1, sz = 1) => new THREE.SphereGeometry(r, 12, 8).scale(sx, sy, sz);
  // a stick from one point to another, a little thinner at its far end
  const stick = (a: number[], b: number[], r0: number, r1: number, m: THREE.Material) => { const A = new THREE.Vector3(...a), B = new THREE.Vector3(...b), len = A.distanceTo(B), s = mesh(new THREE.CylinderGeometry(r1, r0, len, 5).translate(0, len / 2, 0), m); s.position.copy(A); s.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), B.sub(A).normalize()); return s; };
  const trunk = new THREE.Group(), neck = put(new THREE.Group(), 0, 1.13, 0.46), head = put(new THREE.Group(), 0, 0.56, 0.41);
  // (deep in the chest, lighter behind; a thick neck with a ruff of longer hair at the throat)
  trunk.add(mesh(ball(0.3, 0.8, 0.9, 2.0), coat, 0, 1.02, 0), mesh(ball(0.24, 0.92, 1.08, 1.1), coat, 0, 1.03, 0.36), mesh(ball(0.22, 0.9, 0.95, 1), coat, 0, 1.05, -0.4), mesh(ball(0.06, 1, 1.3, 1), coat, 0, 1.1, -0.64));
  neck.add(stick([0, -0.1, -0.06], [0, 0.58, 0.39], 0.2, 0.105, coat), mesh(ball(0.15, 0.85, 1.25, 0.9), coat, 0, 0.1, 0.17), head);
  head.add(mesh(ball(0.125, 0.86, 0.92, 1.25), coat, 0, 0.03, 0.06), mesh(ball(0.078, 0.82, 0.8, 1.3), coat, 0, -0.025, 0.23), mesh(ball(0.03), hoof, 0, -0.025, 0.33),
    mesh(ball(0.022), hoof, -0.085, 0.065, 0.11), mesh(ball(0.022), hoof, 0.085, 0.065, 0.11));
  for (const sx of [-1, 1]) {
    const ear = mesh(new THREE.ConeGeometry(0.045, 0.17, 5).translate(0, 0.085, 0), coat, sx * 0.09, 0.09, -0.03); ear.rotation.set(-0.2, 0, sx * -1.05); head.add(ear);
    // an antler: a beam that sweeps up and back, with tines off the front of it
    const k = (p: number[]) => [p[0] * sx, p[1], p[2]];
    const A = [0.055, 0.13, -0.02], B = [0.24, 0.42, -0.14], C = [0.38, 0.74, -0.1], D = [0.33, 1.0, 0.04];
    head.add(stick(k(A), k(B), 0.04, 0.034, horn), stick(k(B), k(C), 0.034, 0.027, horn), stick(k(C), k(D), 0.027, 0.014, horn),
      stick(k([0.09, 0.2, -0.04]), k([0.15, 0.33, 0.18]), 0.027, 0.01, horn), stick(k(B), k([0.36, 0.55, 0.1]), 0.027, 0.01, horn), stick(k(C), k([0.53, 0.88, -0.2]), 0.024, 0.01, horn), stick(k([0.36, 0.87, -0.03]), k([0.47, 1.05, -0.03]), 0.02, 0.009, horn));
  }
  const legs = [[-0.13, 0.4], [0.13, 0.4], [-0.13, -0.42], [0.13, -0.42]].map(([x, z]) => {
    const g = put(new THREE.Group(), x, 0.9, z);
    g.add(stick([0, 0.08, 0], [0, -0.44, 0], 0.09, 0.05, coat), stick([0, -0.42, 0], [0, -0.84, 0], 0.046, 0.034, coat), mesh(new THREE.CylinderGeometry(0.04, 0.046, 0.07, 6), hoof, 0, -0.865, 0));
    trunk.add(g); return g;
  });
  trunk.add(neck); stag.add(trunk);
  stag.traverse(x => { x.userData.sight = "stag"; });
  stag.scale.setScalar(0.9);
  scene.add(stag);
  const stagMats = [coat, horn, hoof];

  // ── falling stars: a few streaks of light, each drawn where the clock says it is ──
  const R = 360, POOL = 5;
  const streaks = [...Array(POOL)].map(() => {
    const g = new THREE.BufferGeometry(); g.setAttribute("position", new THREE.BufferAttribute(new Float32Array(9), 3)); g.setAttribute("color", new THREE.Float32BufferAttribute([0, 0, 0, 1, 1, 1, 1, 1, 1], 3));
    const m = new THREE.Mesh(g, new THREE.MeshBasicMaterial({ vertexColors: true, transparent: true, blending: THREE.AdditiveBlending, depthWrite: false, fog: false, side: THREE.DoubleSide }));
    m.frustumCulled = false; m.visible = false; m.renderOrder = -5; scene.add(m); return m;
  });
  const dir = (az: number, el: number, out: THREE.Vector3) => out.set(Math.sin(az) * Math.cos(el), Math.sin(el), -Math.cos(az) * Math.cos(el));
  const H = new THREE.Vector3(), T = new THREE.Vector3(), Wd = new THREE.Vector3(), V = new THREE.Vector3();
  // one star: where in the sky it starts (az: round from north; el: up from the horizon), how it falls, when, and for how long
  function star(i: number, wall: number, eye: THREE.Vector3, night: number, at: number, life: number, az: number, el: number, dAz: number, dEl: number) {
    const p = (wall - at) / life; if (p <= 0 || p >= 1 || i >= POOL) return false;
    const q = Math.max(0, p - 0.34), m = streaks[i], pos = m.geometry.attributes.position as THREE.BufferAttribute;
    dir(az + dAz * p, el - dEl * p, H).multiplyScalar(R); dir(az + dAz * q, el - dEl * q, T).multiplyScalar(R);
    Wd.copy(H).sub(T).cross(V.copy(H)).normalize().multiplyScalar(R * 0.0026);
    pos.setXYZ(0, eye.x + T.x, eye.y + T.y, eye.z + T.z); pos.setXYZ(1, eye.x + H.x + Wd.x, eye.y + H.y + Wd.y, eye.z + H.z + Wd.z); pos.setXYZ(2, eye.x + H.x - Wd.x, eye.y + H.y - Wd.y, eye.z + H.z - Wd.z); pos.needsUpdate = true;
    (m.material as THREE.MeshBasicMaterial).color.setRGB(0.9, 0.95, 1).multiplyScalar(3.4 * night * Math.sin(Math.PI * p) ** 0.6);
    m.visible = night > 0.05; return true;
  }
  // where the stars fall from, on a night they fall
  const radiant = (day: number) => hash2(day, 9402) * Math.PI * 2;

  // what's already been said and done this visit, so nothing is said twice
  const said = new Set<string>(), did = { up: -1, song: -1, splash: -1, tail: -1 };
  let mote = 0;
  const near = (focus: THREE.Vector3, x: number, z: number, far: number) => Math.max(0, 1 - Math.hypot(focus.x - x, focus.z - z) / far) ** 1.5;

  // `wall`: the clock on the wall, in seconds. `you`: where you stand (the stag lifts its head to anyone close). `quiet`: nothing's said or sounded (you're not out on the island yet)
  function update(wall: number, dt: number, sky: SkyState, eye: THREE.Vector3, focus: THREE.Vector3, you: THREE.Vector3 | null, quiet: boolean) {
    const day = Math.floor(wall / DAY), todays = sightsOf(day);
    const on = (kind: Kind) => { const s = todays.find(x => x.kind === kind); return s && wall >= s.t0 && wall < s.t0 + s.dur ? s : null; };
    const tell = (s: Sight, where: string) => { const k = `${s.kind}${s.day}`; if (quiet || said.has(k) || wall > s.t0 + s.dur - 25) return; said.add(k); o.told.begin(s.kind, where); };

    // the whale
    const ws = on("whale");
    whale.visible = false;
    if (ws) {
      const r = whaleOf(day), t = wall - ws.t0, cyc = Math.floor(t / P), ph = t - cyc * P, last = cyc >= Math.floor(ws.dur / P) - 1;
      const how = cyc === r.leap ? "leap" : cyc % 3 === 2 || last ? "tail" : "roll", l = lie(how, ph), u = t / ws.dur;
      const hx = r.to.x - r.from.x, hz = r.to.y - r.from.y, len = Math.hypot(hx, hz), fwd = how === "leap" ? Math.min(ph, 2.1) * 1.6 : Math.min(ph, 5) * 0.9;
      const x = mix(r.from.x, r.to.x, u) + hx / len * fwd, z = mix(r.from.y, r.to.y, u) + hz / len * fwd;
      whale.position.set(x, l.y, z); whale.rotation.set(-l.pitch, Math.atan2(hx, hz), l.roll); whale.visible = l.y > -4.2;
      tell(ws, `off the ${r.side} shore`);
      const by = near(focus, x, z, 95);
      // it blows as its head comes up; the water closes over it in rings
      if (did.up !== cyc && ph > (how === "leap" ? 0.5 : 0.55) && ph < 3) {
        did.up = cyc; ringAt(x + hx / len * 1.5, z + hz / len * 1.5, wall, how === "leap" ? 1.5 : 1);
        if (how !== "leap") { o.mist(V.set(x + hx / len * 2.3, 0.95, z + hz / len * 2.3), { n: 30, colors: ["#ffffff", "#e6f2f8"], speed: 0.45, up: 5.2, size: 0.34, life: 1.5, gravity: 4.4, spread: 0.3 }); if (!quiet) o.told.blow(by); }
        else { o.mist(V.set(x, 0.3, z), { n: 50, colors: ["#ffffff", "#e6f2f8"], speed: 2.2, up: 3.6, size: 0.36, life: 1.1, gravity: 7, spread: 1.6 }); if (!quiet) o.told.splash(by, false); }
      }
      if (how === "leap" && did.splash !== cyc && ph > 2.15) { did.splash = cyc; ringAt(x, z, wall, 2.6); ringAt(x, z, wall + 0.5, 2); o.mist(V.set(x, 0.3, z), { n: 110, colors: ["#ffffff", "#e6f2f8", "#cfe6f2"], speed: 4.2, up: 5.5, size: 0.42, life: 1.5, gravity: 8, spread: 2.6 }); if (!quiet) o.told.splash(by, true); }
      if (how === "tail" && did.tail !== cyc && ph > 5.3) { did.tail = cyc; ringAt(x, z, wall, 1.2); o.mist(V.set(x, 0.2, z), { n: 26, colors: ["#ffffff", "#e6f2f8"], speed: 1.4, up: 2.2, size: 0.3, life: 0.9, gravity: 7, spread: 0.9 }); }
      // and under the water, between times, it sings
      if (!quiet && did.song !== cyc && cyc % 2 === 0 && ph > 8) { did.song = cyc; o.told.song(by); }
    }
    for (const m of rings) { const a = (wall - m.userData.at) / 3.6; m.visible = a > 0 && a < 1; if (m.visible) { m.scale.setScalar((1.2 + a * 4.2) * (m.userData.big ?? 1)); (m.material as THREE.MeshBasicMaterial).opacity = 0.55 * (1 - a) ** 1.4; } }

    // the stag
    const ss = on("stag");
    stag.visible = false;
    if (ss) {
      const r = stagOf(day), t = wall - ss.t0, p = stagAt(r, t), shown = Math.min(1, t / 3.5, (ss.dur - t) / 3.5);
      stag.visible = true; stag.position.copy(p.at); stag.rotation.y = p.facing;
      for (const m of stagMats) { m.transparent = shown < 1; m.opacity = shown; }
      coat.emissiveIntensity = 0.14 + 0.55 * sky.night;
      // someone close by: its head comes up, and round to look at them
      const dx = you ? you.x - p.at.x : 99, dz = you ? you.z - p.at.z : 99, close = Math.hypot(dx, dz) < 6.5 ? 1 : 0;
      stag.userData.wary = (stag.userData.wary ?? 0) + (close - (stag.userData.wary ?? 0)) * Math.min(1, dt * 3);
      const wary = stag.userData.wary as number, graze = p.graze * (1 - wary);
      let look = Math.atan2(dx, dz) - p.facing; while (look > Math.PI) look -= Math.PI * 2; while (look < -Math.PI) look += Math.PI * 2;
      const about = p.moving ? 0 : Math.sin(wall * 0.5) * 0.5 * (1 - p.graze);
      neck.rotation.x = graze * 2.25 + (p.moving ? 0.12 : 0); head.rotation.x = -graze * 0.85 + 0.25; head.rotation.y = mix(about, Math.max(-1.2, Math.min(1.2, look)), wary);
      trunk.rotation.x = graze * 0.07; trunk.position.y = p.moving ? Math.abs(Math.sin(wall * 5.2)) * 0.03 : 0;
      legs.forEach((g, i) => { g.rotation.x = p.moving ? Math.sin(wall * 5.2 + [0, Math.PI, Math.PI * 0.5, Math.PI * 1.5][i]) * 0.42 : 0; });
      tell(ss, `${r.way} of ${S.CAMP_NAMES[r.camp]}`);
      // a little light comes off it
      mote += dt; if (mote > 0.3 && shown > 0.5) { mote = 0; o.glow(V.set(p.at.x, p.at.y + 0.9, p.at.z), { n: 1, colors: ["#e6ecff", "#ffffff", "#cfe0ff"], speed: 0.12, up: 0.45, size: 0.075, life: 1.9, gravity: -0.15, spread: 1.3, glow: 1.5 + sky.night }); }
    }

    // the stars: a night when they fall has them coming every second or so from one part of the sky; any night has a stray one now and then
    let n = 0;
    const st = todays.find(x => x.kind === "stars");
    if (st && wall > st.t0 - 2 && wall < st.t0 + st.dur + 2) {
      const from = radiant(day), k0 = Math.floor((wall - st.t0) / 0.75);
      for (const k of [k0 - 2, k0 - 1, k0]) {
        if (k < 0 || k * 0.75 > st.dur || hash2(day * 7 + k, 9411) > 0.3 + 0.65 * Math.sin(Math.PI * k * 0.75 / st.dur)) continue;
        if (star(n, wall, eye, sky.night, st.t0 + (k + hash2(k, day + 9412)) * 0.75, 0.6 + hash2(k, day + 9413) * 0.55, from + (hash2(k, day + 9414) - 0.5) * 1.5, 0.12 + hash2(k, day + 9415) * 0.2, (hash2(k, day + 9416) - 0.5) * 0.3, 0.09 + hash2(k, day + 9417) * 0.07)) n++;
      }
      if (sky.night > 0.5) tell(st, `low in the ${wayOf(Math.sin(from), -Math.cos(from), 4)}`);
    }
    const u = wall / DAY - day, k0 = Math.floor((u - 0.79) * DAY / 11);
    for (const k of [k0 - 1, k0]) {
      if (k < 0 || k > 20 || hash2(day * 13 + k, 9421) > 0.13) continue;
      if (star(n, wall, eye, sky.night, (day + 0.79) * DAY + (k + hash2(k, day + 9422)) * 11, 0.7 + hash2(k, day + 9423) * 0.5, hash2(k, day + 9424) * Math.PI * 2, 0.14 + hash2(k, day + 9425) * 0.22, (hash2(k, day + 9426) - 0.5) * 0.4, 0.1 + hash2(k, day + 9427) * 0.07)) n++;
    }
    for (; n < POOL; n++) streaks[n].visible = false;
  }
  return { update, roots: [whale, stag] as THREE.Object3D[], whale, stag };
}
