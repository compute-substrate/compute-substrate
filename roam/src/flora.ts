// Everything that grows or lies on the island: four kinds of tree (oak, pine, birch, and oaks turned
// gold and red in a few groves), grass that sways in the gusts and bends away as you walk through,
// flowers, herbs with glowing blooms, mossy rocks, mushrooms, bushes, reeds in the shallows, shells on
// the sand, and a handful of old standing stones on the high ground. Where the trees and herbs are
// comes from the rules; the rest is decoration, and none of it is in the way.
import * as THREE from "three";
import { mergeGeometries } from "three/addons/utils/BufferGeometryUtils.js";
import * as S from "./sim";
import { enhance, paint, hash2 } from "./gfx";
import { heightAt, tileCentre, wetAt, steepAt, groundAt, beyond, fringe } from "./land";
import { onGround, wallAt, insideAt } from "./precinct";

const W = S.W, H = S.H;
const part = (g: THREE.BufferGeometry, low: string, high: string, y0: number, y1: number, rough = 0.08) => paint(g.index ? g.toNonIndexed() : g, low, high, y0, y1, rough);
const ico = (r: number, x: number, y: number, z: number, detail = 1) => new THREE.IcosahedronGeometry(r, detail).translate(x, y, z);

// ── the trees, each kind one shape (trunk and crown together) drawn many times ──
function oak(low: string, high: string) {
  return mergeGeometries([
    part(new THREE.CylinderGeometry(0.09, 0.16, 1.15, 6).translate(0, 0.57, 0), "#402a1a", "#70502f", 0, 1.1),
    part(new THREE.ConeGeometry(0.27, 0.34, 6).translate(0, 0.14, 0), "#3a2618", "#5a3e26", 0, 0.3),
    part(new THREE.CylinderGeometry(0.035, 0.05, 0.5, 5).rotateZ(0.9).translate(0.2, 1.05, 0), "#4a3220", "#6a4a2c", 0.8, 1.3),
    ...[[0, 1.78, 0, 0.78], [0.5, 1.46, 0.12, 0.56], [-0.44, 1.5, -0.2, 0.6], [0.06, 1.5, 0.52, 0.5], [0, 2.24, 0.02, 0.5], [-0.12, 1.42, -0.5, 0.48]].map(([x, y, z, r]) => part(ico(r, x, y, z), low, high, 1.0, 2.6, 0.1)),
  ]);
}
function pine() {
  return mergeGeometries([
    part(new THREE.CylinderGeometry(0.06, 0.11, 1.5, 6).translate(0, 0.75, 0), "#3a2619", "#5e4028", 0, 1.5),
    ...[[0.95, 1.0, 0.98], [0.78, 0.95, 1.52], [0.6, 0.9, 2.02], [0.4, 0.85, 2.52]].map(([r, h, y]) => part(new THREE.ConeGeometry(r, h, 7).translate(0, y, 0), "#143a30", "#4a8f68", 0.5, 3.0, 0.07)),
  ]);
}
function birch() {
  const trunk = new THREE.CylinderGeometry(0.05, 0.085, 1.95, 6, 9).translate(0, 0.97, 0).toNonIndexed();
  const p = trunk.attributes.position, col = new Float32Array(p.count * 3), white = new THREE.Color("#d6d2c6"), dark = new THREE.Color("#3b3733");
  for (let i = 0; i < p.count; i += 3) { const y = (p.getY(i) + p.getY(i + 1) + p.getY(i + 2)) / 3, band = hash2(Math.floor(y * 11), Math.floor(Math.atan2(p.getZ(i), p.getX(i)) * 2)) > 0.72; for (let k = 0; k < 3; k++) col.set((band ? dark : white).toArray(), (i + k) * 3); }
  trunk.setAttribute("color", new THREE.BufferAttribute(col, 3));
  return mergeGeometries([trunk, ...[[0, 2.15, 0, 0.46], [0.3, 1.85, 0.1, 0.36], [-0.28, 1.9, -0.12, 0.38], [0.05, 2.5, 0.05, 0.32], [-0.05, 1.75, 0.3, 0.3]].map(([x, y, z, r]) => part(ico(r, x, y, z), "#62a03a", "#cbe474", 1.5, 2.8, 0.1))]);
}
const KINDS = ["oak", "pine", "birch", "gold", "red"] as const;
type TreeKind = typeof KINDS[number];

export function makeFlora(scene: THREE.Scene, opts: { grass: number }) {
  const w = S.theWorld(), o = new THREE.Object3D(), zero = new THREE.Matrix4().makeScale(0, 0, 0);
  const shapes: Record<TreeKind, THREE.BufferGeometry> = { oak: oak("#2a5f31", "#7fb84e"), pine: pine(), birch: birch(), gold: oak("#a8561c", "#f6bd3e"), red: oak("#7c2a1d", "#ea7438") };
  // which kind each tree is: by the ground it stands on, with a few groves turned to autumn
  const kindOf: TreeKind[] = w.trees.map(t => {
    const r = hash2(t.x * 3 + 1, t.y * 7 + 2), grove = hash2(Math.floor(t.x / 11) + 40, Math.floor(t.y / 11) + 9), forest = w.tiles[t.y * W + t.x] === S.T.Forest;
    if (t.big) return grove > 0.84 ? "gold" : "oak";
    if (grove > 0.84 && r > 0.25) return hash2(Math.floor(t.x / 11), Math.floor(t.y / 11)) > 0.5 ? "gold" : "red";
    return forest ? (r < 0.46 ? "pine" : r < 0.86 ? "oak" : "birch") : (r < 0.42 ? "oak" : r < 0.8 ? "birch" : r < 0.9 ? "pine" : "gold");
  });
  const treeMat = enhance(new THREE.MeshStandardMaterial({ vertexColors: true, roughness: 0.9, flatShading: true }), { wind: 0.011, clouds: true, see: true, snow: 0.5 });
  const base: { p: THREE.Vector3; q: THREE.Quaternion; s: THREE.Vector3; m: THREE.Matrix4 }[] = [];
  const slot = new Int32Array(w.trees.length), meshes = {} as Record<TreeKind, THREE.InstancedMesh>;
  for (const k of KINDS) {
    const ids = w.trees.map((_, i) => i).filter(i => kindOf[i] === k), m = new THREE.InstancedMesh(shapes[k], treeMat, Math.max(1, ids.length));
    m.count = ids.length; m.castShadow = true; m.receiveShadow = true; m.name = "trees"; m.userData.ids = ids; meshes[k] = m; scene.add(m);
    ids.forEach((i, n) => { slot[i] = n; });
  }
  w.trees.forEach((t, i) => {
    const c = tileCentre(t.x, t.y), jx = (hash2(t.x, t.y * 5) - 0.5) * 0.3, jz = (hash2(t.x * 5, t.y) - 0.5) * 0.3;
    const sc = t.big ? 1.18 + hash2(t.y, t.x * 3) * 0.2 : 0.66 + hash2(t.x * 2, t.y) * 0.24;
    o.position.set(c.x + jx, heightAt(c.x + jx, c.y + jz) - 0.04, c.y + jz); o.rotation.set(0, hash2(t.y, t.x) * 6.28, 0); o.scale.set(sc, sc * (0.92 + hash2(t.x, t.y) * 0.2), sc); o.updateMatrix();
    // (what stood on the cathedral's ground was felled to clear it: neither tree nor stump is drawn)
    if (onGround(t.x, t.y)) o.matrix.makeScale(0, 0, 0);
    base.push({ p: o.position.clone(), q: o.quaternion.clone(), s: o.scale.clone(), m: o.matrix.clone() });
    meshes[kindOf[i]].setMatrixAt(slot[i], o.matrix);
    meshes[kindOf[i]].setColorAt(slot[i], new THREE.Color().setHSL(0, 0, 0.86 + hash2(t.x * 7, t.y * 3) * 0.22));
  });
  const stumpG = mergeGeometries([part(new THREE.CylinderGeometry(0.15, 0.2, 0.24, 7).translate(0, 0.12, 0), "#3e2a1a", "#6a4a2c", 0, 0.24), part(new THREE.CylinderGeometry(0.135, 0.135, 0.02, 7).translate(0, 0.245, 0), "#d2b07a", "#d8b884", 0, 1)]);
  const stumps = new THREE.InstancedMesh(stumpG, enhance(new THREE.MeshStandardMaterial({ vertexColors: true, roughness: 1, flatShading: true }), { clouds: true }), w.trees.length);
  for (let i = 0; i < w.trees.length; i++) stumps.setMatrixAt(i, zero);
  stumps.receiveShadow = true; scene.add(stumps);
  const felled = new Uint8Array(w.trees.length);
  function treeState(s: S.Session) {
    const dirty = new Set<THREE.InstancedMesh>();
    for (let i = 0; i < w.trees.length; i++) {
      const down = s.treeBack[i] > s.tick ? 1 : 0;
      if (down === felled[i]) continue;
      felled[i] = down; const m = meshes[kindOf[i]];
      m.setMatrixAt(slot[i], down ? zero : base[i].m); stumps.setMatrixAt(i, down ? base[i].m : zero); dirty.add(m); dirty.add(stumps);
    }
    for (const m of dirty) m.instanceMatrix.needsUpdate = true;
  }
  // a tree shudders when the axe bites, and topples when it's through
  const shakes: { i: number; t0: number }[] = [], falling: { g: THREE.Mesh; t0: number; dir: number }[] = [];
  const shake = (i: number, now: number) => { if (!felled[i]) shakes.push({ i, t0: now }); };
  function fell(i: number, now: number, away: number) {
    const m = new THREE.Mesh(shapes[kindOf[i]], new THREE.MeshStandardMaterial({ vertexColors: true, roughness: 0.9, flatShading: true, transparent: true }));
    m.castShadow = true; m.position.copy(base[i].p); m.quaternion.copy(base[i].q); m.scale.copy(base[i].s); m.userData.q = base[i].q.clone();
    scene.add(m); falling.push({ g: m, t0: now, dir: away });
  }

  // ── grass ──
  const blade = new THREE.BufferGeometry();
  blade.setAttribute("position", new THREE.Float32BufferAttribute([-0.05, 0, 0, 0.05, 0, 0, -0.036, 0.17, 0.02, 0.036, 0.17, 0.02, 0, 0.34, 0.07], 3));
  blade.setAttribute("color", new THREE.Float32BufferAttribute([0.78, 0.8, 0.7, 0.78, 0.8, 0.7, 0.98, 1.0, 0.85, 0.98, 1.0, 0.85, 1.3, 1.3, 1.0], 3));
  blade.setAttribute("normal", new THREE.Float32BufferAttribute([0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0], 3));
  blade.setIndex([0, 1, 2, 1, 3, 2, 2, 3, 4]);
  const grassAt: THREE.Matrix4[] = [], grassC: THREE.Color[] = [], GL = new THREE.Color("#9cc254"), GD = new THREE.Color("#4f8238"), GY = new THREE.Color("#c2c463");
  for (let k = 0; grassAt.length < opts.grass && k < opts.grass * 5; k++) {
    const x = hash2(k, 77) * W - W / 2, z = hash2(91, k) * H - H / 2, t = w.tiles[Math.floor(z + H / 2) * W + Math.floor(x + W / 2)];
    if (t !== S.T.Grass && t !== S.T.Forest) continue;
    const h = heightAt(x, z); if (h < 0.5 || h > 4.1 || steepAt(x, z)) continue;
    { const gx = Math.floor(x + W / 2), gy = Math.floor(z + H / 2); if (wallAt(gx, gy) || insideAt(gx, gy)) continue; }   // (none under the cathedral)
    if (w.camps.some(c => Math.hypot(x - (c.x + 0.5 - W / 2), z - (c.y + 0.5 - H / 2)) < 1.5)) continue;
    const tall = 0.55 + hash2(k, 9) * 0.75 + (hash2(Math.floor(x / 3) + 50, Math.floor(z / 3) + 50) > 0.7 ? 0.6 : 0);
    o.position.set(x, h - 0.03, z); o.rotation.set(0, hash2(k, 3) * 6.28, 0); o.scale.set(1 + hash2(k, 4) * 0.6, tall, 1); o.updateMatrix(); grassAt.push(o.matrix.clone());
    const dry = hash2(Math.floor(x / 5) + 20, Math.floor(z / 5) + 20);
    grassC.push(GL.clone().lerp(GD, Math.max(0, Math.min(1, (wetAt(x, z) - 112) / 46))).lerp(GY, dry > 0.75 ? 0.45 : 0).offsetHSL(0, 0, (hash2(k, 2) - 0.5) * 0.07));
  }
  // and on the turf that runs a little past the map's edge (land.ts), so the grass doesn't stop along a ruler
  for (let k = 0, put = 0; put < Math.min(7000, opts.grass * 0.09) && k < 60000; k++) {
    const side = Math.floor(hash2(k, 401) * 4), along = hash2(k, 402), bx = side < 2 ? along * W - W / 2 : side === 2 ? -W / 2 : W / 2, bz = side < 2 ? (side ? H / 2 : -H / 2) : along * H - H / 2;
    const d = 0.03 + hash2(k, 403) * fringe(bx, bz), x = side < 2 ? bx : bx + (side === 2 ? -d : d), z = side < 2 ? bz + (side ? d : -d) : bz;
    if (beyond(x, z).rock < 0.8) continue;
    const h = groundAt(x, z), t = w.tiles[Math.max(0, Math.min(H - 1, Math.floor(bz + H / 2))) * W + Math.max(0, Math.min(W - 1, Math.floor(bx + W / 2)))];
    if (h < 0.5 || h > 4.4 || (t !== S.T.Grass && t !== S.T.Forest)) continue;
    o.position.set(x, h - 0.03, z); o.rotation.set(0, hash2(k, 404) * 6.28, 0); o.scale.set(1 + hash2(k, 405) * 0.6, 0.55 + hash2(k, 406) * 0.75, 1); o.updateMatrix(); grassAt.push(o.matrix.clone()); put++;
    grassC.push(GL.clone().lerp(GD, Math.max(0, Math.min(1, (wetAt(x, z) - 112) / 46))).offsetHSL(0, 0, (hash2(k, 407) - 0.5) * 0.07));
  }
  const grass = new THREE.InstancedMesh(blade, enhance(new THREE.MeshStandardMaterial({ vertexColors: true, side: THREE.DoubleSide, roughness: 1 }), { wind: 0.24, bend: true, clouds: true, up: true, snow: 0.8 }), grassAt.length);
  grassAt.forEach((m, i) => { grass.setMatrixAt(i, m); grass.setColorAt(i, grassC[i]); });
  grass.receiveShadow = true; grass.frustumCulled = false; scene.add(grass);
  const setGrass = (f: number) => { grass.count = Math.floor(grassAt.length * Math.max(0.15, Math.min(1, f))); };

  // a scattering helper for the small things: one shape, many places
  function scatter(geo: THREE.BufferGeometry, mat: THREE.Material, places: { x: number; z: number; s?: number; y?: number; c?: THREE.Color; tilt?: number }[], shadow = false) {
    const m = new THREE.InstancedMesh(geo, mat, Math.max(1, places.length)); m.count = places.length;
    places.forEach((pl, i) => { o.position.set(pl.x, heightAt(pl.x, pl.z) + (pl.y ?? 0), pl.z); o.rotation.set((pl.tilt ?? 0) * (hash2(i, 5) - 0.5), hash2(i, 8) * 6.28, (pl.tilt ?? 0) * (hash2(i, 6) - 0.5)); o.scale.setScalar(pl.s ?? 1); o.updateMatrix(); m.setMatrixAt(i, o.matrix); if (pl.c) m.setColorAt(i, pl.c); });
    m.castShadow = shadow; m.receiveShadow = true; scene.add(m); return m;
  }
  const tiles = (pick: (t: S.T, x: number, y: number) => number, per = 1) => {
    const out: { x: number; z: number; r: number }[] = [];
    for (let y = 1; y < H - 1; y++) for (let x = 1; x < W - 1; x++) for (let k = 0; k < per; k++) {
      const r = hash2(x * 13 + k * 7, y * 7 + k * 3); if (r >= pick(w.tiles[y * W + x] as S.T, x, y)) continue;
      const c = tileCentre(x, y), px = c.x + (hash2(x + k, y * 3) - 0.5) * 0.9, pz = c.y + (hash2(x * 3, y + k) - 0.5) * 0.9;
      if (!steepAt(px, pz)) out.push({ x: px, z: pz, r: hash2(x * 5 + k, y * 11) });
    }
    return out;
  };
  const plain = (extra: THREE.MeshStandardMaterialParameters = {}, tricks = {}) => enhance(new THREE.MeshStandardMaterial({ vertexColors: true, roughness: 0.9, flatShading: true, ...extra }), { snow: 0.45,  clouds: true, ...tricks });
  const noCamp = (x: number, y: number) => !w.camps.some(c => Math.abs(c.x - x) <= 1 && Math.abs(c.y - y) <= 1) && !onGround(x, y);

  // flowers, in drifts
  const FC = ["#fbf3dc", "#f6d967", "#ee9cc6", "#b8a2f2", "#f07a5a", "#ffffff"].map(c => new THREE.Color(c));
  const flowerSpots = tiles((t, x, y) => t === S.T.Grass && noCamp(x, y) && hash2(Math.floor(x / 4) + 7, Math.floor(y / 4) + 3) > 0.45 ? 0.5 : 0, 5);
  scatter(part(new THREE.IcosahedronGeometry(0.04, 0).translate(0, 0.3, 0), "#ffffff", "#ffffff", 0, 1, 0), enhance(new THREE.MeshStandardMaterial({ roughness: 0.6 }), { wind: 0.9, bend: 0.3 }),
    flowerSpots.map(p => ({ ...p, s: 0.8 + p.r * 0.7, c: FC[Math.floor(hash2(Math.floor(p.x / 3) + 9, Math.floor(p.z / 3)) * 4 + p.r * 2.99) % FC.length] })));
  // mossy rocks
  const rockG = new THREE.DodecahedronGeometry(0.35, 0), rp = rockG.attributes.position, rc = new Float32Array(rp.count * 3), grey = new THREE.Color("#8d8880"), moss = new THREE.Color("#6f8a48"), tc = new THREE.Color();
  for (let i = 0; i < rp.count; i++) { tc.copy(grey).lerp(moss, rp.getY(i) > 0.12 ? 0.55 : 0).offsetHSL(0, 0, (hash2(i, 3) - 0.5) * 0.1); rc.set([tc.r, tc.g, tc.b], i * 3); }
  rockG.setAttribute("color", new THREE.BufferAttribute(rc, 3));
  const rockSpots = tiles((t, x, y) => onGround(x, y) ? 0 : t === S.T.Rock ? 0.5 : t === S.T.Grass || t === S.T.Sand ? 0.022 : 0).map(p => {
    const k = 0.5 + p.r * 1.3, lo = Math.min(heightAt(p.x - 0.3, p.z), heightAt(p.x + 0.3, p.z), heightAt(p.x, p.z - 0.3), heightAt(p.x, p.z + 0.3));
    return { ...p, s: k, y: lo - heightAt(p.x, p.z) - 0.06 * k, tilt: 2, c: new THREE.Color().setHSL(0, 0, 0.8 + p.r * 0.3) };
  });
  scatter(rockG, plain(), rockSpots, true);
  // mushrooms under the trees
  const shroom = mergeGeometries([part(new THREE.CylinderGeometry(0.025, 0.035, 0.12, 5).translate(0, 0.06, 0), "#e9e1cf", "#f3ecdc", 0, 0.12), part(new THREE.SphereGeometry(0.085, 7, 4, 0, Math.PI * 2, 0, Math.PI / 2).translate(0, 0.11, 0), "#b8392a", "#e2553a", 0.11, 0.2)]);
  scatter(shroom, plain({ roughness: 0.6 }), tiles((t, x, y) => t === S.T.Forest && w.treeAt[y * W + x] < 0 && noCamp(x, y) ? 0.16 : 0, 2).map(p => ({ ...p, s: 0.55 + p.r * 0.7, tilt: 0.4 })));
  // bushes
  const bush = mergeGeometries([part(ico(0.3, 0, 0.2, 0).scale(1, 0.75, 1), "#2f6332", "#6fa54a", 0, 0.45), part(ico(0.22, 0.24, 0.16, 0.1), "#2f6332", "#7db052", 0, 0.4), part(ico(0.18, -0.2, 0.14, -0.12), "#2c5c30", "#689c46", 0, 0.35)]);
  scatter(bush, plain({}, { wind: 0.12 }), tiles((t, x, y) => (t === S.T.Forest ? 0.1 : t === S.T.Grass ? 0.035 : 0) * (w.treeAt[y * W + x] < 0 && noCamp(x, y) ? 1 : 0)).filter(p => !w.herbs.some(h => Math.hypot(p.x - (h.x + 0.5 - W / 2), p.z - (h.y + 0.5 - H / 2)) < 1)).map(p => ({ ...p, s: 0.7 + p.r * 0.8 })), true);
  // reeds standing in the shallows
  const reed = mergeGeometries([...[0, 1, 2, 3, 4].map(k => part(new THREE.CylinderGeometry(0.008, 0.014, 0.75 + k * 0.08, 3).translate(Math.cos(k * 2.4) * 0.07, 0.38 + k * 0.04, Math.sin(k * 2.4) * 0.07), "#4d6b35", "#9eae5a", 0, 1)), ...[0, 2].map(k => part(new THREE.CylinderGeometry(0.022, 0.022, 0.13, 5).translate(Math.cos(k * 2.4) * 0.07, 0.78 + k * 0.08, Math.sin(k * 2.4) * 0.07), "#5a3b22", "#6e4a2c", 0, 1))]);
  const reedSpots: { x: number; z: number; s: number; y: number }[] = [];
  for (let k = 0; k < 9000 && reedSpots.length < 520; k++) { const x = hash2(k, 31) * W - W / 2, z = hash2(17, k) * H - H / 2, h = heightAt(x, z); if (h > -0.3 && h < 0.02 && hash2(Math.floor(x / 2) + 5, Math.floor(z / 2)) > 0.55) reedSpots.push({ x, z, s: 0.9 + hash2(k, 1) * 0.6, y: -0.05 }); }
  scatter(reed, plain({}, { wind: 0.2, up: true }), reedSpots);
  // shells and pebbles along the sand
  scatter(part(new THREE.IcosahedronGeometry(0.05, 0).scale(1, 0.45, 1), "#ffffff", "#ffffff", 0, 1, 0), enhance(new THREE.MeshStandardMaterial({ roughness: 0.5, flatShading: true }), { clouds: true }),
    tiles(t => t === S.T.Sand ? 0.5 : 0, 2).map(p => ({ ...p, s: 0.6 + p.r * 1.2, y: 0.01, c: new THREE.Color(["#f6efe2", "#e9b7a6", "#c9c4bb", "#f3d9b0"][Math.floor(p.r * 3.99)]) })));

  // ── herbs: a rosette of leaves and a stalk of glowing blooms; gone when picked, until they grow back ──
  const herbG = mergeGeometries([
    ...[0, 1, 2, 3, 4, 5].map(k => part(new THREE.ConeGeometry(0.07, 0.34, 4).rotateZ(-1.15).translate(0.15, 0.1, 0).rotateY(k * 1.047), "#2f6a35", "#5fae58", 0, 0.25)),
    part(new THREE.CylinderGeometry(0.012, 0.02, 0.5, 4).translate(0, 0.25, 0), "#3f7d3a", "#6aa54e", 0, 0.5),
  ]);
  const bloomG = mergeGeometries([0, 1, 2, 3].map(k => new THREE.IcosahedronGeometry(0.055 - k * 0.006, 0).translate(Math.cos(k * 2.1) * 0.05, 0.36 + k * 0.075, Math.sin(k * 2.1) * 0.05)));
  const bloomM = enhance(new THREE.MeshStandardMaterial({ color: "#c79bff", emissive: "#9a5cff", emissiveIntensity: 1.6, roughness: 0.4, flatShading: true }), { wind: 0.3 });
  const herbs = new THREE.InstancedMesh(herbG, plain({}, { wind: 0.3 }), w.herbs.length), blooms = new THREE.InstancedMesh(bloomG, bloomM, w.herbs.length);
  const herbM = w.herbs.map(h => { const c = tileCentre(h.x, h.y); o.position.set(c.x, heightAt(c.x, c.y), c.y); o.rotation.set(0, hash2(h.x, h.y) * 6, 0); o.scale.setScalar(onGround(h.x, h.y) ? 0 : 1.25); o.updateMatrix(); return o.matrix.clone(); });
  herbM.forEach((m, i) => { herbs.setMatrixAt(i, m); blooms.setMatrixAt(i, m); });
  herbs.castShadow = true; herbs.name = blooms.name = "herbs"; scene.add(herbs, blooms);
  const picked = new Uint8Array(w.herbs.length);
  function herbState(s: S.Session) {
    let dirty = false;
    for (let i = 0; i < w.herbs.length; i++) { const gone = s.herbBack[i] > s.tick ? 1 : 0; if (gone === picked[i]) continue; picked[i] = gone; dirty = true; herbs.setMatrixAt(i, gone ? zero : herbM[i]); blooms.setMatrixAt(i, gone ? zero : herbM[i]); }
    if (dirty) { herbs.instanceMatrix.needsUpdate = true; blooms.instanceMatrix.needsUpdate = true; }
  }

  // ── ore: a knot of dark rock at the foot of the cliff with bright metal showing in it; dull once it's
  // been worked out, until it shows again ──
  const veinRockG = mergeGeometries([[0, 0.2, 0, 0.42], [0.3, 0.12, 0.08, 0.3], [-0.28, 0.1, -0.05, 0.27], [0.05, 0.42, -0.12, 0.26]].map(([x, y, z, r], k) => part(new THREE.DodecahedronGeometry(r, 0).rotateY(k * 1.3).rotateX(k * 0.7).translate(x, y, z), "#4f4a47", "#7d766f", 0, 0.6, 0.1)));
  const veinOreG = mergeGeometries([[0.12, 0.34, 0.3, 0.11], [-0.16, 0.22, 0.27, 0.085], [0.3, 0.16, 0.26, 0.07], [-0.02, 0.5, 0.14, 0.075], [-0.3, 0.14, 0.14, 0.06], [0.2, 0.52, 0.02, 0.055]].map(([x, y, z, r], k) => new THREE.OctahedronGeometry(r, 0).rotateY(k).rotateZ(k * 0.9).translate(x, y, z)));
  const veinOreM = enhance(new THREE.MeshStandardMaterial({ color: "#ffd9a0", emissive: "#ff8a2e", emissiveIntensity: 1.25, metalness: 0.5, roughness: 0.3, flatShading: true }), { clouds: true });
  const veinRock = new THREE.InstancedMesh(veinRockG, plain(), Math.max(1, w.veins.length)), veinOre = new THREE.InstancedMesh(veinOreG, veinOreM, Math.max(1, w.veins.length));
  const veinM = w.veins.map(v => {
    const c = tileCentre(v.x, v.y), x = c.x + v.fx * 0.5, z = c.y + v.fy * 0.5, k = v.rich ? 1.55 : 1.15;
    o.position.set(x, Math.min(heightAt(x, z), heightAt(c.x + v.fx, c.y + v.fy) + 0.25) - 0.08, z); o.rotation.set(0, Math.atan2(v.fx, v.fy), 0); o.scale.setScalar(k); o.updateMatrix(); return o.matrix.clone();
  });
  veinM.forEach((m, i) => { veinRock.setMatrixAt(i, m); veinOre.setMatrixAt(i, m); });
  veinRock.count = veinOre.count = w.veins.length; veinRock.castShadow = veinRock.receiveShadow = true; veinRock.name = veinOre.name = "veins"; scene.add(veinRock, veinOre);
  const spent = new Uint8Array(w.veins.length), veinAt = (i: number) => new THREE.Vector3().setFromMatrixPosition(veinM[i]);
  function veinState(s: S.Session) {
    let dirty = false;
    for (let i = 0; i < w.veins.length; i++) { const gone = s.veinBack[i] > s.tick ? 1 : 0; if (gone === spent[i]) continue; spent[i] = gone; dirty = true; veinOre.setMatrixAt(i, gone ? zero : veinM[i]); }
    if (dirty) veinOre.instanceMatrix.needsUpdate = true;
  }

  // ── places to fish: rings spreading on the water just off the sand; still, once the fish have moved on ──
  const ringG = new THREE.RingGeometry(0.42, 0.5, 20).rotateX(-Math.PI / 2), ringM = new THREE.MeshBasicMaterial({ color: "#ffffff", transparent: true, opacity: 0.55, depthWrite: false });
  const rings = [0, 1].map(() => { const m = new THREE.InstancedMesh(ringG, ringM, Math.max(1, w.spots.length)); m.count = w.spots.length; m.frustumCulled = false; m.renderOrder = 3; scene.add(m); return m; });
  // (something wider than a ring to tap)
  const spotHit = new THREE.InstancedMesh(new THREE.CircleGeometry(0.62, 10).rotateX(-Math.PI / 2), new THREE.MeshBasicMaterial({ visible: false }), Math.max(1, w.spots.length));
  const spotP = w.spots.map(v => { const c = tileCentre(v.x, v.y); return new THREE.Vector3(c.x + v.fx * 0.18, 0.05, c.y + v.fy * 0.18); });
  spotP.forEach((q, i) => { o.position.copy(q); o.rotation.set(0, 0, 0); o.scale.setScalar(1); o.updateMatrix(); spotHit.setMatrixAt(i, o.matrix); });
  spotHit.count = w.spots.length; spotHit.name = "spots"; spotHit.frustumCulled = false; scene.add(spotHit);
  function spotState(t: number, s: S.Session | null) {
    for (let i = 0; i < spotP.length; i++) for (let k = 0; k < 2; k++) {
      const gone = !!s && s.spotBack[i] > s.tick, ph = (t * 0.45 + k * 0.5 + i * 0.37) % 1;
      o.position.copy(spotP[i]); o.rotation.set(0, 0, 0); o.scale.setScalar(gone ? 0 : 0.25 + ph * 0.95); o.updateMatrix(); rings[k].setMatrixAt(i, o.matrix);
    }
    rings[0].instanceMatrix.needsUpdate = rings[1].instanceMatrix.needsUpdate = true;
  }

  // ── the old stones: on the high rock, lines of light cut into them. Each keeps one thing the island
  // remembers: the one nearest a camp, who first rested there; the two left over, who first brought down
  // a bear and who first mastered a skill. Blue while it waits for a name, gold once it has one ──
  const stoneG = part(new THREE.CylinderGeometry(0.3, 0.44, 2.7, 6).translate(0, 1.2, 0), "#4d4a48", "#8e8a86", 0, 2.6, 0.1);
  const stoneSpots: { x: number; y: number }[] = [];
  const cand: { x: number; y: number; r: number }[] = [];
  for (let y = 3; y < H - 3; y++) for (let x = 3; x < W - 3; x++) {
    if (w.tiles[y * W + x] !== S.T.Rock) continue;
    let walk = false; for (let j = -1; j <= 1; j++) for (let i = -1; i <= 1; i++) { const t = w.tiles[(y + j) * W + x + i]; if (t === S.T.Grass || t === S.T.Forest) walk = true; }
    if (walk) cand.push({ x, y, r: hash2(x * 17, y * 29) });
  }
  cand.sort((a, b) => a.r - b.r);
  for (const cnd of cand) { if (stoneSpots.length >= 7) break; if (stoneSpots.every(p => Math.hypot(p.x - cnd.x, p.y - cnd.y) > 13) && w.camps.every(c => Math.hypot(c.x - cnd.x, c.y - cnd.y) > 6)) stoneSpots.push(cnd); }
  const stoneM = plain();
  // what each keeps: 0–4 a camp's first rest, 5 the first bear, 6 the first mastery
  const keeps: number[] = stoneSpots.map(() => -1);
  w.camps.forEach((c, ci) => { let best = -1, bd = 1e9; stoneSpots.forEach((p, i) => { const d = Math.hypot(p.x - c.x, p.y - c.y); if (keeps[i] < 0 && d < bd) { bd = d; best = i; } }); if (best >= 0) keeps[best] = ci; });
  { let next = w.camps.length; keeps.forEach((k, i) => { if (k < 0) keeps[i] = next++; }); }
  const runeMs = stoneSpots.map(() => new THREE.MeshBasicMaterial({ color: new THREE.Color("#7fe9ff").multiplyScalar(2.2) })), named: boolean[] = stoneSpots.map(() => false);
  // the lines: one down each of three faces, lying on the stone as it narrows. A stone with a name has
  // short strokes cut across them as well, which way and how long read off the name, so no two are alike
  const FACE = Math.cos(Math.PI / 6), faceAt = (y: number) => FACE * (0.44 - 0.14 * (y + 0.15) / 2.7), LEAN = Math.atan(FACE * 0.14 / 2.7);
  const strokeG = new THREE.BoxGeometry(1, 0.032, 0.02), strokes: THREE.Mesh[][] = stoneSpots.map(() => []);
  const stones = stoneSpots.map((sp, i) => {
    const g = new THREE.Group(), c = tileCentre(sp.x, sp.y), body = new THREE.Mesh(stoneG, stoneM);
    body.castShadow = body.receiveShadow = true; g.add(body);
    for (let k = 0; k < 3; k++) {
      const len = 0.75 + hash2(i, k) * 0.45, y = 1.3 + (hash2(i, k + 7) - 0.5) * 0.3, face = new THREE.Group(), cut = new THREE.Group();
      face.rotation.y = Math.PI / 6 + (k * 2 + (i & 1)) * Math.PI / 3; cut.position.set(0, y, faceAt(y) + 0.004); cut.rotation.x = -LEAN;
      cut.add(new THREE.Mesh(new THREE.BoxGeometry(0.04, len, 0.02), runeMs[i]));
      for (let n = 0; n < 5; n++) { const t = new THREE.Mesh(strokeG, runeMs[i]); t.position.y = (n - 2) * len / 6; t.visible = false; cut.add(t); strokes[i].push(t); }
      face.add(cut); g.add(face);
    }
    const lo = Math.min(heightAt(c.x - 0.3, c.y), heightAt(c.x + 0.3, c.y), heightAt(c.x, c.y - 0.3), heightAt(c.x, c.y + 0.3));
    g.position.set(c.x, lo - 0.25, c.y); g.rotation.set((hash2(i, 1) - 0.5) * 0.18, hash2(i, 2) * 6, (hash2(i, 3) - 0.5) * 0.18); g.scale.setScalar(1 + hash2(i, 4) * 0.5);
    g.traverse(x => { x.userData.stone = i; });
    scene.add(g); return g;
  });

  // whose name each stone carries (or null while it waits)
  function setNamed(who: (string | null)[]) {
    who.forEach((a, i) => {
      if (i >= named.length) return; named[i] = !!a;
      strokes[i].forEach((t, n) => {
        t.visible = !!a; if (!a) return;
        const d = parseInt(a.replace(/^0x/, "")[n * 2 % 40] ?? "0", 16) || 0, side = d % 3, long = 0.11 + (d >> 2) * 0.02;   // to the left, to the right, or across
        t.scale.x = side === 2 ? long * 1.5 : long; t.position.x = side === 2 ? 0 : (side ? 1 : -1) * long / 2; t.rotation.z = side === 2 ? ((d >> 3) ? 0.5 : -0.5) : 0;
      });
    });
  }
  const q = new THREE.Quaternion(), ax = new THREE.Vector3(), mm = new THREE.Matrix4();
  function update(t: number, s: S.Session | null, night = 0) {
    // (the rings where fish rise are drawn without light on them: by night they're let fade to what the moon would show)
    ringM.color.setRGB(1 - 0.74 * night, 1 - 0.68 * night, 1 - 0.56 * night);
    if (s) { treeState(s); herbState(s); veinState(s); }
    spotState(t, s);
    bloomM.emissiveIntensity = 1.5 + Math.sin(t * 2.2) * 0.5;
    runeMs.forEach((m, i) => m.color.set(named[i] ? "#ffc56a" : "#7fe9ff").multiplyScalar(1.7 + Math.sin(t * 0.9 + i * 1.7) * 0.7));
    // shudders
    const touched = new Set<THREE.InstancedMesh>();
    for (let k = shakes.length - 1; k >= 0; k--) {
      const sh = shakes[k], a = (t - sh.t0) / 0.5, b = base[sh.i], m = meshes[kindOf[sh.i]];
      if (a >= 1 || felled[sh.i]) { if (!felled[sh.i]) { m.setMatrixAt(slot[sh.i], b.m); touched.add(m); } shakes.splice(k, 1); continue; }
      const amt = Math.sin(a * 34) * 0.07 * (1 - a) ** 2;
      q.setFromAxisAngle(ax.set(1, 0, 0.4).normalize(), amt).premultiply(b.q);
      m.setMatrixAt(slot[sh.i], mm.compose(b.p, q, b.s)); touched.add(m);
    }
    for (const m of touched) m.instanceMatrix.needsUpdate = true;
    // topplings: over it goes, then it sinks away
    for (let k = falling.length - 1; k >= 0; k--) {
      const f = falling[k], a = (t - f.t0) / 1.25, tip = Math.min(1, a) ** 2.2 * (Math.PI / 2 - 0.12);
      q.setFromAxisAngle(ax.set(Math.cos(f.dir), 0, -Math.sin(f.dir)), tip);
      f.g.quaternion.copy(q).multiply(f.g.userData.q);
      if (a > 1.5) { f.g.position.y -= 0.012; (f.g.material as THREE.MeshStandardMaterial).opacity = Math.max(0, 1 - (a - 1.5) * 1.6); }
      if (a > 2.2) { scene.remove(f.g); falling.splice(k, 1); }
    }
  }
  const pick = [...KINDS.map(k => meshes[k]), herbs, blooms, veinRock, veinOre, spotHit];
  // which tree a tapped mesh and instance is
  const treeOf = (obj: THREE.Object3D, instance: number) => (obj.userData.ids as number[])[instance];
  const crown = (i: number) => base[i].p.clone().setY(base[i].p.y + 1.7 * base[i].s.y);
  return { update, fell, shake, setGrass, pick, stones, keeps, setNamed, treeOf, crown, veinAt, spotAt: (i: number) => spotP[i].clone(), kind: (i: number) => kindOf[i], isFelled: (i: number) => !!felled[i] };
}
