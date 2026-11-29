// Ships, a long way out. Now and then one crosses the sea beyond the island: a brig under square sails,
// or a small sloop, from one side of the view to the other in five or six minutes, and gone. After dark
// each carries a lantern. They're nothing to do with the rules, and nobody can reach one. They sail by
// the clock on the wall, so whoever is on the island at that moment is watching the same ship.
import * as THREE from "three";
import { hash2 } from "./gfx";
import type { SkyState } from "./sky";

const SLOT = 600;    // seconds: in each such stretch of time there may be one ship (three times in four there is)
const OUT = 250;     // how far off (from the middle of the island) a ship comes into sight and goes out of it
type Passage = { kind: number; from: THREE.Vector2; to: THREE.Vector2; t0: number; dur: number };
// the ship of a stretch of time, if it has one: where it crosses, which way, and when
export function passage(slot: number): Passage | null {
  if (hash2(slot, 9001) > 0.75) return null;
  const near = 120 + hash2(slot, 9003) * 60, a = hash2(slot, 9004) * Math.PI * 2, way = hash2(slot, 9005) < 0.5 ? 1 : -1;
  // a straight course that passes `near` from the island at its closest
  const nx = Math.cos(a), nz = Math.sin(a), half = Math.sqrt(OUT * OUT - near * near), dx = -nz * way, dz = nx * way;
  const dur = half * 2 / (1.15 + hash2(slot, 9006) * 0.35);
  return { kind: hash2(slot, 9002) < 0.4 ? 1 : 0, from: new THREE.Vector2(nx * near - dx * half, nz * near - dz * half), to: new THREE.Vector2(nx * near + dx * half, nz * near + dz * half), t0: slot * SLOT + hash2(slot, 9007) * Math.max(0, SLOT - dur), dur };
}

const tri = (a: number[], b: number[], c: number[]) => { const g = new THREE.BufferGeometry(); g.setAttribute("position", new THREE.Float32BufferAttribute([...a, ...b, ...c], 3)); return g; };

export function makeShips(scene: THREE.Scene) {
  // (no fog on them: at that distance the island's haze would swallow them whole. They're tinted toward the horizon by hand instead)
  const hullM = new THREE.MeshBasicMaterial({ fog: false, transparent: true }), sailM = new THREE.MeshBasicMaterial({ fog: false, transparent: true, side: THREE.DoubleSide }), sail2M = new THREE.MeshBasicMaterial({ fog: false, transparent: true, side: THREE.DoubleSide });
  const lampM = new THREE.MeshBasicMaterial({ fog: false, transparent: true, color: new THREE.Color("#ffbf63").multiplyScalar(3.2) });
  const add = (g: THREE.Group, geo: THREE.BufferGeometry, m: THREE.Material, x = 0, y = 0, z = 0) => { const o = new THREE.Mesh(geo, m); o.position.set(x, y, z); g.add(o); return o; };
  const hull = (g: THREE.Group, len: number, wide: number, tall: number) => {
    add(g, new THREE.BoxGeometry(wide, tall, len), hullM, 0, tall / 2 - 0.5, 0);
    add(g, new THREE.ConeGeometry(wide * 0.71, len * 0.34, 4).rotateY(Math.PI / 4).rotateX(Math.PI / 2).scale(1, tall / (wide * 1.0), 1), hullM, 0, tall / 2 - 0.5, len / 2 + len * 0.17);   // the bow
    add(g, new THREE.BoxGeometry(wide * 0.92, tall * 0.55, len * 0.22), hullM, 0, tall + tall * 0.27 - 0.5, -len * 0.39);   // the stern, raised
  };
  const mast = (g: THREE.Group, z: number, tall: number) => add(g, new THREE.CylinderGeometry(0.11, 0.15, tall, 5), hullM, 0, tall / 2 + 1, z);
  // a brig: two masts, square sails, a jib
  const brig = new THREE.Group();
  hull(brig, 11, 3, 2.3);
  for (const [z, tall] of [[2.3, 12.5], [-2, 11.5]]) {
    mast(brig, z, tall);
    // (the yards braced round a little, as they are with the wind on the beam: so the sails show from the side, which is how a passing ship is mostly seen)
    for (const [wide, high, y, m] of [[5.6, 3.7, 5.1, sailM], [4.6, 3.1, 8.9, sail2M], [3.4, 2, 11.7 - (12.5 - tall), sailM]] as [number, number, number, THREE.Material][]) add(brig, new THREE.PlaneGeometry(wide, high), m, 0, y, z + 0.25).rotation.y = 0.62;
  }
  add(brig, tri([0, 3, 7.4], [0, 10.5, 2.5], [0, 3.2, 2.7]), sail2M);
  add(brig, new THREE.SphereGeometry(0.34, 8, 6), lampM, 0, 3.9, -5.2).name = "lamp";
  // a sloop: one mast, a mainsail and a jib
  const sloop = new THREE.Group();
  hull(sloop, 7.5, 2.3, 1.7);
  mast(sloop, 0.6, 9.5);
  add(sloop, tri([0, 2.3, 0.45], [0, 10.2, 0.6], [0, 2.5, -4.3]), sailM); add(sloop, tri([0, 2.2, 5.2], [0, 8.6, 0.8], [0, 2.4, 0.9]), sail2M);
  add(sloop, new THREE.SphereGeometry(0.28, 8, 6), lampM, 0, 2.9, -3.5).name = "lamp";
  const ships = [brig, sloop];
  for (const g of ships) { g.visible = false; g.traverse(o => { o.frustumCulled = false; o.renderOrder = 2; }); scene.add(g); }

  const hullC = new THREE.Color(), haze = new THREE.Color();
  function update(wall: number, sky: SkyState) {
    const slot = Math.floor(wall / SLOT);
    let shown: THREE.Group | null = null;
    for (const k of [slot - 1, slot]) {
      const p = passage(k); if (!p) continue;
      const u = (wall - p.t0) / p.dur; if (u <= 0 || u >= 1) continue;
      const g = ships[p.kind], x = p.from.x + (p.to.x - p.from.x) * u, z = p.from.y + (p.to.y - p.from.y) * u, far = Math.hypot(x, z);
      // it rides the swell a little, and heels a little
      g.position.set(x, -0.25 + Math.sin(wall * 0.55) * 0.16, z); g.rotation.set(Math.sin(wall * 0.43) * 0.02, Math.atan2(p.to.x - p.from.x, p.to.y - p.from.y), Math.sin(wall * 0.5 + 1) * 0.035);
      g.scale.setScalar(1.25);
      // coming out of the haze, and going back into it
      const clear = Math.max(0, Math.min(1, (OUT - far) / 28)), depth = Math.max(0, Math.min(1, (far - 110) / (OUT - 110)));
      haze.copy(sky.horizon).lerp(sky.zenith, 0.3);
      hullM.color.copy(hullC.set("#3a2a1f").multiplyScalar(1 - sky.night * 0.6)).lerp(haze, 0.18 + depth * 0.3); hullM.opacity = clear;
      sailM.color.copy(hullC.set("#f0e7d2").multiplyScalar(0.95 - sky.night * 0.72)).lerp(haze, 0.08 + depth * 0.28); sailM.opacity = clear;
      sail2M.color.copy(hullC.set("#e2d6bb").multiplyScalar(0.95 - sky.night * 0.72)).lerp(haze, 0.08 + depth * 0.28); sail2M.opacity = clear;
      lampM.opacity = clear * Math.max(0, Math.min(1, (sky.night - 0.25) * 3));
      shown = g;
    }
    for (const g of ships) g.visible = g === shown;
  }
  return { update };
}
// (for a look: how many seconds to set the clock on so that a ship is `u` of the way across right now)
export function shipIn(wall: number, u = 0.5) { for (let k = Math.floor(wall / SLOT); ; k++) { const p = passage(k); if (p && p.t0 + p.dur * u >= wall) return p.t0 + p.dur * u - wall; } }
