// The island's small life, all of it only to look at: birds wheeling overhead, butterflies over the
// flowers by day, fireflies in the woods after dark, leaves coming down, and motes of light in the air
// around you.
import * as THREE from "three";
import * as S from "./sim";
import { G, hash2 } from "./gfx";
import { heightAt, tileCentre } from "./land";
import type { SkyState } from "./sky";

// wings that beat: the further a corner is from the body, the more it rises and falls
function flapping(color: THREE.ColorRepresentation, speed: number, amount: number) {
  const m = new THREE.MeshBasicMaterial({ color, side: THREE.DoubleSide, vertexColors: false });
  m.customProgramCacheKey = () => `flap:${speed}:${amount}`;
  m.onBeforeCompile = sh => {
    sh.uniforms.uTime = G.time;
    sh.vertexShader = "uniform float uTime;\n" + sh.vertexShader.replace("#include <begin_vertex>", `#include <begin_vertex>
      float ph = instanceMatrix[3].x * 3.1 + instanceMatrix[3].z * 1.7;
      transformed.y += abs(position.x) * sin(uTime * ${speed.toFixed(1)} + ph) * ${amount.toFixed(2)};`);
  };
  return m;
}
const wing = (span: number, chord: number) => { const g = new THREE.BufferGeometry(); g.setAttribute("position", new THREE.Float32BufferAttribute([0, 0, chord * 0.5, 0, 0, -chord * 0.5, -span, 0, -chord * 0.1, 0, 0, chord * 0.5, span, 0, -chord * 0.1, 0, 0, -chord * 0.5], 3)); g.computeVertexNormals(); return g; };

export function makeLife(scene: THREE.Scene) {
  const w = S.theWorld(), o = new THREE.Object3D();
  // birds: two flocks, circling wide and slow
  const BIRDS = 16, birds = new THREE.InstancedMesh(wing(0.55, 0.3), flapping("#2b2f38", 7, 0.55), BIRDS);
  birds.frustumCulled = false; scene.add(birds);
  // butterflies: each keeps to its own patch of flowers
  const BF = 46, homes: THREE.Vector3[] = [];
  for (let k = 0; homes.length < BF && k < 4000; k++) { const x = Math.floor(hash2(k, 3) * S.W), y = Math.floor(hash2(7, k) * S.H); if (w.tiles[y * S.W + x] === S.T.Grass) { const c = tileCentre(x, y); homes.push(new THREE.Vector3(c.x, heightAt(c.x, c.y), c.y)); } }
  const flies = new THREE.InstancedMesh(wing(0.09, 0.11), flapping("#ffffff", 22, 0.9), homes.length);
  const BC = ["#f6c545", "#f08a4a", "#8ec9f2", "#f3f1ea", "#e79ad0"];
  homes.forEach((_, i) => flies.setColorAt(i, new THREE.Color(BC[i % BC.length])));
  flies.frustumCulled = false; scene.add(flies);
  // fireflies: in the woods, at night
  const FF = 150, ffHome: THREE.Vector3[] = [];
  for (let k = 0; ffHome.length < FF && k < 6000; k++) { const x = Math.floor(hash2(k, 13) * S.W), y = Math.floor(hash2(23, k) * S.H); if (w.tiles[y * S.W + x] === S.T.Forest) { const c = tileCentre(x, y); ffHome.push(new THREE.Vector3(c.x, heightAt(c.x, c.y), c.y)); } }
  const ffG = new THREE.BufferGeometry(), ffP = new Float32Array(ffHome.length * 3); ffG.setAttribute("position", new THREE.BufferAttribute(ffP, 3));
  const ffM = new THREE.PointsMaterial({ color: new THREE.Color("#d9ff7a").multiplyScalar(3), size: 0.09, transparent: true, opacity: 0, blending: THREE.AdditiveBlending, depthWrite: false });
  const fireflies = new THREE.Points(ffG, ffM); fireflies.frustumCulled = false; scene.add(fireflies);
  // motes and leaves: a box of them that stays around you
  const drift = (n: number, size: number, color: THREE.Color, additive: boolean) => {
    const g = new THREE.BufferGeometry(), p = new Float32Array(n * 3); g.setAttribute("position", new THREE.BufferAttribute(p, 3));
    const m = new THREE.PointsMaterial({ color, size, transparent: true, opacity: 0.8, depthWrite: false, blending: additive ? THREE.AdditiveBlending : THREE.NormalBlending });
    const pts = new THREE.Points(g, m); pts.frustumCulled = false; scene.add(pts); return { g, p, m, n };
  };
  const motes = drift(140, 0.045, new THREE.Color("#fff3c8").multiplyScalar(1.6), true), leaves = drift(70, 0.11, new THREE.Color("#c9a24a"), false);
  const wrap = (v: number, c: number, span: number) => c + ((((v - c) % span) + span * 1.5) % span) - span / 2;

  function update(t: number, sky: SkyState, focus: THREE.Vector3) {
    const day = 1 - sky.night;
    for (let i = 0; i < BIRDS; i++) {
      const flock = i < 9 ? 0 : 1, lead = t * (flock ? -0.11 : 0.085) + flock * 2, k = flock ? i - 9 : i;
      const a = lead - (Math.ceil(k / 2) * 0.035) , side = (k % 2 ? 1 : -1) * Math.ceil(k / 2) * 0.9, r = (flock ? 30 : 42) + side;
      const cx = flock ? 14 : -6, cz = flock ? -10 : 8;
      o.position.set(cx + Math.cos(a) * r, 15 + flock * 5 + Math.sin(t * 0.3 + i) * 0.8, cz + Math.sin(a) * r);
      o.rotation.set(0, -a + (flock ? Math.PI : 0), (flock ? -1 : 1) * 0.25); o.scale.setScalar(day > 0.2 ? 1 : 0.0001); o.updateMatrix(); birds.setMatrixAt(i, o.matrix);
    }
    birds.instanceMatrix.needsUpdate = true;
    homes.forEach((h, i) => {
      const a = t * (0.5 + hash2(i, 1) * 0.5) + i, r = 0.7 + hash2(i, 2) * 0.9;
      const x = h.x + Math.cos(a) * r + Math.sin(a * 2.3) * 0.3, z = h.z + Math.sin(a * 1.3) * r;
      o.position.set(x, heightAt(x, z) + 0.45 + Math.sin(a * 3.1) * 0.18, z); o.rotation.set(0.3, a * 1.3 + Math.PI / 2, 0); o.scale.setScalar(day > 0.5 ? 1 : 0.0001); o.updateMatrix(); flies.setMatrixAt(i, o.matrix);
    });
    flies.instanceMatrix.needsUpdate = true;
    ffM.opacity = Math.max(0, sky.night - 0.2) * 1.2 * (0.8 + Math.sin(t * 3) * 0.2);
    if (ffM.opacity > 0.01) {
      ffHome.forEach((h, i) => { const a = t * (0.3 + hash2(i, 4) * 0.4) + i * 1.7; ffP[i * 3] = h.x + Math.cos(a) * 1.2 + Math.sin(a * 2.1) * 0.5; ffP[i * 3 + 1] = h.y + 0.5 + Math.sin(a * 1.7) * 0.35 + (Math.sin(t * 2 + i) > 0.3 ? 0 : -50); ffP[i * 3 + 2] = h.z + Math.sin(a * 0.9) * 1.2; });
      ffG.attributes.position.needsUpdate = true;
    }
    motes.m.opacity = 0.55 * day;
    for (let i = 0; i < motes.n; i++) {
      const x = wrap(hash2(i, 61) * 26 + Math.sin(t * 0.21 + i) * 1.5 + t * 0.25, focus.x, 26), z = wrap(hash2(67, i) * 26 + Math.cos(t * 0.17 + i * 2) * 1.5, focus.z, 26);
      motes.p[i * 3] = x; motes.p[i * 3 + 1] = Math.max(0.2, heightAt(x, z)) + 0.4 + hash2(i, 71) * 2.6 + Math.sin(t * 0.5 + i) * 0.3; motes.p[i * 3 + 2] = z;
    }
    motes.g.attributes.position.needsUpdate = true;
    for (let i = 0; i < leaves.n; i++) {
      const fall = (t * (0.11 + hash2(i, 83) * 0.08) + hash2(i, 89)) % 1;
      const x = wrap(hash2(i, 97) * 30 + Math.sin(t * 0.9 + i) * 0.5 + fall * 2.2, focus.x, 30), z = wrap(hash2(101, i) * 30 + Math.cos(t * 0.7 + i) * 0.5, focus.z, 30);
      const { tx, ty } = { tx: Math.floor(x + S.W / 2), ty: Math.floor(z + S.H / 2) }, wood = tx >= 0 && ty >= 0 && tx < S.W && ty < S.H && w.tiles[ty * S.W + tx] === S.T.Forest;
      leaves.p[i * 3] = x; leaves.p[i * 3 + 1] = wood ? Math.max(0, heightAt(x, z)) + 2.6 * (1 - fall) + 0.1 : -50; leaves.p[i * 3 + 2] = z;
    }
    leaves.g.attributes.position.needsUpdate = true;
  }
  return { update };
}
