// The cathedral, as it stands on the island: drawn from the same records, by the same rules, as on its
// own page (cathedral/src). Three stones to a tile, on ground made level for it (land.ts), where
// precinct.ts says.
//
// What's always there, whatever has been built: the footing of every wall, so the whole plan can be
// read on the ground and nothing that stops you is unseen; and the masons' lodge, with a model of the
// finished building on its bench. The model is wood where a stone is still to come and stone-pale
// where one's been laid, so it fills in as the real one rises.
//
// Stones stand on the footings; the floor's flags (the last course of all) lie in the ground. Within the
// walls, everything between the eye and you is left undrawn, so the inside can be seen and walked.
import * as THREE from "three";
import { mergeGeometries } from "three/addons/utils/BufferGeometryUtils.js";
import * as S from "./sim";
import { G, enhance, paint, hash2 } from "./gfx";
import { heightAt, siteLevel, tileCentre } from "./land";
import { SITE, PER, LODGE } from "./precinct";
import { COURSES, TOTAL, FLOOR } from "../../cathedral/src/plan";
import type { Stone } from "../../cathedral/src/rules";

const T = 1 / PER, FOOT = 0.24, FLAG = 0.035, PAVED = 4000;
const X0 = SITE.x - S.W / 2, Z0 = SITE.y + 0.5 - S.H / 2;
// where a stone of the design is, on the island (its middle). `flag`: one that lies in the ground
export function stonePlace(at: readonly number[], flag: boolean, out = new THREE.Vector3()) {
  const x = X0 + (at[2] - 0.5) * T, z = Z0 + at[0] * T;
  return out.set(x, flag ? heightAt(x, z) + FLAG - T / 2 : siteLevel() + FOOT + (at[1] + 0.5) * T, z);
}

export function makeCathedral(scene: THREE.Scene) {
  const o = new THREE.Object3D(), col = new THREE.Color(), base = siteLevel();
  const cut = { value: 0 };
  // stone that isn't drawn where it stands between the eye and you: through a round window out of doors
  // (as the treetops are), and altogether once you're within the walls. It's a stone at a time, by where
  // its middle is: a wall opens along its courses, never through a block
  const seeThrough = <M extends THREE.Material>(m: M): M => {
    enhance(m, { clouds: true });
    const inner = m.onBeforeCompile, last = "gl_Position = projectionMatrix * mvPosition;";
    m.customProgramCacheKey = () => "roam:cathedral";
    m.onBeforeCompile = (sh, r) => {
      inner.call(m, sh, r); sh.uniforms.uCut = cut; sh.uniforms.uFlags = { value: base + 0.05 };
      if (!sh.vertexShader.includes(last)) console.warn("the cathedral's stones can't be seen through: the shader they're drawn with has changed");
      // (the flags underfoot are never opened: only what stands)
      sh.vertexShader = "uniform float uFlags; flat varying float vStoneDepth;\n" + sh.vertexShader.replace(last, `${last}\n vStoneDepth = rO.y < uFlags ? 1.0e6 : -(viewMatrix * vec4(rO, 1.0)).z;`);
      sh.fragmentShader = "uniform float uCut; flat varying float vStoneDepth;\n" + sh.fragmentShader.replace("#include <clipping_planes_fragment>", /* glsl */`#include <clipping_planes_fragment>
        if (uSeeR > 0.0 && vStoneDepth < uSeeDepth - 0.5) {
          float seeD = length(gl_FragCoord.xy - uSeeAt), seeR = mix(uSeeR, 6000.0, uCut * uCut);
          if (seeD < seeR) {
            float open = smoothstep(seeR, seeR * 0.5, seeD);
            float cell = mod(floor(gl_FragCoord.x) + floor(gl_FragCoord.y), 2.0);
            if (open > 0.8 || (open > 0.3 && cell < 0.5)) discard;
          }
        }`);
    };
    return m;
  };

  // ── the stones ──
  // (cut true: a gap between blocks, however fine, is a wall you can see daylight through from across the meadow.
  // Each block has a tone of its own, and that's what shows the courses)
  const box = new THREE.BoxGeometry(T, T, T);
  const built = new THREE.InstancedMesh(box, seeThrough(new THREE.MeshStandardMaterial({ roughness: 0.96, metalness: 0 })), TOTAL + PAVED);
  built.count = 0; built.castShadow = true; built.receiveShadow = true; built.name = "minster"; built.frustumCulled = false; scene.add(built);

  // ── the footings: a rough course under every wall, there from the start ──
  const feet = COURSES[0], footG = new THREE.BoxGeometry(T * 1.34, FOOT, T * 1.34);
  const footing = new THREE.InstancedMesh(footG, enhance(new THREE.MeshStandardMaterial({ roughness: 1, metalness: 0 }), { clouds: true }), feet.length);
  feet.forEach((at, i) => {
    const p = stonePlace(at, false), h = hash2(at[0] * 7 + 3, at[2] * 13 + 1), tall = FOOT * (0.84 + h * 0.28);
    o.position.set(p.x, base + tall / 2 - 0.02, p.z); o.rotation.set(0, (hash2(at[2], at[0]) - 0.5) * 0.18, 0); o.scale.set(0.9 + hash2(at[0], at[2] * 3) * 0.2, tall / FOOT, 0.9 + hash2(at[0] * 5, at[2]) * 0.2); o.updateMatrix();
    footing.setMatrixAt(i, o.matrix); footing.setColorAt(i, col.setHSL(0.08, 0.13, 0.3 + h * 0.13));
  });
  footing.castShadow = true; footing.receiveShadow = true; footing.name = "footing"; scene.add(footing);

  // ── the lodge: a lean-to open to the south, a bench, the model, and the cut stone stacked beside it ──
  const b = tileCentre(LODGE.bench[0], LODGE.bench[1]), k = tileCentre(LODGE.stack[0], LODGE.stack[1]), mid = (b.x + k.x) / 2, gy = heightAt(mid, b.y);
  const wood = (g: THREE.BufferGeometry, lo: string, hi: string, y0: number, y1: number) => paint(g.toNonIndexed(), lo, hi, y0, y1, 0.06);
  const post = (x: number, z: number, h: number) => wood(new THREE.BoxGeometry(0.09, h, 0.09).translate(x, h / 2, z), "#4a3420", "#7a5a36", 0, h);
  const BACK = 1.22, FRONT = 1.68, DEEP = 0.86, lean = Math.atan2(FRONT - BACK, DEEP);
  const timber = mergeGeometries([
    post(-1.0, -DEEP / 2, BACK), post(1.0, -DEEP / 2, BACK), post(-1.0, DEEP / 2, FRONT), post(1.0, DEEP / 2, FRONT), post(0, -DEEP / 2, BACK),
    // the roof: boards, laid to the slope, and a rail along the front
    wood(new THREE.BoxGeometry(2.3, 0.07, 1.16).rotateX(-lean).translate(0, (BACK + FRONT) / 2 + 0.06, 0), "#6b5236", "#a3814f", 1.2, 1.8),
    wood(new THREE.BoxGeometry(2.1, 0.07, 0.07).translate(0, FRONT - 0.04, DEEP / 2), "#4a3420", "#6f5232", 1.5, 1.7),
    // the bench
    wood(new THREE.BoxGeometry(0.86, 0.07, 0.56).translate(-0.5, 0.54, 0), "#8a6b42", "#b8935c", 0.5, 0.58),
    ...[[-0.86, -0.22], [-0.14, -0.22], [-0.86, 0.22], [-0.14, 0.22]].map(([x, z]) => wood(new THREE.BoxGeometry(0.07, 0.52, 0.07).translate(x, 0.26, z), "#4a3420", "#7a5a36", 0, 0.52)),
  ]);
  const lodge = new THREE.Group(); lodge.position.set(mid, gy, b.y);
  const frame = new THREE.Mesh(timber, enhance(new THREE.MeshStandardMaterial({ vertexColors: true, roughness: 0.95, flatShading: true }), { clouds: true }));
  frame.castShadow = true; frame.receiveShadow = true; lodge.add(frame);
  // cut stone, waiting: a stack of blocks beside the bench
  const pile: [number, number, number][] = [[0, 0, 0], [1, 0, 0], [2, 0, 0], [0, 0, 1], [1, 0, 1], [2, 0, 1], [0, 1, 0], [1, 1, 0], [1, 1, 1], [0, 2, 0]];
  const stack = new THREE.InstancedMesh(box, enhance(new THREE.MeshStandardMaterial({ roughness: 0.96 }), { clouds: true }), pile.length);
  pile.forEach(([i, j, n], q) => { o.position.set(0.16 + i * T * 1.04 + (hash2(q, 3) - 0.5) * 0.03, T / 2 + j * T, -0.2 + n * T * 1.04 + (hash2(q, 9) - 0.5) * 0.03); o.rotation.set(0, (hash2(q, 5) - 0.5) * 0.12, 0); o.scale.setScalar(1); o.updateMatrix(); stack.setMatrixAt(q, o.matrix); stack.setColorAt(q, col.setHSL(0.1, 0.3, 0.62 + hash2(q, 1) * 0.12)); });
  stack.castShadow = true; stack.receiveShadow = true; lodge.add(stack);
  // the model: the whole design, small, on the bench
  const SMALL = 0.0118, order = COURSES.flat(), slot = new Map<string, number>(order.map((at, i) => [at.join(), i]));
  const model = new THREE.InstancedMesh(new THREE.BoxGeometry(SMALL, SMALL, SMALL), enhance(new THREE.MeshStandardMaterial({ roughness: 0.9 }), { clouds: true }), order.length);
  const WOOD = new THREE.Color("#9a774a"), PALE = new THREE.Color("#efe6d2");
  order.forEach((at, i) => { o.position.set(-0.5 + (at[2] - 26) * SMALL, 0.58 + (at[1] + 0.5) * SMALL, at[0] * SMALL); o.rotation.set(0, 0, 0); o.scale.setScalar(1); o.updateMatrix(); model.setMatrixAt(i, o.matrix); model.setColorAt(i, col.copy(WOOD).offsetHSL(0, 0, (hash2(at[0] + at[1] * 3, at[2]) - 0.5) * 0.05)); });
  model.castShadow = true; lodge.add(model);
  // (what a tap on any of it lands on)
  const touch = new THREE.Mesh(new THREE.BoxGeometry(2.3, 1.8, 1.2).translate(0, 0.9, 0), new THREE.MeshBasicMaterial({ colorWrite: false, depthWrite: false }));
  touch.userData.lodge = true; lodge.add(touch);
  scene.add(lodge);

  // ── what's been laid ──
  let stones: Stone[] = [], loaded = false;
  const HUE = (at: readonly number[]) => (((at[0] * 73856093) ^ (at[1] * 19349663) ^ (at[2] * 83492791)) >>> 0) % 100 / 100;
  const p = new THREE.Vector3();
  // `fresh`: the stones that are new since the last time (none the first time: the building is simply there)
  function set(next: Stone[], mine: string): Stone[] {
    const had = new Set(stones.map(s => s.id)), fresh = loaded ? next.filter(s => !had.has(s.id)) : [];
    stones = next.slice(0, TOTAL + PAVED); loaded = true;
    const laid = new Uint8Array(order.length);
    stones.forEach((s, i) => {
      const flag = s.paved || s.course === FLOOR, h = HUE(s.at);
      stonePlace(s.at, flag, p); o.position.copy(p); o.rotation.set(0, 0, 0); o.scale.setScalar(1); o.updateMatrix(); built.setMatrixAt(i, o.matrix);
      // (your own are a little warmer than the rest: enough to find, not enough to shout)
      if (s.by === mine) col.setHSL(0.115, 0.62, 0.58 + h * 0.1); else col.setHSL(flag ? 0.09 : 0.1, flag ? 0.16 : 0.3, (flag ? 0.48 : 0.58) + h * 0.19);
      built.setColorAt(i, col);
      const n = s.paved ? undefined : slot.get(s.at.join()); if (n !== undefined) laid[n] = 1;
    });
    built.count = stones.length; built.instanceMatrix.needsUpdate = true; if (built.instanceColor) built.instanceColor.needsUpdate = true;
    built.computeBoundingSphere(); built.computeBoundingBox();
    order.forEach((at, i) => model.setColorAt(i, col.copy(laid[i] ? PALE : WOOD).offsetHSL(0, 0, (hash2(at[0] + at[1] * 3, at[2]) - 0.5) * 0.05)));
    if (model.instanceColor) model.instanceColor.needsUpdate = true;
    return fresh;
  }
  // easing toward `inside` (1 within the walls, 0 out of doors)
  function update(dt: number, inside: boolean) { cut.value += ((inside ? 1 : 0) - cut.value) * Math.min(1, dt * 3.2); if (cut.value < 0.002) cut.value = 0; }
  // is the stone a line from the eye struck here left undrawn just now? (the same sum the shader does, so a
  // tap goes through what the eye goes through)
  const v = new THREE.Vector3();
  function unseen(i: number, point: THREE.Vector3, camera: THREE.Camera, pxAt: (ndc: THREE.Vector3) => [number, number]): boolean {
    const st = stones[i]; if (G.seeR.value <= 0 || !st || st.paved || st.course === FLOOR) return false;
    if (-stonePlace(st.at, st.paved || st.course === FLOOR, v).applyMatrix4(camera.matrixWorldInverse).z >= G.seeDepth.value - 0.5) return false;
    const [x, y] = pxAt(v.copy(point).project(camera)), r = G.seeR.value + (6000 - G.seeR.value) * cut.value * cut.value;
    return Math.hypot(x - G.seeAt.value.x, y - G.seeAt.value.y) < r * 0.8;
  }
  return { built, footing, lodge, touch, set, update, unseen, stoneOf: (i: number): Stone | undefined => stones[i], get stones() { return stones; }, where: (s: Stone) => stonePlace(s.at, s.paved || s.course === FLOOR), lodgeAt: new THREE.Vector3(mid, gy, b.y), get cut() { return cut.value; } };
}
