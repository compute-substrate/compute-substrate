// The world in 3D. Everything here is looks: the sim decides where things are and what happens; this
// only draws it. The land is shaped from the same heights and wetness the sim made the island from,
// so the shores, hills and forests are where the sim says they are.
import * as THREE from "three";
import { mergeGeometries } from "three/addons/utils/BufferGeometryUtils.js";
import * as S from "./sim";

const W = S.W, H = S.H;
const hash = (x: number, y: number) => { let h = (x * 374761393 + y * 668265263) | 0; h = (h ^ (h >>> 13)) * 1274126177 | 0; return ((h ^ (h >>> 16)) >>> 0) / 4294967296; };
// a tile's centre, and a sim position, in the 3D world (one tile is one unit)
export const toWorld = (sx: number, sy: number) => new THREE.Vector2(sx / S.U - W / 2, sy / S.U - H / 2);
export const tileCentre = (tx: number, ty: number) => new THREE.Vector2(tx + 0.5 - W / 2, ty + 0.5 - H / 2);

// ── the land's height, smooth between tile centres ──
const lift = (e: number) => e < 92 ? Math.max(-3, (e - 92) / 9) : (e - 92) / 30 + Math.max(0, e - 212) / 5;
let heights: Float32Array | null = null;
function heightGrid() {
  if (heights) return heights;
  const w = S.theWorld(); heights = new Float32Array(W * H);
  for (let i = 0; i < W * H; i++) heights[i] = lift(w.shade[i]);
  return heights;
}
export function heightAt(x: number, z: number) {
  const g = heightGrid(), fx = x + W / 2 - 0.5, fz = z + H / 2 - 0.5;
  const x0 = Math.max(0, Math.min(W - 1, Math.floor(fx))), z0 = Math.max(0, Math.min(H - 1, Math.floor(fz)));
  const x1 = Math.min(W - 1, x0 + 1), z1 = Math.min(H - 1, z0 + 1), tx = Math.max(0, Math.min(1, fx - x0)), tz = Math.max(0, Math.min(1, fz - z0));
  const a = g[z0 * W + x0] * (1 - tx) + g[z0 * W + x1] * tx, b = g[z1 * W + x0] * (1 - tx) + g[z1 * W + x1] * tx;
  // a little roughness, the same everywhere it's asked
  const n = (Math.sin(x * 1.7 + z * 0.9) + Math.sin(x * 0.6 - z * 1.3)) * 0.035;
  const h = a * (1 - tz) + b * tz;
  return h > 0.05 ? h + n : h;
}
const wetAt = (x: number, z: number) => { const w = S.theWorld(), tx = Math.max(0, Math.min(W - 1, Math.floor(x + W / 2))), tz = Math.max(0, Math.min(H - 1, Math.floor(z + H / 2))); return w.wet[tz * W + tx]; };

// wind for anything that sways: the higher a vertex, the more it moves
const wind = { value: 0 };
// treetops between the camera and you open up, so you're never lost under a canopy
export const seeThrough = { at: { value: new THREE.Vector2(-9999, -9999) }, depth: { value: 0 }, r: { value: 0 } };
function windy(m: THREE.Material, amount: number, instanced = true, opens = false) {
  m.onBeforeCompile = sh => {
    sh.uniforms.uTime = wind;
    if (opens) {
      sh.uniforms.uSeeAt = seeThrough.at; sh.uniforms.uSeeDepth = seeThrough.depth; sh.uniforms.uSeeR = seeThrough.r;
      sh.fragmentShader = "uniform vec2 uSeeAt; uniform float uSeeDepth, uSeeR;\n" + sh.fragmentShader.replace("#include <clipping_planes_fragment>", `#include <clipping_planes_fragment>
        float seeD = length(gl_FragCoord.xy - uSeeAt);
        if (seeD < uSeeR && vViewPosition.z < uSeeDepth - 0.6) {
          float open = smoothstep(uSeeR, uSeeR * 0.55, seeD);
          float cell = mod(floor(gl_FragCoord.x) + floor(gl_FragCoord.y), 2.0);
          if (open > 0.85 || (open > 0.35 && cell < 0.5)) discard;
        }`);
    }
    sh.vertexShader = "uniform float uTime;\n" + sh.vertexShader.replace("#include <begin_vertex>", `#include <begin_vertex>
      vec3 ip = ${instanced ? "vec3(instanceMatrix[3])" : "vec3(modelMatrix[3])"};
      float hh = max(0.0, transformed.y);
      float sway = sin(uTime * 1.4 + ip.x * 0.37 + ip.z * 0.29) + 0.5 * sin(uTime * 2.3 + ip.z * 0.8);
      transformed.x += sway * ${amount.toFixed(3)} * hh * hh;
      transformed.z += cos(uTime * 1.1 + ip.x * 0.5) * ${(amount * 0.6).toFixed(3)} * hh * hh;`);
  };
  return m;
}

export type World3D = ReturnType<typeof build>;
export function build(scene: THREE.Scene, opts: { grass: number; shadows: number }) {
  const w = S.theWorld();
  // ── sky and light: late afternoon, the sun low and warm ──
  const sunDir = new THREE.Vector3(-0.55, 0.42, -0.62).normalize();
  const HORIZON = new THREE.Color("#f2c9a0"), ZENITH = new THREE.Color("#4f86c6");
  const sky = new THREE.Mesh(new THREE.SphereGeometry(400, 32, 16), new THREE.ShaderMaterial({
    side: THREE.BackSide, depthWrite: false, fog: false,
    uniforms: { horizon: { value: HORIZON }, zenith: { value: ZENITH }, sun: { value: sunDir } },
    vertexShader: "varying vec3 vDir; void main(){ vDir = normalize(position); gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }",
    fragmentShader: `uniform vec3 horizon, zenith, sun; varying vec3 vDir;
      void main(){ float h = max(vDir.y, 0.0); vec3 c = mix(horizon, zenith, pow(h, 0.55));
        float s = max(dot(normalize(vDir), sun), 0.0); c += vec3(1.0, 0.75, 0.45) * (pow(s, 12.0) * 0.35 + pow(s, 600.0) * 4.0);
        c = mix(c, horizon * 0.9, smoothstep(0.0, -0.2, vDir.y)); gl_FragColor = vec4(c, 1.0); }`,
  }));
  scene.add(sky);
  scene.fog = new THREE.Fog(HORIZON.clone().multiplyScalar(0.95), 28, 95);
  scene.add(new THREE.HemisphereLight("#cfe0ff", "#5a4a32", 1.15));
  const sun = new THREE.DirectionalLight("#ffd9a8", 2.6);
  sun.castShadow = opts.shadows > 0;
  sun.shadow.mapSize.set(opts.shadows, opts.shadows);
  Object.assign(sun.shadow.camera, { left: -22, right: 22, top: 22, bottom: -22, near: 1, far: 120 });
  sun.shadow.bias = -0.0006; sun.shadow.normalBias = 0.04;
  scene.add(sun, sun.target);

  // ── the land ──
  const SEG = 2, NX = W * SEG + 1, NZ = H * SEG + 1;
  const land = new THREE.PlaneGeometry(W, H, W * SEG, H * SEG); land.rotateX(-Math.PI / 2);
  const pos = land.attributes.position as THREE.BufferAttribute, col = new Float32Array(pos.count * 3);
  const C = { sand: new THREE.Color("#d9c28c"), wetSand: new THREE.Color("#a99467"), grass: new THREE.Color("#6f9f45"), grassL: new THREE.Color("#93b852"), forest: new THREE.Color("#3f6f3a"), rock: new THREE.Color("#8c8780"), rockD: new THREE.Color("#5f5b55"), bed: new THREE.Color("#4a6b6a") };
  const c = new THREE.Color();
  for (let i = 0; i < pos.count; i++) {
    const x = pos.getX(i), z = pos.getZ(i), h = heightAt(x, z);
    pos.setY(i, h);
    const wet = wetAt(x, z), n = hash(Math.round(x * 4), Math.round(z * 4)), n2 = hash(Math.round(x), Math.round(z));
    if (h < -0.15) c.copy(C.bed).lerp(C.wetSand, Math.max(0, 1 + h / 1.2) * 0.6);
    else if (h < 0.42) c.copy(C.wetSand).lerp(C.sand, Math.min(1, Math.max(0, (h + 0.1) / 0.3)));
    else if (h > 4.2) c.copy(C.rockD).lerp(C.rock, n);
    else { c.copy(C.grass).lerp(C.grassL, n2 * 0.6).lerp(C.forest, Math.max(0, Math.min(1, (wet - 125) / 35))); }
    c.offsetHSL(0, 0, (n - 0.5) * 0.04);
    col.set([c.r, c.g, c.b], i * 3);
  }
  land.setAttribute("color", new THREE.BufferAttribute(col, 3));
  land.computeVertexNormals();
  // steep ground is rock, whatever it's made of
  const nor = land.attributes.normal as THREE.BufferAttribute;
  for (let i = 0; i < pos.count; i++) { const steep = 1 - nor.getY(i); if (steep > 0.25 && pos.getY(i) > 0.5) { c.fromArray(col, i * 3).lerp(C.rockD, Math.min(1, (steep - 0.25) * 3)); col.set([c.r, c.g, c.b], i * 3); } }
  const terrain = new THREE.Mesh(land, new THREE.MeshStandardMaterial({ vertexColors: true, roughness: 0.95, metalness: 0, flatShading: true }));
  terrain.receiveShadow = true; terrain.name = "land";
  scene.add(terrain);
  void NX; void NZ;

  // ── the sea: deep and shallow by how far the land is below it, foam where it meets the shore ──
  const hTex = new THREE.DataTexture(heightGrid(), W, H, THREE.RedFormat, THREE.FloatType);
  hTex.magFilter = THREE.LinearFilter; hTex.minFilter = THREE.LinearFilter; hTex.needsUpdate = true;
  const waterU = THREE.UniformsUtils.merge([THREE.UniformsLib.fog, {
    uTime: { value: 0 }, uHeights: { value: hTex }, uSun: { value: sunDir }, uSky: { value: ZENITH }, uHorizon: { value: HORIZON },
    uDeep: { value: new THREE.Color("#174a6a") }, uShallow: { value: new THREE.Color("#3fa6a8") }, uSize: { value: new THREE.Vector2(W, H) },
  }]);
  const water = new THREE.Mesh(new THREE.PlaneGeometry(600, 600, 1, 1).rotateX(-Math.PI / 2), new THREE.ShaderMaterial({
    uniforms: waterU, transparent: true, fog: true,
    vertexShader: `varying vec3 vPos;
      #include <fog_pars_vertex>
      void main(){
        vec4 wp = modelMatrix * vec4(position, 1.0); vPos = wp.xyz;
        vec4 mvPosition = viewMatrix * wp; gl_Position = projectionMatrix * mvPosition;
        #include <fog_vertex>
      }`,
    fragmentShader: `uniform float uTime; uniform sampler2D uHeights; uniform vec3 uSun, uSky, uHorizon, uDeep, uShallow; uniform vec2 uSize; varying vec3 vPos;
      #include <fog_pars_fragment>
      float waves(vec2 p){ return sin(p.x*0.9+uTime*1.1)*0.5 + sin(p.y*1.3-uTime*0.9)*0.35 + sin((p.x+p.y)*2.7+uTime*1.9)*0.15 + sin((p.x-p.y)*4.1-uTime*2.6)*0.08; }
      void main(){
        vec2 uv = (vPos.xz + uSize*0.5) / uSize;
        float ground = (uv.x < 0.0 || uv.y < 0.0 || uv.x > 1.0 || uv.y > 1.0) ? -3.0 : texture2D(uHeights, uv).r;
        float depth = clamp(-ground, 0.0, 3.0);
        float e = 0.08; vec2 p = vPos.xz;
        vec3 n = normalize(vec3(waves(p - vec2(e,0.0)) - waves(p + vec2(e,0.0)), 2.0*e*6.0, waves(p - vec2(0.0,e)) - waves(p + vec2(0.0,e))));
        vec3 view = normalize(cameraPosition - vPos);
        float fres = pow(1.0 - max(dot(n, view), 0.0), 3.0);
        vec3 col = mix(uShallow, uDeep, smoothstep(0.0, 2.2, depth));
        col = mix(col, mix(uHorizon, uSky, 0.4), fres * 0.6);
        vec3 h = normalize(uSun + view); col += vec3(1.0, 0.85, 0.6) * pow(max(dot(n, h), 0.0), 180.0) * 1.6;
        float foamLine = smoothstep(0.35, 0.0, depth) * (0.55 + 0.45 * sin(depth * 26.0 - uTime * 2.2 + p.x * 0.6));
        col = mix(col, vec3(0.95, 0.97, 0.95), clamp(foamLine, 0.0, 1.0) * 0.8);
        float a = mix(0.55, 0.93, smoothstep(0.0, 1.2, depth)) + foamLine * 0.3;
        gl_FragColor = vec4(col, clamp(a, 0.0, 1.0));
        #include <fog_fragment>
      }`,
  }));
  water.position.y = 0.02; water.renderOrder = 1;
  scene.add(water);

  // ── trees: broadleaf and pine, swaying ──
  const leafG = mergeGeometries([
    new THREE.IcosahedronGeometry(0.78, 1).translate(0, 1.75, 0), new THREE.IcosahedronGeometry(0.6, 1).translate(0.45, 1.45, 0.15),
    new THREE.IcosahedronGeometry(0.62, 1).translate(-0.4, 1.5, -0.2), new THREE.IcosahedronGeometry(0.5, 1).translate(0.05, 2.25, 0.1),
  ]);
  const pineG = mergeGeometries([new THREE.ConeGeometry(0.85, 1.2, 8).translate(0, 1.2, 0), new THREE.ConeGeometry(0.68, 1.05, 8).translate(0, 1.75, 0), new THREE.ConeGeometry(0.48, 0.9, 8).translate(0, 2.3, 0)]);
  const trunkG = new THREE.CylinderGeometry(0.09, 0.15, 1.5, 7).translate(0, 0.75, 0);
  const stumpG = new THREE.CylinderGeometry(0.15, 0.18, 0.22, 8).translate(0, 0.11, 0);
  const leafM = windy(new THREE.MeshStandardMaterial({ roughness: 0.85, flatShading: true }), 0.018, true, true);
  const trunkM = windy(new THREE.MeshStandardMaterial({ color: "#6b4a2f", roughness: 1 }), 0, true, true) as THREE.MeshStandardMaterial;
  const n = w.trees.length;
  const leaves = new THREE.InstancedMesh(leafG, leafM, n), pines = new THREE.InstancedMesh(pineG, leafM, n), trunks = new THREE.InstancedMesh(trunkG, trunkM, n), stumps = new THREE.InstancedMesh(stumpG, new THREE.MeshStandardMaterial({ color: "#8a6a44", roughness: 1 }), n);
  for (const m of [leaves, pines, trunks]) { m.castShadow = true; m.receiveShadow = true; }
  stumps.receiveShadow = true;
  const isPine = w.trees.map((t, i) => !t.big && hash(t.x * 3, t.y * 7) < (w.tiles[t.y * W + t.x] === S.T.Forest ? 0.5 : 0.25)), treeM: THREE.Matrix4[] = [];
  const o = new THREE.Object3D(), zero = new THREE.Matrix4().makeScale(0, 0, 0);
  w.trees.forEach((t, i) => {
    const p = tileCentre(t.x, t.y), jx = (hash(t.x, t.y * 5) - 0.5) * 0.35, jz = (hash(t.x * 5, t.y) - 0.5) * 0.35;
    const s = (t.big ? 1.05 : 0.62 + hash(t.x * 2, t.y) * 0.22);
    o.position.set(p.x + jx, heightAt(p.x + jx, p.y + jz) - 0.05, p.y + jz); o.rotation.set(0, hash(t.y, t.x) * 6.28, 0); o.scale.setScalar(s); o.updateMatrix();
    treeM.push(o.matrix.clone());
    trunks.setMatrixAt(i, o.matrix);
    (isPine[i] ? pines : leaves).setMatrixAt(i, o.matrix); (isPine[i] ? leaves : pines).setMatrixAt(i, zero);
    stumps.setMatrixAt(i, zero);
    const hue = isPine[i] ? 0.36 + hash(t.x, t.y) * 0.04 : 0.24 + hash(t.x, t.y) * 0.08;
    const cc = new THREE.Color().setHSL(hue, isPine[i] ? 0.42 : 0.5, isPine[i] ? 0.24 + hash(t.y, t.x) * 0.05 : 0.3 + hash(t.y, t.x) * 0.08);
    leaves.setColorAt(i, cc); pines.setColorAt(i, cc);
  });
  trunks.name = "trees"; leaves.name = "trees"; pines.name = "trees";
  scene.add(leaves, pines, trunks, stumps);
  const felled = new Uint8Array(n);
  function treeState(s: S.Session) {
    let dirty = false;
    for (let i = 0; i < n; i++) {
      const down = s.treeBack[i] > s.tick ? 1 : 0;
      if (down === felled[i]) continue;
      felled[i] = down; dirty = true;
      trunks.setMatrixAt(i, down ? zero : treeM[i]); (isPine[i] ? pines : leaves).setMatrixAt(i, down ? zero : treeM[i]); stumps.setMatrixAt(i, down ? treeM[i] : zero);
    }
    if (dirty) for (const m of [trunks, leaves, pines, stumps]) m.instanceMatrix.needsUpdate = true;
  }
  // a falling tree: a copy of it, toppling, then sinking away
  const falling: { mesh: THREE.Group; t0: number; dir: number }[] = [];
  function fell(i: number, now: number) {
    const g = new THREE.Group();
    const m1 = new THREE.Mesh(isPine[i] ? pineG : leafG, new THREE.MeshStandardMaterial({ color: (isPine[i] ? pines : leaves).instanceColor ? new THREE.Color().fromArray((isPine[i] ? pines : leaves).instanceColor!.array as any, i * 3) : "#4f8a38", flatShading: true, roughness: 0.85, transparent: true }));
    const m2 = new THREE.Mesh(trunkG, new THREE.MeshStandardMaterial({ color: "#6b4a2f", roughness: 1, transparent: true }));
    m1.castShadow = m2.castShadow = true; g.add(m1, m2);
    treeM[i].decompose(g.position, g.quaternion, g.scale);
    scene.add(g); falling.push({ mesh: g, t0: now, dir: hash(i, 3) * 6.28 });
  }

  // ── rocks, flowers, herbs ──
  const rockG = new THREE.DodecahedronGeometry(0.35, 0);
  const rockList: THREE.Matrix4[] = [];
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    const t = w.tiles[y * W + x], r = hash(x * 13, y * 7);
    if (t === S.T.Rock ? r < 0.22 : (t === S.T.Grass || t === S.T.Sand) && r < 0.025) {
      const p = tileCentre(x, y), k = t === S.T.Rock ? 0.7 + r * 1.1 : 0.35 + r * 6;
      { const rx = p.x + (hash(x, y) - 0.5) * 0.6, rz = p.y + (hash(y, x) - 0.5) * 0.6; const lo = Math.min(heightAt(rx - 0.3, rz), heightAt(rx + 0.3, rz), heightAt(rx, rz - 0.3), heightAt(rx, rz + 0.3)); o.position.set(rx, lo - 0.08 * k, rz); } o.rotation.set(r * 3, r * 9, r * 5); o.scale.set(k, k * (0.6 + hash(x, y * 3) * 0.5), k); o.updateMatrix(); rockList.push(o.matrix.clone());
    }
  }
  const rocks = new THREE.InstancedMesh(rockG, new THREE.MeshStandardMaterial({ color: "#8f8a82", roughness: 0.9, flatShading: true }), rockList.length);
  rockList.forEach((m, i) => { rocks.setMatrixAt(i, m); rocks.setColorAt(i, new THREE.Color().setHSL(0.08, 0.06, 0.42 + hash(i, 1) * 0.15)); });
  rocks.castShadow = rocks.receiveShadow = true; scene.add(rocks);
  // grass: blades over the open ground, thicker where it's wet
  const blade = new THREE.BufferGeometry();
  blade.setAttribute("position", new THREE.Float32BufferAttribute([-0.035, 0, 0, 0.035, 0, 0, -0.02, 0.18, 0, 0.02, 0.18, 0, 0, 0.34, 0], 3));
  blade.setAttribute("color", new THREE.Float32BufferAttribute([0.45, 0.6, 0.3, 0.45, 0.6, 0.3, 0.75, 0.85, 0.45, 0.75, 0.85, 0.45, 1, 1, 0.7], 3));
  blade.setIndex([0, 1, 2, 1, 3, 2, 2, 3, 4]); blade.computeVertexNormals();
  const grassPts: THREE.Matrix4[] = [];
  for (let k = 0; grassPts.length < opts.grass && k < opts.grass * 4; k++) {
    const x = hash(k, 77) * W - W / 2, z = hash(91, k) * H - H / 2, tx = Math.floor(x + W / 2), tz = Math.floor(z + H / 2), t = w.tiles[tz * W + tx];
    if (t !== S.T.Grass && t !== S.T.Forest) continue;
    const h = heightAt(x, z); if (h < 0.4 || h > 4) continue;
    o.position.set(x, h - 0.02, z); o.rotation.set((hash(k, 5) - 0.5) * 0.4, hash(k, 3) * 6.28, 0); o.scale.setScalar(0.7 + hash(k, 9) * 0.9); o.updateMatrix(); grassPts.push(o.matrix.clone());
  }
  const grassM = windy(new THREE.MeshStandardMaterial({ vertexColors: true, side: THREE.DoubleSide, roughness: 1 }), 0.9);
  const grass = new THREE.InstancedMesh(blade, grassM, grassPts.length);
  grassPts.forEach((m, i) => { grass.setMatrixAt(i, m); const e = new THREE.Vector3().setFromMatrixPosition(m); grass.setColorAt(i, new THREE.Color("#8fb35a").lerp(new THREE.Color("#4e7a3a"), Math.min(1, Math.max(0, (wetAt(e.x, e.z) - 110) / 50))).offsetHSL(0, 0, (hash(i, 2) - 0.5) * 0.08)); });
  grass.receiveShadow = true; scene.add(grass);
  // little flowers in the grass
  const flowerPts: [THREE.Matrix4, THREE.Color][] = [], FC = ["#f3ead2", "#f2d36b", "#e69ac4", "#b9a3f0"];
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    if (w.tiles[y * W + x] !== S.T.Grass || hash(x, y) > 0.3) continue;
    for (let k = 0; k < 4; k++) { const p = tileCentre(x, y), fx = p.x + (hash(x + k, y) - 0.5), fz = p.y + (hash(x, y + k) - 0.5); o.position.set(fx, heightAt(fx, fz) + 0.16, fz); o.rotation.set(0, 0, 0); o.scale.setScalar(1); o.updateMatrix(); flowerPts.push([o.matrix.clone(), new THREE.Color(FC[Math.floor(hash(x * k, y) * 4)])]); }
  }
  const flowers = new THREE.InstancedMesh(new THREE.IcosahedronGeometry(0.045, 0), new THREE.MeshStandardMaterial({ roughness: 0.6, emissive: "#221a10" }), flowerPts.length);
  flowerPts.forEach(([m, cc], i) => { flowers.setMatrixAt(i, m); flowers.setColorAt(i, cc); }); scene.add(flowers);
  // herbs: a low bush with violet flowers, gone when picked until they grow back
  const herbG = mergeGeometries([new THREE.IcosahedronGeometry(0.28, 1).scale(1, 0.7, 1).translate(0, 0.18, 0), new THREE.IcosahedronGeometry(0.2, 1).translate(0.22, 0.15, 0.08)]);
  const herbBloom = mergeGeometries([0, 1, 2, 3, 4].map(k => new THREE.IcosahedronGeometry(0.06, 0).translate(Math.cos(k * 1.3) * 0.22, 0.36 + (k % 2) * 0.06, Math.sin(k * 1.3) * 0.2)));
  const herbs = new THREE.InstancedMesh(herbG, windy(new THREE.MeshStandardMaterial({ color: "#3f7d3a", roughness: 0.9, flatShading: true }), 0.25), w.herbs.length);
  const blooms = new THREE.InstancedMesh(herbBloom, new THREE.MeshStandardMaterial({ color: "#c58cf2", emissive: "#3a1a55", roughness: 0.5 }), w.herbs.length);
  const herbM = w.herbs.map(hh => { const p = tileCentre(hh.x, hh.y); o.position.set(p.x, heightAt(p.x, p.y), p.y); o.rotation.set(0, hash(hh.x, hh.y) * 6, 0); o.scale.setScalar(1); o.updateMatrix(); return o.matrix.clone(); });
  herbM.forEach((m, i) => { herbs.setMatrixAt(i, m); blooms.setMatrixAt(i, m); });
  herbs.castShadow = true; herbs.name = "herbs"; blooms.name = "herbs"; scene.add(herbs, blooms);
  const picked = new Uint8Array(w.herbs.length);
  function herbState(s: S.Session) {
    let dirty = false;
    for (let i = 0; i < w.herbs.length; i++) { const gone = s.herbBack[i] > s.tick ? 1 : 0; if (gone === picked[i]) continue; picked[i] = gone; dirty = true; herbs.setMatrixAt(i, gone ? zero : herbM[i]); blooms.setMatrixAt(i, gone ? zero : herbM[i]); }
    if (dirty) { herbs.instanceMatrix.needsUpdate = true; blooms.instanceMatrix.needsUpdate = true; }
  }

  // ── campfires: a ring of stones, crossed logs, flames, embers, and warm light ──
  const logM = new THREE.MeshStandardMaterial({ color: "#5a3a22", roughness: 1 });
  const flameM = new THREE.MeshBasicMaterial({ color: "#ffb347", transparent: true, opacity: 0.9, blending: THREE.AdditiveBlending, depthWrite: false });
  const fires = w.camps.map(cp => {
    const g = new THREE.Group(), p = tileCentre(cp.x, cp.y);
    g.position.set(p.x, heightAt(p.x, p.y), p.y);
    for (let k = 0; k < 9; k++) { const st = new THREE.Mesh(rockG, new THREE.MeshStandardMaterial({ color: "#7d7870", flatShading: true })); const a = k / 9 * 6.28; st.position.set(Math.cos(a) * 0.42, 0.06, Math.sin(a) * 0.42); st.scale.setScalar(0.38); st.rotation.set(a, a * 2, 0); st.castShadow = true; g.add(st); }
    for (const a of [0.4, -0.4, 1.9]) { const lg = new THREE.Mesh(new THREE.CylinderGeometry(0.07, 0.07, 0.7, 6), logM); lg.rotation.set(Math.PI / 2, 0, 0); lg.rotation.y = a; lg.rotation.order = "YXZ"; lg.position.y = 0.09; lg.castShadow = true; g.add(lg); }
    const flames = [0, 1, 2, 3].map(k => { const f = new THREE.Mesh(new THREE.ConeGeometry(0.16 - k * 0.025, 0.6 - k * 0.08, 6, 1, true).translate(0, 0.3, 0), flameM.clone()); (f.material as THREE.MeshBasicMaterial).color.set(["#ff6a2a", "#ff9a3c", "#ffc75a", "#fff0a8"][k]); f.position.y = 0.1; g.add(f); return f; });
    const light = new THREE.PointLight("#ff9a4a", 6, 9, 1.6); light.position.y = 0.7; g.add(light);
    const glow = new THREE.Mesh(new THREE.CircleGeometry(2.2, 24).rotateX(-Math.PI / 2), new THREE.MeshBasicMaterial({ color: "#ff8a3a", transparent: true, opacity: 0.18, blending: THREE.AdditiveBlending, depthWrite: false }));
    glow.position.y = 0.04; g.add(glow);
    scene.add(g);
    return { g, flames, light, glow };
  });
  // embers drifting up from every fire
  const EMB = 24 * fires.length, embG = new THREE.BufferGeometry(), embP = new Float32Array(EMB * 3);
  embG.setAttribute("position", new THREE.BufferAttribute(embP, 3));
  const embers = new THREE.Points(embG, new THREE.PointsMaterial({ color: "#ffb35a", size: 0.07, transparent: true, opacity: 0.9, blending: THREE.AdditiveBlending, depthWrite: false }));
  scene.add(embers);

  // ── each frame ──
  function update(t: number, s: S.Session | null, focus: THREE.Vector3) {
    wind.value = t; waterU.uTime.value = t;
    if (s) { treeState(s); herbState(s); }
    // the sun's shadows follow you
    sun.position.copy(focus).addScaledVector(sunDir, 60); sun.target.position.copy(focus); sun.target.updateMatrixWorld();
    sky.position.copy(focus).setY(0);
    fires.forEach((f, i) => {
      const fl = 0.85 + Math.sin(t * 13 + i) * 0.08 + Math.sin(t * 7.3 + i * 2) * 0.07;
      f.light.intensity = 6 * fl; (f.glow.material as THREE.MeshBasicMaterial).opacity = 0.14 + fl * 0.06;
      f.flames.forEach((m, k) => { m.scale.set(1 + Math.sin(t * 9 + k) * 0.12, fl + Math.sin(t * 11 + k * 1.7) * 0.18, 1 + Math.cos(t * 8 + k) * 0.12); m.rotation.y = t * (0.6 + k * 0.3); });
      for (let e = 0; e < 24; e++) {
        const life = (t * 0.45 + hash(e, i)) % 1, j = (i * 24 + e) * 3;
        embP[j] = f.g.position.x + Math.sin(e * 3.1 + t * 0.8) * 0.25 * life; embP[j + 1] = f.g.position.y + 0.3 + life * 2.2; embP[j + 2] = f.g.position.z + Math.cos(e * 2.3 + t * 0.7) * 0.25 * life;
      }
    });
    embG.attributes.position.needsUpdate = true;
    for (let k = falling.length - 1; k >= 0; k--) {
      const f = falling[k], a = (t - f.t0) / 1.3;
      const tip = Math.min(1, a) ** 2 * (Math.PI / 2 - 0.15);
      f.mesh.rotation.set(Math.cos(f.dir) * tip, f.mesh.rotation.y, Math.sin(f.dir) * tip);
      if (a > 1.4) { f.mesh.position.y -= 0.02; f.mesh.traverse(m => { if ((m as THREE.Mesh).material) ((m as THREE.Mesh).material as THREE.MeshStandardMaterial).opacity = Math.max(0, 1 - (a - 1.4) * 1.5); }); }
      if (a > 2.2) { scene.remove(f.mesh); falling.splice(k, 1); }
    }
  }
  return { update, fell, terrain, trees: [trunks, leaves, pines], herbs: [herbs, blooms], fires, sunDir };
}
