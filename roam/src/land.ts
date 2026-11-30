// The land and the sea. The land is shaped from the same heights and wetness the rules made the island
// from, so shores, hills and woods are where the rules say they are; everything else is paint: sand
// that darkens where it's wet, worn earth round the fires, rock in facets, snow on the peaks, shade under
// the trees. The sea is deep or shallow by how far the land is below it, with foam rolling in.
import * as THREE from "three";
import * as S from "./sim";
import { G, NOISE, enhance, hash2 } from "./gfx";
import type { SkyState } from "./sky";

const W = S.W, H = S.H;
// a sim position, and a tile's centre, in the 3D world (one tile is one unit)
export const toWorld = (sx: number, sy: number) => new THREE.Vector2(sx / S.U - W / 2, sy / S.U - H / 2);
export const tileCentre = (tx: number, ty: number) => new THREE.Vector2(tx + 0.5 - W / 2, ty + 0.5 - H / 2);
export const tileAt = (x: number, z: number) => ({ tx: Math.max(0, Math.min(W - 1, Math.floor(x + W / 2))), ty: Math.max(0, Math.min(H - 1, Math.floor(z + H / 2))) });

// ── height, smooth between tile centres ──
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
  const h = a * (1 - tz) + b * tz;
  return h > 0.05 ? h + (Math.sin(x * 1.7 + z * 0.9) + Math.sin(x * 0.6 - z * 1.3)) * 0.035 : h;
}
// ── Past the edge of the map. The rules' island is a square of tiles, and on most sides the land runs
// right up to its edge; drawn as it stands, that's a slab with straight sides. So the ground is drawn on
// for a few tiles more, made up here (nothing in the rules knows of it, and nobody can walk on it): where
// the map ends in land, bare rock rises just beyond, runs out a little way in headlands, and drops into
// the sea; where it ends in beach or water, the bottom simply goes on shelving down. ──
export const RIM = 8;   // how many tiles of it, on every side
const ease = (a: number, b: number, x: number) => { const t = Math.max(0, Math.min(1, (x - a) / (b - a))); return t * t * (3 - 2 * t); };
const soft2 = (x: number, y: number) => { const xi = Math.floor(x), yi = Math.floor(y), fx = x - xi, fy = y - yi, u = fx * fx * (3 - 2 * fx), v = fy * fy * (3 - 2 * fy); return (hash2(xi, yi) * (1 - u) + hash2(xi + 1, yi) * u) * (1 - v) + (hash2(xi, yi + 1) * (1 - u) + hash2(xi + 1, yi + 1) * u) * v; };
// how far outside the map a place is (0: on it), and how much of what's there is rock rather than shelving sand
export function beyond(x: number, z: number) {
  const bx = Math.max(-W / 2, Math.min(W / 2, x)), bz = Math.max(-H / 2, Math.min(H / 2, z)), d = Math.hypot(x - bx, z - bz);
  return { d, bx, bz, rock: d > 0 ? ease(0.3, 0.9, heightAt(bx, bz)) : 0 };
}
// (the turf runs on a little past the map before the rock begins: how far, at each place along the edge)
export const fringe = (bx: number, bz: number) => 0.2 + 1.6 * soft2(bx * 0.55 + 2.2, bz * 0.55 + 8.8);
export function groundAt(x: number, z: number) {
  const { d, bx, bz, rock } = beyond(x, z);
  if (d <= 0) return heightAt(x, z);
  const edge = heightAt(bx, bz), shelf = Math.max(-3, edge - 0.42 * d);
  if (rock <= 0) return shelf;
  // rock: up a little from where the turf ends, rough, out as far as this stretch of shore goes, then down
  const turf = fringe(bx, bz), reach = turf + 1.4 + 4 * soft2(bx * 0.13 + 7.3, bz * 0.13 + 1.9), up = ease(turf * 0.5, turf + 1.1, d) * (0.5 + 1.4 * soft2(bx * 0.21 + 3.1, bz * 0.21 + 9.7));
  const rough = (soft2(x * 1.3 + 11, z * 1.3 + 5) - 0.5) * 0.9 * ease(turf, turf + 0.8, d), fall = ease(reach, reach + 1.2, d);
  const stone = (edge + up + rough) * (1 - fall) - 2.9 * fall;
  return shelf + (stone - shelf) * rock;
}
// ground too steep to stand things on
export const steepAt = (x: number, z: number) => Math.abs(heightAt(x + 0.45, z) - heightAt(x - 0.45, z)) + Math.abs(heightAt(x, z + 0.45) - heightAt(x, z - 0.45)) > 0.55;
export const wetAt = (x: number, z: number) => { const { tx, ty } = tileAt(x, z); return S.theWorld().wet[ty * W + tx]; };
export const kindAt = (x: number, z: number) => { const { tx, ty } = tileAt(x, z); return S.theWorld().tiles[ty * W + tx] as S.T; };
// how far (in tiles, up to 12) the nearest water is from each tile: for the sound of the sea, and reeds
let toWater: Uint8Array | null = null;
export function waterNear(x: number, z: number) {
  if (!toWater) {
    const w = S.theWorld(); toWater = new Uint8Array(W * H).fill(12);
    const q: number[] = [];
    for (let i = 0; i < W * H; i++) if (w.tiles[i] === S.T.Water) { toWater[i] = 0; q.push(i); }
    for (let h = 0; h < q.length; h++) { const i = q[h], x0 = i % W, y0 = Math.floor(i / W), d = toWater[i] + 1; if (d >= 12) continue;
      for (const [dx, dy] of [[1, 0], [-1, 0], [0, 1], [0, -1]]) { const nx = x0 + dx, ny = y0 + dy, n = ny * W + nx; if (nx < 0 || ny < 0 || nx >= W || ny >= H || toWater[n] <= d) continue; toWater[n] = d; q.push(n); } }
  }
  const { tx, ty } = tileAt(x, z); return toWater[ty * W + tx];
}

export function makeLand(scene: THREE.Scene) {
  const w = S.theWorld();
  // ── the ground ──
  // (drawn RIM tiles past the map all round: see groundAt)
  // Corners every half tile, as a grid; then each square of it cut in two, every triangle with corners of
  // its own, so a face can be one flat tone. Grass, sand and earth are painted corner by corner and run
  // softly into each other, as they always did. Rock isn't: there each corner is nudged to one side
  // (and where nobody can ever stand, up or down a little too), each square is cut whichever way follows
  // the stone, and each face gets a tone to itself, so a mountain is a heap of facets, no two alike,
  // and not a net laid over a slope.
  const SEG = 2, NXV = (W + RIM * 2) * SEG + 1, NZV = (H + RIM * 2) * SEG + 1, count = NXV * NZV;
  const hAt = (x: number, z: number) => beyond(x, z).d > 0 ? groundAt(x, z) : heightAt(x, z);
  const px = new Float32Array(count), py = new Float32Array(count), pz = new Float32Array(count), col = new Float32Array(count * 3), rk = new Float32Array(count);
  const C = {
    sand: new THREE.Color("#e2cb93"), wetSand: new THREE.Color("#a8946a"), bed: new THREE.Color("#3f6468"), grass: new THREE.Color("#73a747"), grassL: new THREE.Color("#a3c458"),
    forest: new THREE.Color("#3d6e3c"), earth: new THREE.Color("#8a6a45"), rock: new THREE.Color("#9a938a"), rockD: new THREE.Color("#5e5852"), rockW: new THREE.Color("#b3a48f"), snow: new THREE.Color("#f4f6fa"),
  };
  // shade under the trees, and worn earth round the fires
  const NX = W * SEG + 1, shadeGrid = new Float32Array(NX * (H * SEG + 1));
  for (const t of w.trees) {
    const cx = (t.x + 0.5) * SEG, cy = (t.y + 0.5) * SEG, r = t.big ? 3 : 2;
    for (let j = -r; j <= r; j++) for (let i = -r; i <= r; i++) {
      const x = Math.round(cx) + i, y = Math.round(cy) + j; if (x < 0 || y < 0 || x >= NX || y > H * SEG) continue;
      shadeGrid[y * NX + x] = Math.max(shadeGrid[y * NX + x], Math.max(0, 1 - Math.hypot(i, j) / (r + 0.5)));
    }
  }
  // can anyone ever stand by this corner? (not if every tile round it is rock, or it's out on the rock past the map)
  const stony = (x: number, z: number) => { const fx = x + W / 2, fz = z + H / 2; return fx < 0 || fz < 0 || fx >= W || fz >= H ? beyond(x, z).rock > 0.5 : w.tiles[Math.floor(fz) * W + Math.floor(fx)] === S.T.Rock; };
  const c = new THREE.Color();
  for (let iz = 0; iz < NZV; iz++) for (let ix = 0; ix < NXV; ix++) {
    const i = iz * NXV + ix;
    let x = ix / SEG - W / 2 - RIM, z = iz / SEG - H / 2 - RIM, h = hAt(x, z);
    // how much this is rock: by how high it is, how steep, and (past the map's edge) by where the bare stone begins
    const gx = (hAt(x + 0.3, z) - hAt(x - 0.3, z)) / 0.6, gz = (hAt(x, z + 0.3) - hAt(x, z - 0.3)) / 0.6, steep = 1 - 1 / Math.sqrt(1 + gx * gx + gz * gz);
    const out0 = beyond(x, z), past = out0.d > 0 && h > -0.3 ? out0.rock * ease(fringe(out0.bx, out0.bz) - 0.3, fringe(out0.bx, out0.bz) + 0.35, out0.d) * ease(-0.3, 0.2, h) : 0;
    const rocky = Math.max(ease(3.9, 4.7, h), h > 0.6 ? Math.min(1, Math.max(0, (steep - 0.22) * 3.2)) : 0, past), edge = ix === 0 || iz === 0 || ix === NXV - 1 || iz === NZV - 1;
    if (rocky > 0 && !edge) {
      x += (hash2(ix * 3 + 11, iz * 7 + 5) - 0.5) * 0.42 * rocky; z += (hash2(ix * 5 + 3, iz * 3 + 17) - 0.5) * 0.42 * rocky; h = hAt(x, z);
      if ([-0.3, 0.3].every(dx => [-0.3, 0.3].every(dz => stony(x + dx, z + dz)))) h += (hash2(ix * 13 + 1, iz * 11 + 9) - 0.5) * 0.46 * rocky;
    }
    px[i] = x; py[i] = h; pz[i] = z; rk[i] = rocky;
    const out = beyond(x, z), wet = wetAt(x, z), n = hash2(Math.round(x * 4), Math.round(z * 4)), n2 = hash2(Math.round(x * 0.7), Math.round(z * 0.7));
    if (h < -0.15) c.copy(C.bed).lerp(C.wetSand, Math.max(0, 1 + h / 1.2) * 0.7);
    else if (h < 0.42) c.copy(C.wetSand).lerp(C.sand, Math.min(1, Math.max(0, (h + 0.08) / 0.3)));
    else if (h > 4.2) c.copy(C.rockD).lerp(C.rock, 0.6);
    else {
      c.copy(C.grass).lerp(C.grassL, n2 * 0.65).lerp(C.forest, Math.max(0, Math.min(1, (wet - 122) / 36)));
      if (h < 0.75) c.lerp(C.sand, (0.75 - h) / 0.33 * 0.7);
    }
    const camp = w.camps.reduce((m, cp) => Math.min(m, Math.hypot(x - (cp.x + 0.5 - W / 2), z - (cp.y + 0.5 - H / 2))), 99);
    if (camp < 2.6 && h > 0.4) c.lerp(C.earth, Math.min(1, (2.6 - camp) / 1.3) * 0.85);
    const sx = Math.round((x + W / 2) * SEG), sz = Math.round((z + H / 2) * SEG);
    if (out.d <= 0 && sx >= 0 && sz >= 0 && sx < NX && sz <= H * SEG) c.multiplyScalar(1 - shadeGrid[sz * NX + sx] * 0.3);
    c.offsetHSL(0, 0, (n - 0.5) * 0.05);
    col.set([c.r, c.g, c.b], i * 3);
  }
  // the faces. A stone's tone: its band (rock lies in layers, by height, and the layers aren't quite level),
  // lighter or darker by the face, and white with snow on the highest ground, the snow line ragged
  const tris = (NXV - 1) * (NZV - 1) * 2, P = new Float32Array(tris * 9), K = new Float32Array(tris * 9), tone = new THREE.Color();
  let o = 0;
  const face = (i: number, j: number, k: number, id: number) => {
    const r = (rk[i] + rk[j] + rk[k]) / 3, t = Math.min(1, r * 1.6);
    if (t > 0) {
      const fh = (py[i] + py[j] + py[k]) / 3, f1 = hash2(id, 7919), f2 = hash2(id, 104729);
      tone.copy(C.rockD).lerp(Math.sin(fh * 3.1 + (f1 - 0.5) * 0.7) > 0.2 ? C.rockW : C.rock, 0.34 + f1 * 0.4).multiplyScalar(0.92 + 0.16 * f2);
      tone.lerp(C.snow, Math.max(0, Math.min(1, (fh - 9.2 + (f2 - 0.5) * 0.9) / 1.3)));
    }
    for (const v of [i, j, k]) {
      P[o] = px[v]; P[o + 1] = py[v]; P[o + 2] = pz[v];
      if (t > 0) { c.fromArray(col, v * 3).lerp(tone, t); K[o] = c.r; K[o + 1] = c.g; K[o + 2] = c.b; } else { K[o] = col[v * 3]; K[o + 1] = col[v * 3 + 1]; K[o + 2] = col[v * 3 + 2]; }
      o += 3;
    }
  };
  for (let iz = 0; iz < NZV - 1; iz++) for (let ix = 0; ix < NXV - 1; ix++) {
    const a = iz * NXV + ix, b = a + NXV, cc = b + 1, d = a + 1, id = (iz * (NXV - 1) + ix) * 2;
    // (cut along whichever of its two diagonals runs more nearly level: that's the one that follows a ledge or a ridge.
    // Ground that isn't rock is cut the one way it always was)
    const rockHere = rk[a] + rk[b] + rk[cc] + rk[d] > 0.05, bd = Math.abs(py[b] - py[d]), ac = Math.abs(py[a] - py[cc]);
    if (!rockHere || bd < ac - 0.04 || (Math.abs(bd - ac) <= 0.04 && hash2(id, 31) < 0.5)) { face(a, b, d, id); face(b, cc, d, id + 1); }
    else { face(a, b, cc, id); face(a, cc, d, id + 1); }
  }
  const land = new THREE.BufferGeometry();
  land.setAttribute("position", new THREE.BufferAttribute(P, 3)); land.setAttribute("color", new THREE.BufferAttribute(K, 3));
  land.computeVertexNormals();
  const terrain = new THREE.Mesh(land, enhance(new THREE.MeshStandardMaterial({ vertexColors: true, roughness: 0.96, metalness: 0, flatShading: true }), { clouds: true, detail: true, snow: 0.86, faces: true }));
  terrain.receiveShadow = true; terrain.name = "land";
  scene.add(terrain);

  // ── the sea ──
  // (half floats: every phone can blend between them, which not all can for full floats)
  // (how far down the ground is, a number for every tile and for the rim past the map)
  const TW = W + RIM * 2, TH = H + RIM * 2, deep = new Float32Array(TW * TH), inside = heightGrid();
  for (let j = 0; j < TH; j++) for (let i = 0; i < TW; i++) { const tx = i - RIM, ty = j - RIM; deep[j * TW + i] = tx >= 0 && ty >= 0 && tx < W && ty < H ? inside[ty * W + tx] : groundAt(tx + 0.5 - W / 2, ty + 0.5 - H / 2); }
  const hTex = new THREE.DataTexture(Uint16Array.from(deep, v => THREE.DataUtils.toHalfFloat(v)), TW, TH, THREE.RedFormat, THREE.HalfFloatType);
  hTex.magFilter = THREE.LinearFilter; hTex.minFilter = THREE.LinearFilter; hTex.needsUpdate = true;
  const WU = THREE.UniformsUtils.merge([THREE.UniformsLib.fog, {
    uHeights: { value: null }, uSun: { value: new THREE.Vector3(0, 1, 0) }, uSunCol: { value: new THREE.Color() }, uSky: { value: new THREE.Color() }, uHorizon: { value: new THREE.Color() },
    uDeep: { value: new THREE.Color("#12435f") }, uShallow: { value: new THREE.Color("#3fb0ad") }, uSize: { value: new THREE.Vector2(TW, TH) }, uNight: { value: 0 },
  }]) as Record<string, THREE.IUniform>;
  WU.uHeights.value = hTex; WU.uTime = G.time; WU.uCloud = G.cloud;
  const water = new THREE.Mesh(new THREE.PlaneGeometry(900, 900, 1, 1).rotateX(-Math.PI / 2), new THREE.ShaderMaterial({
    uniforms: WU, transparent: true, fog: true,
    vertexShader: /* glsl */`varying vec3 vPos;
      #include <fog_pars_vertex>
      void main(){
        vec4 wp = modelMatrix * vec4(position, 1.0); vPos = wp.xyz;
        vec4 mvPosition = viewMatrix * wp; gl_Position = projectionMatrix * mvPosition;
        #include <fog_vertex>
      }`,
    fragmentShader: /* glsl */`uniform float uTime, uNight, uCloud; uniform sampler2D uHeights; uniform vec3 uSun, uSunCol, uSky, uHorizon, uDeep, uShallow; uniform vec2 uSize; varying vec3 vPos;
      #include <fog_pars_fragment>
      ${NOISE}
      float waves(vec2 p){ return sin(p.x * 0.9 + uTime * 1.1) * 0.5 + sin(p.y * 1.3 - uTime * 0.9) * 0.35 + sin((p.x + p.y) * 2.7 + uTime * 1.9) * 0.15 + sin((p.x - p.y) * 4.1 - uTime * 2.6) * 0.08 + (rNoise(p * 1.7 + uTime * 0.3) - 0.5) * 0.5; }
      void main(){
        vec2 uv = (vPos.xz + uSize * 0.5) / uSize;
        float ground = (uv.x < 0.0 || uv.y < 0.0 || uv.x > 1.0 || uv.y > 1.0) ? -3.0 : texture2D(uHeights, uv).r;
        float depth = clamp(-ground, 0.0, 3.0);
        vec2 p = vPos.xz; float e = 0.09;
        vec3 n = normalize(vec3(waves(p - vec2(e, 0.0)) - waves(p + vec2(e, 0.0)), 2.0 * e * 5.0, waves(p - vec2(0.0, e)) - waves(p + vec2(0.0, e))));
        vec3 view = normalize(cameraPosition - vPos);
        // (kept inside 0 to 1: looking straight down a wave's own slope it can come out a hair under 0, and that to a power isn't a number)
        float fres = pow(clamp(1.0 - dot(n, view), 0.0, 1.0), 3.0);
        float day = 1.0 - uNight * 0.82;
        vec3 col = mix(uShallow, uDeep, smoothstep(0.0, 2.0, depth)) * day;
        col *= mix(1.0, 0.7, rCloud(p, uTime) * uCloud);
        col = mix(col, mix(uHorizon, uSky, 0.45), fres * 0.65);
        vec3 hs = uSun + view; vec3 hv = hs * inversesqrt(max(dot(hs, hs), 1e-6));
        float spec = pow(max(dot(n, hv), 0.0), 220.0);
        col += uSunCol * spec * 3.5;
        // glitter along the light's path
        float glit = step(0.985, rNoise(p * 9.0 + uTime * 1.4)) * pow(max(dot(reflect(-view, vec3(0.0, 1.0, 0.0)), uSun), 0.0), 8.0);
        col += uSunCol * glit * 2.5;
        // foam: a soft edge at the shore, and bands rolling in over the shallows
        float edge = smoothstep(0.22, 0.0, depth);
        float roll = smoothstep(0.75, 0.0, depth) * smoothstep(0.55, 0.95, sin(depth * 16.0 + uTime * 1.6 + rNoise(p * 0.8) * 5.0) * 0.5 + 0.5);
        float foam = clamp(edge + roll * 0.75, 0.0, 1.0) * (0.75 + 0.25 * rNoise(p * 7.0 + uTime));
        // (by night it's what the moon shows of it: a faint pale line, not a lit one)
        col = mix(col, mix(vec3(0.96, 0.98, 0.97), vec3(0.11, 0.14, 0.2), uNight), foam * mix(0.85, 0.7, uNight));
        float a = mix(0.5, 0.94, smoothstep(0.0, 1.1, depth)) + foam * 0.35;
        // (deep water hides whatever is under it altogether: else the open sea, with nothing drawn beneath, shows paler than a bay)
        a = mix(a, 1.0, smoothstep(1.5, 2.5, depth));
        gl_FragColor = vec4(col, clamp(a, 0.0, 1.0));
        #include <tonemapping_fragment>
        #include <colorspace_fragment>
        #include <fog_fragment>
      }`,
  }));
  water.position.y = 0.02; water.renderOrder = 1;
  scene.add(water);

  // ── far islands on the horizon, so the sea goes somewhere ──
  const farM: THREE.MeshBasicMaterial[] = [];
  for (let k = 0; k < 9; k++) {
    const a = k / 9 * Math.PI * 2 + hash2(k, 5) * 0.5, d = 190 + hash2(k, 9) * 150, m = new THREE.MeshBasicMaterial({ fog: false });
    const g = new THREE.Group();
    for (let j = 0; j < 3 + Math.floor(hash2(k, 2) * 3); j++) {
      const hgt = 14 + hash2(k, j) * 34, cone = new THREE.Mesh(new THREE.ConeGeometry(hgt * (0.9 + hash2(j, k) * 0.9), hgt, 5 + Math.floor(hash2(k * 3, j) * 3), 1), m);
      cone.position.set((hash2(k, j * 7) - 0.5) * 70, hgt / 2 - 1.5, (hash2(j * 5, k) - 0.5) * 30); cone.rotation.y = hash2(j, k * 11) * 6; g.add(cone);
    }
    g.position.set(Math.cos(a) * d, 0, Math.sin(a) * d); g.userData.depth = (d - 190) / 150;
    farM.push(m); scene.add(g); g.userData.m = m;
    m.userData.depth = g.userData.depth;
  }

  const tmp = new THREE.Color();
  function update(sky: SkyState) {
    WU.uSun.value.copy(sky.lightDir); WU.uSunCol.value.copy(sky.light).multiplyScalar(Math.min(1, sky.li / 2.4)); WU.uSky.value.copy(sky.zenith); WU.uHorizon.value.copy(sky.horizon); WU.uNight.value = sky.night;
    // silhouettes: nearer ones darker, all sinking toward the horizon's colour
    for (const m of farM) m.color.copy(tmp.copy(sky.horizon).lerp(sky.zenith, 0.35)).multiplyScalar(0.62 + m.userData.depth * 0.25).lerp(sky.horizon, 0.25 + m.userData.depth * 0.3);
  }
  return { terrain, water, update };
}
