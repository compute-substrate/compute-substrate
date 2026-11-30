// Things every part of the picture shares: the clock, where you are, how much cloud is overhead, and
// a way to teach an ordinary material a few tricks:
//   wind    sways with the gusts crossing the island (more the higher up a part is)
//   bend    leans away from you as you walk through (grass). A number: every part of it moves as if it were that
//           high, so a small thing on a stalk (a flower's head) is pushed aside whole, and not pulled out of shape
//   clouds  darkens under the cloud shadows drifting over the land
//   see     opens up when it's between the camera and you (treetops)
//   detail  a little grain in its colour, so flat ground isn't flat
//   up      lit as if it faced the sky whichever way it's turned (thin leaves seen from both sides)
//   snow    whitens in winter (by how much)
//   faces   goes by which way each face is turned (for ground made of faces with corners of their own): on
//           a steep one the grain is left off, and a cloud's shadow falls on the whole face or none of it
//           (drawn across a cliff the way it's drawn across a meadow, both smear down it in streaks)
import * as THREE from "three";

export const G = {
  time: { value: 0 }, player: { value: new THREE.Vector3(0, -99, 0) }, cloud: { value: 1 },
  seeAt: { value: new THREE.Vector2(-9999, -9999) }, seeDepth: { value: 0 }, seeR: { value: 0 },
  snow: { value: 0 },   // how deep in winter it is (0: not)
};
export const NOISE = /* glsl */`
  float rHash(vec2 p){ return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453); }
  float rNoise(vec2 p){ vec2 i = floor(p), f = fract(p); f = f * f * (3.0 - 2.0 * f);
    return mix(mix(rHash(i), rHash(i + vec2(1.0, 0.0)), f.x), mix(rHash(i + vec2(0.0, 1.0)), rHash(i + vec2(1.0, 1.0)), f.x), f.y); }
  float rCloud(vec2 p, float t){ p = p * 0.03 + t * vec2(0.011, 0.006);
    float n = rNoise(p) * 0.58 + rNoise(p * 2.1 + 7.0) * 0.3 + rNoise(p * 4.3) * 0.12; return smoothstep(0.5, 0.72, n); }
`;
export type Tricks = { wind?: number; bend?: boolean | number; clouds?: boolean; see?: boolean; detail?: boolean; up?: boolean; snow?: number; faces?: boolean };
export function enhance<T extends THREE.Material>(m: T, o: Tricks = {}): T {
  m.customProgramCacheKey = () => `roam:${JSON.stringify(o)}`;
  m.onBeforeCompile = sh => {
    Object.assign(sh.uniforms, { uTime: G.time, uPlayer: G.player, uCloud: G.cloud, uSeeAt: G.seeAt, uSeeDepth: G.seeDepth, uSeeR: G.seeR, uSnow: G.snow });
    sh.vertexShader = "uniform float uTime; uniform vec3 uPlayer; varying vec3 vWPos;\n" + (o.faces ? "flat varying vec3 vFaceAt;\n" : "") + sh.vertexShader.replace("#include <project_vertex>", /* glsl */`
      vec4 rW = vec4(transformed, 1.0);
      vec3 rO = vec3(0.0);
      #ifdef USE_INSTANCING
        rW = instanceMatrix * rW; rO = vec3(instanceMatrix[3]);
      #endif
      rW = modelMatrix * rW; rO = (modelMatrix * vec4(rO, 1.0)).xyz;
      float rH = max(0.0, transformed.y);
      ${o.wind ? /* glsl */`
        float rG = sin(uTime * 0.5 + rO.x * 0.09 + rO.z * 0.06) * 0.5 + 0.5;
        float rS = (sin(uTime * 1.6 + rO.x * 0.8 + rO.z * 0.6) + 0.5 * sin(uTime * 2.7 + rO.z * 1.3)) * (0.3 + rG);
        rW.x += rS * ${o.wind.toFixed(4)} * rH * rH; rW.z += rS * ${(o.wind * 0.55).toFixed(4)} * rH * rH;` : ""}
      ${o.bend ? /* glsl */`
        // (which way, and how far, goes by where the thing is rooted, so all of it leans together. Worked out corner by
        // corner, a flower you stood right on had its corners sent off in every direction, and lay round your feet a yard wide)
        vec2 rA = rO.xz - uPlayer.xz; float rD = length(rA);
        float rP = smoothstep(1.0, 0.1, rD) * ${typeof o.bend === "number" ? o.bend.toFixed(3) : "rH"} * 2.4 * step(abs(rO.y - uPlayer.y), 1.5);
        rW.xz += (rD > 0.0001 ? rA / rD : vec2(1.0, 0.0)) * rP; rW.y -= rP * 0.55;` : ""}
      vWPos = rW.xyz;
      ${o.faces ? "vFaceAt = rW.xyz;" : ""}
      vec4 mvPosition = viewMatrix * rW;
      gl_Position = projectionMatrix * mvPosition;`);
    let f = "uniform float uTime, uCloud, uSeeDepth, uSeeR, uSnow; uniform vec2 uSeeAt; varying vec3 vWPos;\n" + (o.faces ? "flat varying vec3 vFaceAt;\n" : "") + NOISE + sh.fragmentShader;
    if (o.see) f = f.replace("#include <clipping_planes_fragment>", /* glsl */`#include <clipping_planes_fragment>
      float seeD = length(gl_FragCoord.xy - uSeeAt);
      if (seeD < uSeeR && vViewPosition.z < uSeeDepth - 0.6) {
        float open = smoothstep(uSeeR, uSeeR * 0.5, seeD);
        float cell = mod(floor(gl_FragCoord.x) + floor(gl_FragCoord.y), 2.0);
        if (open > 0.8 || (open > 0.3 && cell < 0.5)) discard;
      }`);
    if (o.detail) f = f.replace("#include <color_fragment>", /* glsl */`#include <color_fragment>
      diffuseColor.rgb *= ${o.faces ? "mix(1.0, " : "("}0.9 + 0.14 * rNoise(vWPos.xz * 2.7) + 0.08 * rNoise(vWPos.xz * 0.45 + 3.0)${o.faces ? ", rLevel)" : ")"};`);
    if (o.snow) f = f.replace("#include <color_fragment>", /* glsl */`#include <color_fragment>
      diffuseColor.rgb = mix(diffuseColor.rgb, vec3(0.9, 0.93, 0.98) * (0.94 + 0.06 * rNoise(vWPos.xz * 1.7)), uSnow * ${o.snow.toFixed(2)});`);
    if (o.up) f = f.replace("#include <normal_fragment_begin>", "#include <normal_fragment_begin>\n normal = normalize((viewMatrix * vec4(0.0, 1.0, 0.0, 0.0)).xyz);");
    if (o.clouds) f = f.replace("#include <opaque_fragment>", /* glsl */`outgoingLight *= mix(1.0, 0.6, ${o.faces ? "mix(rCloud(vFaceAt.xz, uTime), rCloud(vWPos.xz, uTime), rLevel)" : "rCloud(vWPos.xz, uTime)"} * uCloud);
      #include <opaque_fragment>`);
    // (how level this face lies: 1 for ground you could stand on, 0 for a cliff. Worked out from the face itself, before anything's coloured)
    if (o.faces) f = f.replace("#include <color_fragment>", /* glsl */`float rLevel = smoothstep(0.5, 0.85, abs(normalize(cross(dFdx(vWPos), dFdy(vWPos))).y));
      #include <color_fragment>`);
    sh.fragmentShader = f;
  };
  return m;
}

// colour a shape by where each corner is (low to high, with a little unevenness), for trunks that
// darken toward the ground and treetops that catch the light
export function paint(g: THREE.BufferGeometry, low: THREE.ColorRepresentation, high: THREE.ColorRepresentation, y0: number, y1: number, rough = 0.08): THREE.BufferGeometry {
  const p = g.attributes.position, a = new THREE.Color(low), b = new THREE.Color(high), c = new THREE.Color(), out = new Float32Array(p.count * 3);
  for (let i = 0; i < p.count; i++) {
    const t = Math.max(0, Math.min(1, (p.getY(i) - y0) / (y1 - y0)));
    const n = Math.sin(p.getX(i) * 12.9898 + p.getY(i) * 78.233 + p.getZ(i) * 37.719) * 43758.5453;
    c.copy(a).lerp(b, t).offsetHSL(0, 0, ((n - Math.floor(n)) - 0.5) * rough);
    out.set([c.r, c.g, c.b], i * 3);
  }
  g.setAttribute("color", new THREE.BufferAttribute(out, 3));
  return g;
}
export const hash2 = (x: number, y: number) => { let h = (x * 374761393 + y * 668265263) | 0; h = (h ^ (h >>> 13)) * 1274126177 | 0; return ((h ^ (h >>> 16)) >>> 0) / 4294967296; };
