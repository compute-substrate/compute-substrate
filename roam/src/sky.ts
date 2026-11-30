// The sky, and the island's own day: sunrise, a long day, a golden evening, dusk, a short night with
// a moon and stars, and round again, every twenty minutes. It runs off the world's clock, so everyone
// on the island sees the same sky at the same moment. None of it touches the game's rules.
import * as THREE from "three";
import { G, NOISE } from "./gfx";

export const DAY = 20 * 60;     // seconds, one island day
const LIT = 0.76;               // how much of it the sun is up
// where the day stands: 0 midnight, 0.25 sunrise, 0.5 noon, 0.75 sunset
export function timeOfDay(nowMs = Date.now()) {
  const u = ((nowMs / 1000) % DAY) / DAY;
  return u < LIT ? 0.25 + (u / LIT) * 0.5 : 0.75 + ((u - LIT) / (1 - LIT)) * 0.5;
}
type Key = { e: number; zen: string; hor: string; light: string; li: number; hs: string; hg: string; hi: number; fog: string; exp: number };
// by how high the sun stands (-1 straight below, 0 on the horizon, 1 overhead)
const KEYS: Key[] = [
  { e: -1.0, zen: "#060a1c", hor: "#17254a", light: "#9db6ff", li: 0.62, hs: "#6880c8", hg: "#161c2c", hi: 0.62, fog: "#121c33", exp: 1.05 },
  { e: -0.14, zen: "#0a1030", hor: "#22315c", light: "#9db6ff", li: 0.62, hs: "#6880c8", hg: "#161c2c", hi: 0.62, fog: "#18233f", exp: 1.05 },
  { e: 0.0, zen: "#34487f", hor: "#ff9050", light: "#ff9558", li: 1.3, hs: "#b9a4c8", hg: "#4a3a30", hi: 0.78, fog: "#e39262", exp: 1.02 },
  { e: 0.2, zen: "#4a82c4", hor: "#f6caa0", light: "#ffd39c", li: 2.7, hs: "#cfe0ff", hg: "#5a4a32", hi: 1.08, fog: "#ecc6a0", exp: 1.05 },
  { e: 0.55, zen: "#2f7cd2", hor: "#c4e1f4", light: "#fff1d8", li: 3.0, hs: "#dcecff", hg: "#5c5a3c", hi: 1.18, fog: "#cde3f2", exp: 1.0 },
  { e: 1.0, zen: "#2f7cd2", hor: "#c4e1f4", light: "#fff1d8", li: 3.0, hs: "#dcecff", hg: "#5c5a3c", hi: 1.18, fog: "#cde3f2", exp: 1.0 },
];
export type SkyState = { tod: number; e: number; night: number; lightDir: THREE.Vector3; sunDir: THREE.Vector3; light: THREE.Color; li: number; zenith: THREE.Color; horizon: THREE.Color; fog: THREE.Color; exposure: number };

export function makeSky(scene: THREE.Scene, shadows: number) {
  const st: SkyState = { tod: 0.6, e: 0.5, night: 0, lightDir: new THREE.Vector3(0, 1, 0), sunDir: new THREE.Vector3(0, 1, 0), light: new THREE.Color(), li: 1, zenith: new THREE.Color(), horizon: new THREE.Color(), fog: new THREE.Color(), exposure: 1 };
  const moonDir = new THREE.Vector3();
  const U = { uZenith: { value: st.zenith }, uHorizon: { value: st.horizon }, uSunDir: { value: st.sunDir }, uSunCol: { value: new THREE.Color() }, uMoonDir: { value: moonDir }, uNight: { value: 0 }, uTime: G.time };
  const dome = new THREE.Mesh(new THREE.SphereGeometry(420, 40, 20), new THREE.ShaderMaterial({
    side: THREE.BackSide, depthWrite: false, fog: false, uniforms: U,
    vertexShader: "varying vec3 vDir; void main(){ vDir = position; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }",
    fragmentShader: /* glsl */`uniform vec3 uZenith, uHorizon, uSunDir, uSunCol, uMoonDir; uniform float uNight, uTime; varying vec3 vDir;
      ${NOISE}
      float fbm(vec2 p){ float a = 0.5, s = 0.0; for (int i = 0; i < 4; i++) { s += a * rNoise(p); p = p * 2.03 + 11.0; a *= 0.5; } return s; }
      void main(){
        vec3 d = normalize(vDir);
        float up = max(d.y, 0.0);
        vec3 c = mix(uHorizon, uZenith, pow(up, 0.5));
        float day = 1.0 - uNight;
        float sd = max(dot(d, uSunDir), 0.0);
        c += uSunCol * (pow(sd, 6.0) * 0.22 + pow(sd, 48.0) * 0.45 + smoothstep(0.9992, 0.9996, sd) * 8.0) * day;
        float md = max(dot(d, uMoonDir), 0.0);
        c += vec3(0.82, 0.9, 1.0) * (smoothstep(0.9988, 0.9992, md) * 3.0 + pow(md, 160.0) * 0.35) * uNight;
        // (stars and clouds are only above the horizon; below it the sums are done as if on it, since
        // further down they'd divide by nothing, and what that gives isn't a number)
        float hy = max(d.y, 0.0);
        // (each star is its own: where it sits in its patch of sky, how big and how bright, and when it
        // twinkles. Most are small and faint, a few are not, and no two keep time)
        vec2 sp = d.xz / (hy + 0.4) * 46.0, sc = floor(sp); float sr = rHash(sc), s1 = rHash(sc + 19.19), s2 = rHash(sc + 47.31);
        vec2 sat = 0.25 + 0.5 * vec2(rHash(sc + 3.7), rHash(sc + 8.3));
        float sbig = 0.085 + 0.15 * s1 * s1;
        float star = step(0.96, sr) * smoothstep(sbig, sbig * 0.3, length(fract(sp) - sat)) * (0.4 + 1.1 * s1 * s1) * (0.74 + 0.26 * sin(uTime * (0.6 + 1.9 * s2) + s2 * 61.0));
        c += vec3(0.9, 0.95, 1.0) * star * uNight * smoothstep(0.02, 0.3, d.y) * 2.6;
        vec2 cp = d.xz / (hy + 0.22) * 1.5 + uTime * vec2(0.007, 0.0035);
        float cover = fbm(cp);
        float cl = smoothstep(0.5, 0.78, cover) * smoothstep(0.03, 0.22, d.y);
        vec3 lit = mix(uHorizon * 1.1 + uSunCol * 0.3, vec3(1.0), 0.4) * (0.75 + 0.5 * smoothstep(0.5, 0.9, cover));
        vec3 cloud = mix(lit, uZenith * 2.2 + vec3(0.03, 0.04, 0.07), uNight * 0.85);
        c = mix(c, cloud, cl * 0.9);
        c = mix(c, uHorizon * 0.9, smoothstep(0.0, -0.12, d.y));
        gl_FragColor = vec4(c, 1.0);
        #include <tonemapping_fragment>
        #include <colorspace_fragment>
      }`,
  }));
  dome.frustumCulled = false; dome.renderOrder = -10;
  scene.add(dome);
  scene.fog = new THREE.Fog("#ecc6a0", 30, 120);
  const hemi = new THREE.HemisphereLight("#cfe0ff", "#5a4a32", 1.1);
  const sun = new THREE.DirectionalLight("#ffd9a8", 2.6);
  sun.castShadow = shadows > 0;
  if (shadows) {
    sun.shadow.mapSize.set(shadows, shadows);
    Object.assign(sun.shadow.camera, { left: -24, right: 24, top: 24, bottom: -24, near: 1, far: 140 });
    sun.shadow.bias = -0.0005; sun.shadow.normalBias = 0.05; sun.shadow.radius = 2.5;
  }
  scene.add(hemi, sun, sun.target);

  const A = new THREE.Color(), B = new THREE.Color();
  const mix = (get: (k: Key) => string, a: Key, b: Key, t: number, out: THREE.Color) => out.copy(A.set(get(a))).lerp(B.set(get(b)), t);
  function update(focus: THREE.Vector3, nowMs = Date.now(), force?: number): SkyState {
    const tod = force ?? timeOfDay(nowMs), a = (tod - 0.25) * Math.PI * 2;
    st.tod = tod;
    st.sunDir.set(Math.cos(a) * 0.82, Math.sin(a) * 0.9, -0.42).normalize();
    const e = st.e = st.sunDir.y;
    moonDir.set(-st.sunDir.x * 0.8, Math.max(0.45, -st.sunDir.y), 0.5).normalize();
    let i = 0; while (i < KEYS.length - 2 && e > KEYS[i + 1].e) i++;
    const k0 = KEYS[i], k1 = KEYS[i + 1], t = Math.max(0, Math.min(1, (e - k0.e) / (k1.e - k0.e)));
    const num = (g: (k: Key) => number) => g(k0) + (g(k1) - g(k0)) * t;
    mix(k => k.zen, k0, k1, t, st.zenith); mix(k => k.hor, k0, k1, t, st.horizon); mix(k => k.fog, k0, k1, t, st.fog); mix(k => k.light, k0, k1, t, st.light);
    st.night = Math.max(0, Math.min(1, (0.02 - e) / 0.16));
    // the sun lights the land while it's up, the moon after; the light dips as they change over
    const SWAP = -0.05, dip = Math.min(1, Math.abs(e - SWAP) / 0.07);
    st.lightDir.copy(e > SWAP ? st.sunDir : moonDir);
    st.li = num(k => k.li) * dip; st.exposure = num(k => k.exp);
    sun.color.copy(st.light); sun.intensity = st.li;
    sun.position.copy(focus).addScaledVector(st.lightDir, 70); sun.target.position.copy(focus); sun.target.updateMatrixWorld();
    mix(k => k.hs, k0, k1, t, hemi.color); mix(k => k.hg, k0, k1, t, hemi.groundColor); hemi.intensity = num(k => k.hi);
    (scene.fog as THREE.Fog).color.copy(st.fog);
    U.uSunCol.value.copy(A.set(k0.light)).lerp(B.set(k1.light), t); U.uNight.value = st.night;
    dome.position.set(focus.x, 0, focus.z);
    G.cloud.value = 1 - st.night * 0.75;
    return st;
  }
  return { update, state: st, sun };
}
