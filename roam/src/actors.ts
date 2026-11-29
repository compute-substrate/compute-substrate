// You and the creatures, built from simple shapes and moved by hand: legs that swing as you walk,
// an axe raised and brought down, a sword swung, a wolf's lunge, a slime's squash. What they do comes
// from the sim; how it looks is all here.
import * as THREE from "three";

const mat = (color: THREE.ColorRepresentation, o: Partial<THREE.MeshStandardMaterialParameters> = {}) => new THREE.MeshStandardMaterial({ color, roughness: 0.8, flatShading: true, ...o });
const box = (w: number, h: number, d: number, m: THREE.Material, y = 0) => { const b = new THREE.Mesh(new THREE.BoxGeometry(w, h, d).translate(0, y, 0), m); b.castShadow = true; return b; };
const pivot = (x: number, y: number, z: number, ...kids: THREE.Object3D[]) => { const g = new THREE.Group(); g.position.set(x, y, z); g.add(...kids); return g; };
const WHITE = new THREE.Color("#ffffff");
const ease = (x: number) => x < 0 ? 0 : x > 1 ? 1 : x * x * (3 - 2 * x);
const hsl = (h: number, s: number, l: number) => new THREE.Color().setHSL(h, s, l);
const hue = (key: string, salt: number) => { let h = salt; for (const c of key.toLowerCase()) h = (h * 31 + c.charCodeAt(0)) >>> 0; return h; };

// what an actor is doing this frame, worked out by the page from the sim
export type Doing = { moving: boolean; action: "idle" | "chop" | "fight" | "pick"; swingAt: number; hurtAt: number; deadAt: number; heading: number };

// ── you ──
export function person(key: string) {
  const coat = hsl((hue(key, 7) % 360) / 360, 0.45, 0.45), trim = coat.clone().offsetHSL(0, 0, -0.15);
  const skin = [hsl(0.07, 0.45, 0.72), hsl(0.06, 0.4, 0.6), hsl(0.06, 0.35, 0.45), hsl(0.05, 0.35, 0.33)][hue(key, 3) % 4];
  const hair = [hsl(0.07, 0.4, 0.2), hsl(0.08, 0.45, 0.35), hsl(0.11, 0.5, 0.6), hsl(0, 0, 0.12), hsl(0.03, 0.55, 0.35)][hue(key, 5) % 5];
  const M = { coat: mat(coat), trim: mat(trim), skin: mat(skin), hair: mat(hair), legs: mat("#3c4250"), boot: mat("#3a2a20"), steel: mat("#c8ccd2", { metalness: 0.6, roughness: 0.35 }), wood: mat("#7a5434") };
  const root = new THREE.Group(), body = new THREE.Group(); root.add(body);
  const legL = pivot(-0.09, 0.42, 0, box(0.12, 0.34, 0.13, M.legs, -0.17), box(0.13, 0.1, 0.18, M.boot, -0.37).translateZ(0.02));
  const legR = pivot(0.09, 0.42, 0, box(0.12, 0.34, 0.13, M.legs, -0.17), box(0.13, 0.1, 0.18, M.boot, -0.37).translateZ(0.02));
  const torso = pivot(0, 0.42, 0, box(0.34, 0.4, 0.2, M.coat, 0.2), box(0.36, 0.06, 0.22, M.trim, 0.03), box(0.36, 0.2, 0.21, M.coat, -0.04));
  const head = pivot(0, 0.86, 0, box(0.26, 0.26, 0.24, M.skin, 0.13), box(0.28, 0.1, 0.26, M.hair, 0.28), box(0.28, 0.16, 0.06, M.hair, 0.2).translateZ(-0.11),
    box(0.04, 0.04, 0.02, mat("#1d1a20"), 0.15).translateX(-0.06).translateZ(0.125), box(0.04, 0.04, 0.02, mat("#1d1a20"), 0.15).translateX(0.06).translateZ(0.125));
  const axe = pivot(0, -0.36, 0.05, box(0.035, 0.5, 0.035, M.wood, 0.05), box(0.04, 0.12, 0.16, M.steel, 0.26).translateZ(0.07));
  const sword = pivot(0, -0.36, 0.05, box(0.04, 0.12, 0.04, M.wood, 0), box(0.12, 0.03, 0.05, M.trim, 0.07), box(0.03, 0.5, 0.07, M.steel, 0.34));
  const armL = pivot(-0.23, 0.78, 0, box(0.1, 0.34, 0.11, M.coat, -0.16), box(0.09, 0.08, 0.09, M.skin, -0.36));
  const armR = pivot(0.23, 0.78, 0, box(0.1, 0.34, 0.11, M.coat, -0.16), box(0.09, 0.08, 0.09, M.skin, -0.36), axe, sword);
  body.add(legL, legR, torso, head, armL, armR);
  root.scale.setScalar(1.25);
  let phase = 0, face = 0;
  function animate(d: Doing, now: number, dt: number) {
    // turn smoothly toward where you're heading
    let diff = d.heading - face; while (diff > Math.PI) diff -= Math.PI * 2; while (diff < -Math.PI) diff += Math.PI * 2;
    face += diff * Math.min(1, dt * 12); root.rotation.y = face;
    axe.visible = d.action === "chop"; sword.visible = d.action === "fight";
    const since = now - d.swingAt, hurt = Math.max(0, 1 - (now - d.hurtAt) / 0.35);
    if (d.moving) {
      phase += dt * 9.5;
      const sw = Math.sin(phase);
      legL.rotation.x = sw * 0.75; legR.rotation.x = -sw * 0.75;
      armL.rotation.set(-sw * 0.6, 0, 0.05); armR.rotation.set(sw * 0.6, 0, -0.05);
      body.position.y = Math.abs(Math.cos(phase)) * 0.05; torso.rotation.x = 0.08; head.rotation.x = 0;
    } else {
      phase = 0;
      legL.rotation.x *= 0.8; legR.rotation.x *= 0.8;
      const breathe = Math.sin(now * 2.2) * 0.015;
      body.position.y = breathe; torso.rotation.x = 0; head.rotation.x = 0;
      armL.rotation.set(0, 0, 0.06 + breathe); armR.rotation.set(0, 0, -0.06 - breathe);
      if (d.action === "chop") {
        // raise the axe over the shoulder, then bring it down hard
        const k = since < 0.9 ? since / 0.9 : 1, up = ease(k / 0.55), down = ease((k - 0.55) / 0.2);
        const a = since > 0.9 ? -0.4 + Math.sin(now * 1.5) * 0.05 : -0.4 - up * 2.2 + down * 2.9;
        armR.rotation.set(a, 0, -0.1); armL.rotation.set(a * 0.85, 0, 0.1); torso.rotation.x = -up * 0.15 + down * 0.25; head.rotation.x = down * 0.1;
      } else if (d.action === "fight") {
        // a sideways slash
        const k = Math.min(1, since / 0.35), wind = ease(k / 0.4), cut = ease((k - 0.4) / 0.4);
        armR.rotation.set(-1.2 - wind * 0.6 + cut * 0.4, 0, -0.4 - wind * 0.8 + cut * 2.2); torso.rotation.y = wind * 0.4 - cut * 0.7; armL.rotation.set(-0.4, 0, 0.3);
        legL.rotation.x = -0.25; legR.rotation.x = 0.2;
      } else if (d.action === "pick") {
        const k = Math.min(1, since / 0.6), bend = Math.sin(k * Math.PI);
        torso.rotation.x = bend * 0.6; head.rotation.x = bend * 0.3; armR.rotation.set(-bend * 1.2, 0, 0); armL.rotation.set(-bend * 1.0, 0, 0); body.position.y = -bend * 0.12;
      }
    }
    if (d.action !== "fight") torso.rotation.y *= 0.8;
    // flinch when hit
    body.rotation.x = -hurt * 0.25; body.position.z = -hurt * 0.08;
  }
  return { root, animate };
}

// ── creatures ──
export type Kind = "slime" | "wolf" | "bear";
export function creature(kind: Kind) {
  const root = new THREE.Group(), body = new THREE.Group(); root.add(body);
  const parts: { legs: THREE.Object3D[]; head?: THREE.Object3D; tail?: THREE.Object3D; mats: THREE.MeshStandardMaterial[] } = { legs: [], mats: [] };
  const m = (c: string, o: Partial<THREE.MeshStandardMaterialParameters> = {}) => { const x = mat(c, o); parts.mats.push(x); return x; };
  if (kind === "slime") {
    const goo = m("#6fcf5a", { transparent: true, opacity: 0.86, roughness: 0.25, flatShading: false, emissive: "#1d4a12" });
    const blob = new THREE.Mesh(new THREE.SphereGeometry(0.38, 20, 14, 0, Math.PI * 2, 0, Math.PI * 0.62).translate(0, -0.05, 0), goo); blob.castShadow = true;
    const eyeM = mat("#132010"); const e1 = new THREE.Mesh(new THREE.SphereGeometry(0.05, 8, 6), eyeM), e2 = e1.clone();
    e1.position.set(-0.11, 0.2, 0.28); e2.position.set(0.11, 0.2, 0.28);
    const shine = new THREE.Mesh(new THREE.SphereGeometry(0.07, 8, 6), new THREE.MeshBasicMaterial({ color: "#ffffff", transparent: true, opacity: 0.6 })); shine.position.set(-0.15, 0.3, 0.15);
    body.add(blob, e1, e2, shine);
  } else {
    const big = kind === "bear", fur = m(big ? "#6a4a32" : "#8d929a"), dark = m(big ? "#4a3222" : "#5d626a"), s = big ? 1.5 : 1;
    const torso = new THREE.Mesh(new THREE.CapsuleGeometry(0.17 * s, 0.42 * s, 4, 8).rotateX(Math.PI / 2), fur); torso.castShadow = true; torso.position.y = 0.42 * s;
    const head = pivot(0, 0.52 * s, 0.34 * s, box(0.22 * s, 0.2 * s, 0.22 * s, fur), box(0.12 * s, 0.1 * s, 0.16 * s, dark).translateZ(0.17 * s).translateY(-0.03 * s));
    const ear = (x: number) => { const e = new THREE.Mesh(new THREE.ConeGeometry(0.05 * s, big ? 0.06 * s : 0.12 * s, 4), dark); e.position.set(x, 0.13 * s, -0.02); e.castShadow = true; return e; };
    head.add(ear(-0.07 * s), ear(0.07 * s));
    const eyeM = mat(big ? "#1a120c" : "#f3d36a", { emissive: big ? "#000" : "#5a4410" });
    const eye = (x: number) => { const e = new THREE.Mesh(new THREE.SphereGeometry(0.022 * s, 6, 4), eyeM); e.position.set(x, 0.04 * s, 0.11 * s); return e; };
    head.add(eye(-0.06 * s), eye(0.06 * s));
    parts.head = head;
    for (const [x, z] of [[-0.1, 0.2], [0.1, 0.2], [-0.1, -0.2], [0.1, -0.2]]) { const l = pivot(x * s, 0.34 * s, z * s, box(0.08 * s, 0.32 * s, 0.08 * s, dark, -0.16 * s)); parts.legs.push(l); }
    if (!big) { const tail = pivot(0, 0.48 * s, -0.36 * s, box(0.06, 0.06, 0.3, fur, 0).translateZ(-0.14)); tail.rotation.x = 0.5; parts.tail = tail; body.add(tail); }
    body.add(torso, head, ...parts.legs);
  }
  let phase = 0, face = 0;
  function animate(d: Doing, now: number, dt: number, attackAt: number) {
    let diff = d.heading - face; while (diff > Math.PI) diff -= Math.PI * 2; while (diff < -Math.PI) diff += Math.PI * 2;
    face += diff * Math.min(1, dt * 8); root.rotation.y = face;
    const flash = Math.max(0, 1 - (now - d.hurtAt) / 0.15), lunge = Math.max(0, 1 - (now - attackAt) / 0.3);
    for (const x of parts.mats) { const base = (x.userData.base ??= x.emissive.clone()) as THREE.Color; x.emissive.copy(base).lerp(WHITE, flash * 0.7); }
    if (d.deadAt) {
      const k = Math.min(1, (now - d.deadAt) / 0.6);
      body.rotation.z = ease(k) * (kind === "slime" ? 0 : Math.PI / 2); body.scale.setScalar(kind === "slime" ? 1 - k * 0.9 : 1); body.position.y = -Math.max(0, (now - d.deadAt - 0.8)) * 0.5;
      return;
    }
    body.rotation.z = 0; body.position.y = 0; body.scale.setScalar(1);
    if (kind === "slime") {
      phase += dt * (d.moving ? 8 : 3);
      const sq = Math.sin(phase) * (d.moving ? 0.18 : 0.06);
      body.scale.set(1 + sq, 1 - sq, 1 + sq); body.position.y = d.moving ? Math.max(0, Math.sin(phase)) * 0.12 : 0;
      body.position.z = lunge * 0.3; body.scale.y *= 1 + lunge * 0.3;
    } else {
      if (d.moving) phase += dt * 10;
      const sw = d.moving ? Math.sin(phase) * 0.6 : 0;
      parts.legs.forEach((l, i) => { l.rotation.x = (i === 0 || i === 3 ? sw : -sw); });
      body.position.y = d.moving ? Math.abs(Math.sin(phase)) * 0.04 : Math.sin(now * 2) * 0.01;
      if (parts.tail) parts.tail.rotation.y = Math.sin(now * (d.moving ? 12 : 4)) * 0.4;
      if (parts.head) { parts.head.rotation.x = lunge * 0.5 - (d.moving ? 0 : Math.sin(now * 0.7) * 0.05); parts.head.position.z = (kind === "bear" ? 0.51 : 0.34) + lunge * 0.12; }
      body.position.z = lunge * 0.25;
    }
  }
  return { root, animate };
}
