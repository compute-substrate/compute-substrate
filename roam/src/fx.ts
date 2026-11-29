// What happens, shown for a moment: chips and leaves and dust, sparks, the arc of a blade, a flash
// where it lands, rings on the ground where you tapped and under what you're after, flowers coming up
// round your feet when you level, and the camera shaking when something heavy happens.
import * as THREE from "three";
import { mergeGeometries } from "three/addons/utils/BufferGeometryUtils.js";
import { G, paint } from "./gfx";
import { heightAt } from "./land";

export function makeFx(scene: THREE.Scene) {
  // ── two clouds of points: ordinary ones (chips, leaves, dust), and ones that glow (sparks) ──
  const cloud = (n: number, additive: boolean) => {
    const pos = new Float32Array(n * 3), col = new Float32Array(n * 3), size = new Float32Array(n), alpha = new Float32Array(n), vel = new Float32Array(n * 3), life = new Float32Array(n), span = new Float32Array(n), grav = new Float32Array(n), base = new Float32Array(n);
    const g = new THREE.BufferGeometry();
    g.setAttribute("position", new THREE.BufferAttribute(pos, 3)); g.setAttribute("color", new THREE.BufferAttribute(col, 3)); g.setAttribute("aSize", new THREE.BufferAttribute(size, 1)); g.setAttribute("aAlpha", new THREE.BufferAttribute(alpha, 1));
    const m = new THREE.ShaderMaterial({
      transparent: true, depthWrite: false, blending: additive ? THREE.AdditiveBlending : THREE.NormalBlending, uniforms: { uScale: { value: 600 } },
      vertexShader: "attribute float aSize, aAlpha; attribute vec3 color; varying vec3 vC; varying float vA; uniform float uScale; void main(){ vC = color; vA = aAlpha; vec4 mv = modelViewMatrix * vec4(position, 1.0); gl_PointSize = aSize * uScale / -mv.z; gl_Position = projectionMatrix * mv; }",
      fragmentShader: `varying vec3 vC; varying float vA; void main(){ float d = length(gl_PointCoord - 0.5); if (d > 0.5) discard; gl_FragColor = vec4(vC, vA * ${additive ? "smoothstep(0.5, 0.0, d)" : "smoothstep(0.5, 0.35, d)"});
        #include <tonemapping_fragment>
        #include <colorspace_fragment>
      }`,
    });
    const pts = new THREE.Points(g, m); pts.frustumCulled = false; pts.renderOrder = 5; scene.add(pts);
    let next = 0;
    const c = new THREE.Color();
    const emit = (at: THREE.Vector3, o: { n: number; colors: string[]; speed?: number; up?: number; size?: number; life?: number; gravity?: number; spread?: number; glow?: number }) => {
      for (let i = 0; i < o.n; i++) {
        const k = next++ % n, a = Math.random() * 6.283, sp = (o.speed ?? 2) * (0.4 + Math.random() * 0.8), sd = o.spread ?? 0.1;
        pos.set([at.x + (Math.random() - 0.5) * sd, at.y + (Math.random() - 0.5) * sd, at.z + (Math.random() - 0.5) * sd], k * 3);
        c.set(o.colors[Math.floor(Math.random() * o.colors.length)]).multiplyScalar(o.glow ?? 1); col.set([c.r, c.g, c.b], k * 3);
        vel.set([Math.cos(a) * sp, (o.up ?? 2) * (0.5 + Math.random() * 0.8), Math.sin(a) * sp], k * 3);
        span[k] = life[k] = (o.life ?? 0.8) * (0.7 + Math.random() * 0.6); grav[k] = o.gravity ?? 7; base[k] = (o.size ?? 0.09) * (0.7 + Math.random() * 0.6);
      }
    };
    const step = (dt: number, h: number) => {
      m.uniforms.uScale.value = h * 0.9;
      for (let k = 0; k < n; k++) {
        if (life[k] <= 0) { if (alpha[k]) { alpha[k] = 0; size[k] = 0; } continue; }
        life[k] -= dt; vel[k * 3 + 1] -= grav[k] * dt;
        pos[k * 3] += vel[k * 3] * dt; pos[k * 3 + 1] += vel[k * 3 + 1] * dt; pos[k * 3 + 2] += vel[k * 3 + 2] * dt;
        const a = Math.max(0, life[k] / span[k]); alpha[k] = Math.min(1, a * 2.2); size[k] = base[k] * (additive ? a : 0.6 + 0.4 * a);
      }
      g.attributes.position.needsUpdate = g.attributes.aSize.needsUpdate = g.attributes.aAlpha.needsUpdate = g.attributes.color.needsUpdate = true;
    };
    return { emit, step };
  };
  const bits = cloud(500, false), sparks = cloud(400, true);

  // ── shapes that flare and fade ──
  type Flare = { m: THREE.Mesh; t0: number; life: number; tick: (a: number, m: THREE.Mesh) => void };
  const flares: Flare[] = [];
  const glowM = (color: string, k = 2) => new THREE.MeshBasicMaterial({ color: new THREE.Color(color).multiplyScalar(k), transparent: true, blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide, fog: false });
  const flare = (g: THREE.BufferGeometry, mat: THREE.MeshBasicMaterial, now: number, life: number, tick: Flare["tick"]) => { const m = new THREE.Mesh(g, mat); m.renderOrder = 6; scene.add(m); flares.push({ m, t0: now, life, tick }); return m; };
  const arcG = new THREE.RingGeometry(0.74, 0.92, 20, 1, -Math.PI / 2 - 0.9, 1.8).rotateX(-Math.PI / 2);   // centred straight ahead
  const ringG = new THREE.RingGeometry(0.8, 1, 40).rotateX(-Math.PI / 2), discG = new THREE.CircleGeometry(1, 20), thinG = new THREE.RingGeometry(0.93, 1, 48).rotateX(-Math.PI / 2);
  // the sweep of a blade, in front of whoever swung it
  function slash(at: THREE.Vector3, heading: number, side: number, now: number) {
    const m = flare(arcG, glowM("#fff0cc", 1.15), now, 0.2, (a, x) => { (x.material as THREE.MeshBasicMaterial).opacity = (1 - a) ** 2 * 0.6; x.rotation.y = heading + side * (1.3 - a * 2.6); x.scale.setScalar(0.95 + a * 0.25); });
    m.position.copy(at).setY(at.y + 0.85); m.rotation.z = side * 0.25;
  }
  // a burst where something lands
  function impact(at: THREE.Vector3, now: number, color = "#fff1c4", size = 0.5) {
    const m = flare(discG, glowM(color, 1.5), now, 0.14, (a, x) => { (x.material as THREE.MeshBasicMaterial).opacity = (1 - a) * 0.7; x.scale.setScalar(size * (0.25 + a * 0.75)); x.quaternion.copy(camQ); });
    m.position.copy(at);
  }
  // a ring spreading over the ground
  function ring(at: THREE.Vector3, now: number, color: string, from: number, to: number, life = 0.6, k = 1.6) {
    const m = flare(ringG, glowM(color, k), now, life, (a, x) => { (x.material as THREE.MeshBasicMaterial).opacity = (1 - a) * 0.9; x.scale.setScalar(from + (to - from) * (1 - (1 - a) ** 2)); });
    m.position.copy(at).setY(at.y + 0.07);
  }
  // ── A level gained: the island's own way of saying so. Flowers come up in a ring round your feet, in
  // the skill's colour, one after another the way round, and stay a little while; lights rise out of the
  // grass and wind up past you, like the fireflies that come out after dark; and a ripple goes out over
  // the ground as it would over water. (A level ending in 0, or 99, brings a second ring of flowers.)
  // In the snow the flowers come up white. ──
  const FLOWERS = 72, MOTES = 120;
  const stemG = mergeGeometries([
    paint(new THREE.CylinderGeometry(0.011, 0.02, 0.27, 4).translate(0, 0.135, 0).toNonIndexed(), "#3f7a35", "#5fa04a", 0, 0.27, 0.05),
    paint(new THREE.ConeGeometry(0.05, 0.11, 3).rotateZ(-1.1).translate(0.05, 0.1, 0).toNonIndexed(), "#4c8f3f", "#63a84e", 0.05, 0.15, 0.05),
    paint(new THREE.IcosahedronGeometry(0.036, 0).translate(0, 0.305, 0), "#ffd24a", "#ffe58a", 0.27, 0.34, 0.04),
  ])!;
  const petalG = new THREE.ConeGeometry(0.115, 0.07, 6, 1).rotateX(Math.PI).translate(0, 0.275, 0).toNonIndexed(); petalG.computeVertexNormals();
  const stems = new THREE.InstancedMesh(stemG, new THREE.MeshStandardMaterial({ vertexColors: true, flatShading: true, roughness: 0.85 }), FLOWERS);
  const petals = new THREE.InstancedMesh(petalG, new THREE.MeshStandardMaterial({ flatShading: true, roughness: 0.7, side: THREE.DoubleSide }), FLOWERS);
  const nothing = new THREE.Matrix4().makeScale(0, 0, 0), tint = new THREE.Color(), white = new THREE.Color("#ffffff");
  for (const m of [stems, petals]) { m.frustumCulled = false; m.castShadow = true; for (let i = 0; i < FLOWERS; i++) m.setMatrixAt(i, nothing); scene.add(m); }
  for (let i = 0; i < FLOWERS; i++) petals.setColorAt(i, white);
  type Flower = { x: number; y: number; z: number; size: number; turn: number; from: number; until: number; lean: number };
  const flowers: (Flower | null)[] = Array(FLOWERS).fill(null); let nextFlower = 0;
  const put = new THREE.Object3D();
  // the lights: each winds up round where you stood, drawing in a little as it climbs, blinking as fireflies do
  type Mote = { x: number; y: number; z: number; a: number; r: number; spin: number; rise: number; from: number; life: number; size: number; ph: number };
  const motes: (Mote | null)[] = Array(MOTES).fill(null); let nextMote = 0;
  const moteG = new THREE.BufferGeometry(), mP = new Float32Array(MOTES * 3), mC = new Float32Array(MOTES * 3), mS = new Float32Array(MOTES), mA = new Float32Array(MOTES);
  moteG.setAttribute("position", new THREE.BufferAttribute(mP, 3)); moteG.setAttribute("color", new THREE.BufferAttribute(mC, 3)); moteG.setAttribute("aSize", new THREE.BufferAttribute(mS, 1)); moteG.setAttribute("aAlpha", new THREE.BufferAttribute(mA, 1));
  const moteM = new THREE.ShaderMaterial({
    transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, uniforms: { uScale: { value: 600 } },
    vertexShader: "attribute float aSize, aAlpha; attribute vec3 color; varying vec3 vC; varying float vA; uniform float uScale; void main(){ vC = color; vA = aAlpha; vec4 mv = modelViewMatrix * vec4(position, 1.0); gl_PointSize = aSize * uScale / -mv.z; gl_Position = projectionMatrix * mv; }",
    fragmentShader: `varying vec3 vC; varying float vA; void main(){ float d = length(gl_PointCoord - 0.5); if (d > 0.5) discard; float core = 1.0 - smoothstep(0.0, 0.5, d); gl_FragColor = vec4(vC, vA * core * core);
      #include <tonemapping_fragment>
      #include <colorspace_fragment>
    }`,
  });
  const motePts = new THREE.Points(moteG, moteM); motePts.frustumCulled = false; motePts.renderOrder = 5; scene.add(motePts);
  function rise(at: THREE.Vector3, now: number, n: number, colors: string[], wide = 1) {
    for (let i = 0; i < n; i++) {
      const k = nextMote++ % MOTES, a = Math.random() * 6.283;
      motes[k] = { x: at.x, y: at.y + 0.1 + Math.random() * 0.4, z: at.z, a, r: (0.5 + Math.random() * 0.95) * wide, spin: 1.1 + Math.random() * 1.1, rise: 0.7 + Math.random() * 0.8, from: now + Math.random() * 0.8, life: 2.4 + Math.random() * 1.3, size: 0.2 + Math.random() * 0.15, ph: Math.random() * 6.283 };
      tint.set(colors[i % colors.length]).multiplyScalar(3.2); mC.set([tint.r, tint.g, tint.b], k * 3);
    }
    moteG.attributes.color.needsUpdate = true;
  }
  function levelUp(at: THREE.Vector3, now: number, colour = "#ffe9a8", big = false) {
    const snow = G.snow.value > 0.5, pale = new THREE.Color(colour).lerp(white, 0.08);
    for (let ringNo = 0; ringNo < (big ? 2 : 1); ringNo++) {
      const n = ringNo ? 20 : 14, start = Math.random() * 6.283;
      for (let i = 0; i < n; i++) {
        const a = start + (i + (Math.random() - 0.5) * 0.5) / n * 6.283, r = (ringNo ? 1.95 : 1.15) + (Math.random() - 0.5) * 0.4, x = at.x + Math.cos(a) * r, z = at.z + Math.sin(a) * r, y = heightAt(x, z);
        if (y < 0.06 || Math.abs(y - at.y) > 1.2) continue;   // not out on the water, nor up a cliff
        const k = nextFlower++ % FLOWERS, from = now + 0.12 + ringNo * 0.35 + i / n * 0.55;
        flowers[k] = { x, y, z, size: 1.45 + Math.random() * 0.7, turn: Math.random() * 6.283, from, until: from + 8.5 + Math.random() * 1.5, lean: (Math.random() - 0.5) * 0.3 };
        petals.setColorAt(k, snow ? tint.set("#f4f8ff") : i % 4 === 3 ? tint.set("#fff6e6") : tint.copy(pale).offsetHSL((Math.random() - 0.5) * 0.03, 0, (Math.random() - 0.5) * 0.08));
      }
    }
    petals.instanceColor!.needsUpdate = true;
    const soft = snow ? "#f4f8ff" : pale.getStyle();
    rise(at, now, big ? 50 : 34, ["#ffe9a8", "#fff6d8", soft, "#ffd98a"], big ? 1.3 : 1);
    // petals, thrown up and let fall
    bits.emit(new THREE.Vector3(at.x, at.y + 0.5, at.z), { n: big ? 30 : 18, colors: [soft, soft, "#fff6e6"], speed: 1.5, up: 3, size: 0.13, life: 1.7, gravity: 3.2, spread: 0.9 });
    for (const [dt, to, life] of [[0, 2.1, 1.3], [0.4, 1.5, 1.2]]) { const m = flare(thinG, glowM(soft, 1.5), now + dt, life, (a, x) => { (x.material as THREE.MeshBasicMaterial).opacity = (1 - a) ** 1.5 * 0.8; x.scale.setScalar(0.25 + (to - 0.25) * (1 - (1 - a) ** 2)); }); m.position.copy(at).setY(at.y + 0.07); }
  }
  // something rare come by: no flowers, only the lights, gold, and more of them
  function found(at: THREE.Vector3, now: number) {
    rise(at, now, 40, ["#ffd76a", "#fff3c4", "#ffb84a"], 1.2);
    const m = flare(thinG, glowM("#ffd76a", 1.4), now, 1.4, (a, x) => { (x.material as THREE.MeshBasicMaterial).opacity = (1 - a) ** 1.5 * 0.7; x.scale.setScalar(0.25 + 2 * (1 - (1 - a) ** 2)); }); m.position.copy(at).setY(at.y + 0.07);
    sparks.emit(new THREE.Vector3(at.x, at.y + 1.1, at.z), { n: 18, colors: ["#ffe9a8", "#ffffff", "#ffc85a"], speed: 1.4, up: 2.6, size: 0.12, life: 1, gravity: 2.5, spread: 0.3, glow: 2.2 });
  }
  const back = (t: number) => { const c = 2.2, u = t - 1; return 1 + (c + 1) * u * u * u + c * u * u; };   // grows a little past its size, and settles
  function grow(now: number, viewH: number) {
    let any = false;
    for (let k = 0; k < FLOWERS; k++) {
      const f = flowers[k]; if (!f) continue;
      any = true;
      if (now >= f.until) { flowers[k] = null; stems.setMatrixAt(k, nothing); petals.setMatrixAt(k, nothing); continue; }
      const t = now - f.from, s = t <= 0 ? 0 : f.size * (t < 0.6 ? back(t / 0.6) : 1) * Math.min(1, (f.until - now) / 1.3);
      put.position.set(f.x, f.y - 0.02, f.z); put.rotation.set(Math.sin(now * 1.6 + f.turn) * 0.07 + f.lean, f.turn, Math.cos(now * 1.3 + f.turn) * 0.07); put.scale.setScalar(Math.max(0, s)); put.updateMatrix();
      stems.setMatrixAt(k, put.matrix); petals.setMatrixAt(k, put.matrix);
    }
    if (any) stems.instanceMatrix.needsUpdate = petals.instanceMatrix.needsUpdate = true;
    moteM.uniforms.uScale.value = viewH * 0.9;
    let lit = false;
    for (let k = 0; k < MOTES; k++) {
      const m = motes[k]; if (!m) { if (mA[k]) { mA[k] = 0; mS[k] = 0; lit = true; } continue; }
      lit = true;
      const t = now - m.from; if (t >= m.life) { motes[k] = null; mA[k] = 0; mS[k] = 0; continue; }
      if (t < 0) { mA[k] = 0; continue; }
      const u = t / m.life, a = m.a + m.spin * t, r = m.r * (1 - 0.4 * u);
      mP.set([m.x + Math.cos(a) * r, m.y + m.rise * t + Math.sin(t * 2.6 + m.ph) * 0.07, m.z + Math.sin(a) * r], k * 3);
      mA[k] = Math.sin(Math.PI * Math.min(1, u * 1.15)) ** 0.7 * (0.7 + 0.3 * Math.sin(t * 7 + m.ph)); mS[k] = m.size * (0.75 + 0.25 * Math.sin(t * 7 + m.ph));
    }
    if (lit) moteG.attributes.position.needsUpdate = moteG.attributes.aSize.needsUpdate = moteG.attributes.aAlpha.needsUpdate = true;
  }
  // where you tapped, and what you're after
  const tapM = new THREE.Mesh(new THREE.RingGeometry(0.3, 0.38, 32).rotateX(-Math.PI / 2), new THREE.MeshBasicMaterial({ color: new THREE.Color("#fff2c8").multiplyScalar(1.5), transparent: true, opacity: 0, depthWrite: false, fog: false }));
  const tapIn = new THREE.Mesh(new THREE.CircleGeometry(0.09, 16).rotateX(-Math.PI / 2), tapM.material); tapM.add(tapIn); scene.add(tapM);
  let tapAt = -10;
  const tap = (at: THREE.Vector3, now: number) => { tapM.position.copy(at).setY(at.y + 0.07); tapAt = now; };
  const aimM = new THREE.Mesh(new THREE.RingGeometry(0.46, 0.56, 6, 1).rotateX(-Math.PI / 2), new THREE.MeshBasicMaterial({ color: "#ffe9a8", transparent: true, opacity: 0, depthWrite: false, fog: false })); scene.add(aimM);
  let aim: { at: THREE.Vector3; hostile: boolean; size: number } | null = null;
  const target = (a: typeof aim) => { aim = a; };

  // ── the camera's shake ──
  let trauma = 0; const off = new THREE.Vector3();
  const shake = (amount: number) => { trauma = Math.min(1, trauma + amount); };
  const camQ = new THREE.Quaternion();

  function update(dt: number, now: number, camera: THREE.Camera, viewH: number) {
    camQ.copy(camera.quaternion);
    bits.step(dt, viewH); sparks.step(dt, viewH); grow(now, viewH);
    for (let i = flares.length - 1; i >= 0; i--) {
      const f = flares[i], a = (now - f.t0) / f.life;
      if (a < 0) { f.m.visible = false; continue; }
      f.m.visible = true;
      if (a >= 1) { scene.remove(f.m); (f.m.material as THREE.Material).dispose(); flares.splice(i, 1); continue; }
      f.tick(a, f.m);
    }
    const ta = now - tapAt; (tapM.material as THREE.MeshBasicMaterial).opacity = Math.max(0, 0.95 - ta * 1.5); tapM.scale.setScalar(1.5 - Math.min(1, ta * 3) * 0.5);
    const am = aimM.material as THREE.MeshBasicMaterial;
    if (aim) { aimM.position.copy(aim.at).setY(aim.at.y + 0.06); aimM.scale.setScalar(aim.size * (1 + Math.sin(now * 6) * 0.06)); aimM.rotation.y = now * 0.9; am.color.set(aim.hostile ? "#ff7a5c" : "#ffe9a8").multiplyScalar(1.6); am.opacity += (0.85 - am.opacity) * Math.min(1, dt * 10); }
    else am.opacity += (0 - am.opacity) * Math.min(1, dt * 10);
    trauma = Math.max(0, trauma - dt * 1.8);
    const s = trauma * trauma; off.set((Math.sin(now * 71) + Math.sin(now * 113)) * 0.09 * s, (Math.sin(now * 89) + Math.cos(now * 127)) * 0.07 * s, (Math.cos(now * 97)) * 0.08 * s);
  }
  return { bits: bits.emit, sparks: sparks.emit, slash, impact, ring, levelUp, found, tap, target, shake, offset: off, update };
}
