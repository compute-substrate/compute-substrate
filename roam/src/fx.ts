// What happens, shown for a moment: chips and leaves and dust, sparks, the arc of a blade, a flash
// where it lands, rings on the ground where you tapped and under what you're after, a pillar of light
// when you level, and the camera shaking when something heavy happens.
import * as THREE from "three";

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
  const ringG = new THREE.RingGeometry(0.8, 1, 40).rotateX(-Math.PI / 2), discG = new THREE.CircleGeometry(1, 20), pillarG = new THREE.CylinderGeometry(0.55, 0.75, 7, 20, 1, true).translate(0, 3.5, 0);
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
  // a level gained: light pouring up, a ring going out, sparks
  function levelUp(at: THREE.Vector3, now: number) {
    const m = flare(pillarG, glowM("#9fe9ff", 1.5), now, 1.5, (a, x) => { (x.material as THREE.MeshBasicMaterial).opacity = Math.sin(Math.min(1, a * 1.1) * Math.PI) * 0.5; x.scale.set(1 - a * 0.5, 0.4 + a * 1.2, 1 - a * 0.5); x.rotation.y = a * 2; });
    m.position.copy(at);
    ring(at, now, "#9fe9ff", 0.3, 3.2, 0.9, 2.2); ring(at, now + 0.15, "#ffffff", 0.2, 2.2, 0.8, 1.8);
    sparks.emit(new THREE.Vector3(at.x, at.y + 0.4, at.z), { n: 46, colors: ["#bff3ff", "#ffffff", "#ffe9a8"], speed: 2.2, up: 5, size: 0.16, life: 1.3, gravity: 3, spread: 0.6, glow: 2.2 });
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
    bits.step(dt, viewH); sparks.step(dt, viewH);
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
  return { bits: bits.emit, sparks: sparks.emit, slash, impact, ring, levelUp, tap, target, shake, offset: off, update };
}
