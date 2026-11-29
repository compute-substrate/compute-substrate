// The camps: a ring of stones round a fire, a log to sit on, a bedroll, and a pennant on a pole so a
// camp can be seen from a way off. The fire flickers, throws embers and a thread of smoke, and lights
// the ground around it, more as the day goes. A camp grows with what travellers give it: a woodpile,
// then a shelter, then lanterns, then a cabin on the plot staked out for one. Its pennant flies the
// colour of whoever's given it most.
import * as THREE from "three";
import * as S from "./sim";
import { enhance, paint, hash2 } from "./gfx";
import { heightAt, tileCentre } from "./land";
import { mergeGeometries } from "three/addons/utils/BufferGeometryUtils.js";

export const CAMP_NAMES = S.CAMP_NAMES;

// ── Where a camp's things go, from its fire. Each has its usual place; but some camps have a cliff at
// their elbow, and there the usual place is rock, or a steep bank. So each thing goes on the nearest
// spot, turning round the fire from where it would usually be, that's open ground, near level, and clear
// of what's already been put down. A camp with room for everything is laid out as it always was. ──
export type Layout = {
  board: [number, number]; sign: [number, number];
  bed: [number, number, number];        // x, z, and how far it's been turned round the fire
  seats: [number, number, number][];    // where someone resting sits: x, z, how high. Two on the log, the rest on the ground
  clear: (x: number, z: number, room: number) => boolean;   // is a spot clear of all those?
};
const layouts = new Map<number, Layout>();
export function layoutOf(ci: number): Layout {
  const had = layouts.get(ci); if (had) return had;
  const w = S.theWorld(), cp = w.camps[ci], c = tileCentre(cp.x, cp.y), y = heightAt(c.x, c.y);
  const rise = (x: number, z: number) => heightAt(c.x + x, c.y + z) - y;
  const ground = (x: number, z: number) => { const tx = Math.floor(c.x + x + S.W / 2), ty = Math.floor(c.y + z + S.H / 2), t = w.tiles[ty * S.W + tx]; return (t === S.T.Grass || t === S.T.Forest) && !w.plot[ty * S.W + tx] && w.treeAt[ty * S.W + tx] < 0; };
  // open ground, not far above or below the fire, and level enough for `reach` around
  const fits = (x: number, z: number, reach: number, tilt: number) => ground(x, z) && Math.abs(rise(x, z)) < 0.9 && [[reach, 0], [-reach, 0], [0, reach], [0, -reach]].every(([dx, dz]) => Math.abs(rise(x + dx, z + dz) - rise(x, z)) < tilt);
  const tent = cp.tent ? tileCentre(cp.tent[0], cp.tent[1]) : null;
  // what's there already: the fire, the log, the pennant, where the shelter goes, and the cabin's plot
  const taken: [number, number, number][] = [[0, 0, 0.6], [-0.15, -1.15, 0.55], [1.05, -0.9, 0.15], tent ? [tent.x - c.x, tent.y - c.y, 0.9] : [-3, 1, 0.9], cp.cabin ? [cp.cabin[0] + 1 - S.W / 2 - c.x, cp.cabin[1] + 1 - S.H / 2 - c.y, 1.25] : [0, -4, 1.25]];
  const clear = (x: number, z: number, room: number) => taken.every(([tx, tz, tr]) => Math.hypot(x - tx, z - tz) > tr + room);
  const find = (x0: number, z0: number, room: number, ok: (x: number, z: number, turned: number) => boolean): [number, number, number] => {
    const r = Math.hypot(x0, z0), a0 = Math.atan2(z0, x0);
    for (let k = 0; k < 25; k++) {
      const turned = (k % 2 ? 1 : -1) * Math.ceil(k / 2) * 0.26, x = k ? Math.cos(a0 + turned) * r : x0, z = k ? Math.sin(a0 + turned) * r : z0;
      if (clear(x, z, room) && ok(x, z, turned)) { taken.push([x, z, room]); return [x, z, turned]; }
    }
    taken.push([x0, z0, room]); return [x0, z0, 0];
  };
  const [sx, sz] = find(2.4, -2.1, 0.3, (x, z) => fits(x, z, 0.25, 0.5));
  const [bx, bz] = find(-1.95, -1.75, 0.8, (x, z) => fits(x, z, 0.4, 0.5));
  // (the bedroll, with its pillow at the head of it: both have to lie flat)
  const head = (x: number, z: number, turned: number): [number, number] => [x - 0.22 * Math.cos(turned) + 0.38 * Math.sin(turned), z - 0.22 * Math.sin(turned) - 0.38 * Math.cos(turned)];
  const bed = find(-1.2, 0.1, 0.55, (x, z, t) => { const [hx, hz] = head(x, z, t); return fits(x, z, 0.4, 0.22) && fits(hx, hz, 0.2, 0.22) && Math.abs(rise(hx, hz) - rise(x, z)) < 0.25; });
  const seats: [number, number, number][] = [[-0.5, -1.12, 0.2], [0.22, -1.06, 0.2]];
  for (const [x0, z0] of [[1.35, 0.85], [-1.05, 1.35], [1.7, -0.1], [0.9, 1.75]]) { const [x, z] = find(x0, z0, 0.3, (x, z) => fits(x, z, 0.3, 0.3)); seats.push([x, z, 0]); }
  const l: Layout = { board: [bx, bz], sign: [sx, sz], bed, seats, clear: (x, z, room) => taken.slice(5).every(([tx, tz, tr]) => Math.hypot(x - tx, z - tz) > tr + room) };
  layouts.set(ci, l);
  return l;
}

export function makeCamps(scene: THREE.Scene) {
  const w = S.theWorld();
  const stoneM = enhance(new THREE.MeshStandardMaterial({ color: "#827c74", roughness: 1, flatShading: true }), { clouds: true });
  const woodM = new THREE.MeshStandardMaterial({ color: "#5c3d24", roughness: 1, flatShading: true }), charM = new THREE.MeshStandardMaterial({ color: "#241a14", roughness: 1 });
  const clothM = new THREE.MeshStandardMaterial({ color: "#b5533c", roughness: 0.9, flatShading: true, side: THREE.DoubleSide }), bedM = new THREE.MeshStandardMaterial({ color: "#6f7fa8", roughness: 1, flatShading: true });
  const time = { value: 0 };
  // the pennant waves from its pole: further from the pole, more
  const flagMat = () => { const flagM = new THREE.MeshStandardMaterial({ color: "#e0683c", roughness: 0.8, side: THREE.DoubleSide, emissive: "#3a1408" });
  flagM.onBeforeCompile = sh => { sh.uniforms.uT = time; sh.vertexShader = "uniform float uT;\n" + sh.vertexShader.replace("#include <begin_vertex>", "#include <begin_vertex>\n transformed.z += sin(position.x * 7.0 - uT * 6.0) * 0.07 * position.x * 2.2; transformed.y += sin(position.x * 5.0 - uT * 4.0) * 0.03 * position.x;"); }; return flagM; };
  const flame = (c: string, k: number) => new THREE.MeshBasicMaterial({ color: new THREE.Color(c).multiplyScalar(k), transparent: true, opacity: 0.92, blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide });
  const rock = new THREE.DodecahedronGeometry(0.13, 0);
  // a camp's name, lettered on a plank: drawn at once in whatever lettering there is, and again once the page's own has arrived
  const signM = new THREE.MeshStandardMaterial({ color: "#7a5636", roughness: 1, flatShading: true });
  const nameFace = (name: string, W = 512, H = 156, size = 84) => {
    const cv = document.createElement("canvas"); cv.width = W; cv.height = H;
    const tex = new THREE.CanvasTexture(cv); tex.colorSpace = THREE.SRGBColorSpace; tex.anisotropy = 4;
    const draw = () => {
      const x = cv.getContext("2d")!; x.fillStyle = "#8a6440"; x.fillRect(0, 0, W, H);
      for (let k = 0; k < 9; k++) { x.fillStyle = `rgba(52,32,14,${0.05 + hash2(k, name.length) * 0.09})`; x.fillRect(0, H * (0.05 + k * 0.11) + hash2(name.length, k) * 6, W, 2); }
      x.fillStyle = "#2a190b"; x.textAlign = "center"; x.textBaseline = "middle"; x.font = `700 ${size}px "Cormorant Garamond", Georgia, serif`; x.fillText(name, W / 2, H * 0.53, W * 0.92);
      tex.needsUpdate = true;
    };
    draw(); (document as any).fonts?.load?.(`700 ${size}px "Cormorant Garamond"`).then(draw).catch(() => {});
    return new THREE.MeshStandardMaterial({ map: tex, roughness: 1 });
  };
  const camps = w.camps.map((cp, ci) => {
    const g = new THREE.Group(), c = tileCentre(cp.x, cp.y), y = heightAt(c.x, c.y), lay = layoutOf(ci);
    g.position.set(c.x, y, c.y);
    const on = (m: THREE.Mesh, x: number, z: number, lift = 0) => { m.position.set(x, heightAt(c.x + x, c.y + z) - y + lift, z); m.castShadow = true; m.receiveShadow = true; g.add(m); return m; };
    for (let k = 0; k < 10; k++) { const a = k / 10 * 6.283, st = new THREE.Mesh(rock, stoneM); on(st, Math.cos(a) * 0.46, Math.sin(a) * 0.46, 0.05); st.rotation.set(a * 3, a * 2, a); st.scale.set(1 + hash2(k, ci) * 0.5, 0.8 + hash2(ci, k) * 0.4, 1 + hash2(k, 7) * 0.4); }
    for (const a of [0.3, 1.35, 2.4]) { const lg = new THREE.Mesh(new THREE.CylinderGeometry(0.06, 0.07, 0.72, 6).rotateZ(Math.PI / 2), woodM); on(lg, 0, 0, 0.1); lg.rotation.y = a; lg.rotation.z = 0.12; }
    const ash = new THREE.Mesh(new THREE.CircleGeometry(0.4, 12).rotateX(-Math.PI / 2), charM); ash.position.y = 0.035; g.add(ash);
    // flames: three shells, bright to brighter, each a little smaller
    const flames = [["#ff5a1f", 1.6, 0.26, 0.85], ["#ff9a2e", 2.2, 0.19, 0.68], ["#ffd76a", 3.2, 0.11, 0.48]].map(([col, k, r, h], i) => {
      const f = new THREE.Mesh(new THREE.ConeGeometry(r as number, h as number, 7, 3, true).translate(0, (h as number) / 2, 0), flame(col as string, k as number)); f.position.y = 0.1 + i * 0.02; g.add(f); return f;
    });
    // somewhere to sit and sleep
    const seat = new THREE.Mesh(new THREE.CylinderGeometry(0.16, 0.17, 1.0, 8).rotateZ(Math.PI / 2), woodM); on(seat, -0.15, -1.15, 0.15); seat.rotation.y = 0.15;
    const bed = new THREE.Mesh(new THREE.BoxGeometry(0.5, 0.07, 1.05), bedM); on(bed, lay.bed[0], lay.bed[1], 0.04); bed.rotation.y = 0.5 - lay.bed[2];
    const pillow = new THREE.Mesh(new THREE.CylinderGeometry(0.09, 0.09, 0.42, 7).rotateZ(Math.PI / 2), clothM); on(pillow, lay.bed[0] - 0.22 * Math.cos(lay.bed[2]) + 0.38 * Math.sin(lay.bed[2]), lay.bed[1] - 0.22 * Math.sin(lay.bed[2]) - 0.38 * Math.cos(lay.bed[2]), 0.1); pillow.rotation.y = 0.5 - lay.bed[2];
    // the pennant
    const pole = new THREE.Mesh(paint(new THREE.CylinderGeometry(0.025, 0.035, 2.5, 5).translate(0, 1.25, 0), "#4a3220", "#7a5636", 0, 2.5), new THREE.MeshStandardMaterial({ vertexColors: true, roughness: 1 })); on(pole, 1.05, -0.9);
    const fg = new THREE.BufferGeometry(); fg.setAttribute("position", new THREE.Float32BufferAttribute([0, 0.22, 0, 0, -0.22, 0, 0.35, 0.13, 0, 0.35, -0.13, 0, 0.75, 0, 0], 3)); fg.setIndex([0, 1, 2, 1, 3, 2, 2, 3, 4]); fg.computeVertexNormals();
    const flagM = flagMat(), flag = new THREE.Mesh(fg, flagM); flag.position.set(1.07, pole.position.y + 2.2, -0.9); flag.rotation.y = -0.6; g.add(flag);
    // a pool of light on the ground, brightest at the fire and gone by its edge
    const pool = new THREE.CircleGeometry(3.4, 32).rotateX(-Math.PI / 2), pp = pool.attributes.position, pc = new Float32Array(pp.count * 3);
    for (let k = 0; k < pp.count; k++) { const v = Math.max(0, 1 - Math.hypot(pp.getX(k), pp.getZ(k)) / 3.4) ** 1.6; pc.set([v, v * 0.52, v * 0.2], k * 3); }
    pool.setAttribute("color", new THREE.BufferAttribute(pc, 3));
    // the board: where notes are pinned (tap it to read them)
    const board = new THREE.Group(), post = (x: number) => { const m = new THREE.Mesh(new THREE.CylinderGeometry(0.035, 0.045, 1.45, 5).translate(0, 0.72, 0), woodM); m.position.x = x; m.castShadow = true; return m; };
    const plank = new THREE.Mesh(new THREE.BoxGeometry(0.95, 0.6, 0.05), new THREE.MeshStandardMaterial({ color: "#7a5636", roughness: 1, flatShading: true })); plank.position.y = 1.12; plank.castShadow = true;
    const roof = new THREE.Mesh(new THREE.BoxGeometry(1.08, 0.05, 0.2), woodM); roof.position.set(0, 1.47, 0.02); roof.rotation.x = 0.25;
    const papers = [0, 1, 2, 3, 4, 5].map(k => { const p = new THREE.Mesh(new THREE.PlaneGeometry(0.2, 0.24), new THREE.MeshStandardMaterial({ color: ["#f3ecd8", "#f0dfae", "#e9e4d6", "#f5e9c9", "#e6dcc0", "#f2efe6"][k], roughness: 1 })); p.position.set(-0.3 + (k % 3) * 0.3 + (hash2(k, ci) - 0.5) * 0.06, 1.25 - Math.floor(k / 3) * 0.27, 0.03); p.rotation.z = (hash2(ci, k) - 0.5) * 0.3; p.visible = false; return p; });
    board.add(post(-0.4), post(0.4), plank, roof, ...papers);
    // off to one side of the log, turned to face the fire
    const [bx, bz] = lay.board;
    board.position.set(bx, heightAt(c.x + bx, c.y + bz) - y, bz); board.rotation.y = Math.atan2(-bx, -bz); board.userData.camp = ci; board.traverse(x => { x.userData.camp = ci; });
    g.add(board);
    // a sign with the camp's name on it, a little way from the fire (tap it to read it)
    const sign = new THREE.Group(), sp = new THREE.Mesh(new THREE.CylinderGeometry(0.035, 0.05, 1.02, 5).translate(0, 0.51, 0), woodM), faceM = nameFace(CAMP_NAMES[ci]);
    const sb = new THREE.Mesh(new THREE.BoxGeometry(0.98, 0.3, 0.05), [signM, signM, signM, signM, faceM, faceM]); sb.position.set(0, 0.92, 0.045); sb.rotation.z = (hash2(ci, 31) - 0.5) * 0.09;
    sp.castShadow = sb.castShadow = true; sign.add(sp, sb);
    // and under it, a pointed board that shows the way to the nearest water
    const [sx, sy] = S.seaOf(ci), way = Math.atan2(sx - cp.x, sy - cp.y), arm = new THREE.Group(), [gx, gz] = lay.sign, turn = Math.atan2(-gx, -gz), seaM = nameFace("The sea", 300, 96, 56);
    const ab = new THREE.Mesh(new THREE.BoxGeometry(0.6, 0.17, 0.04), [signM, signM, signM, signM, seaM, seaM]), tip = new THREE.Mesh(new THREE.CylinderGeometry(0.098, 0.098, 0.04, 3).rotateX(Math.PI / 2).rotateZ(Math.PI / 2), signM);   // (its point outward, away from the post)
    ab.position.set(0.12, 0, 0); tip.position.set(0.469, 0, 0); ab.castShadow = tip.castShadow = true; arm.add(ab, tip);
    // (the board lies along x; turned so that points the way, whichever way the post itself faces)
    arm.position.set(0, 0.62, 0.045); arm.rotation.y = way - Math.PI / 2 - turn; sign.add(arm);
    sign.position.set(gx, heightAt(c.x + gx, c.y + gz) - y, gz); sign.rotation.y = turn; sign.traverse(x => { x.userData.sign = ci; });
    g.add(sign);
    const glow = new THREE.Mesh(pool, new THREE.MeshBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.16, blending: THREE.AdditiveBlending, depthWrite: false }));
    glow.position.y = 0.05; g.add(glow);
    // ── what's been built here, a stage at a time ──
    const part = (geo: THREE.BufferGeometry, low: string, high: string, y0: number, y1: number) => paint(geo.index ? geo.toNonIndexed() : geo, low, high, y0, y1, 0.07);
    const solid = (geo: THREE.BufferGeometry, o: THREE.MeshStandardMaterialParameters = {}) => { const m = new THREE.Mesh(geo, new THREE.MeshStandardMaterial({ vertexColors: true, roughness: 1, flatShading: true, ...o })); m.castShadow = m.receiveShadow = true; return m; };
    const stand = (x: number, z: number, ...kids: THREE.Object3D[]) => { const k = new THREE.Group(); k.position.set(x, heightAt(c.x + x, c.y + z) - y, z); k.add(...kids); g.add(k); return k; };
    const toFire = (x: number, z: number) => Math.atan2(-x, -z);
    const put = <M extends THREE.Object3D>(m: M, x: number, py: number, z: number, ry = 0) => { m.position.set(x, py, z); m.rotation.y = ry; return m; };
    // (each goes on the first of a few spots that's open, level ground: some camps have rock at their elbow)
    const openAt = (x: number, z: number) => { const tx = Math.floor(c.x + x + S.W / 2), ty = Math.floor(c.y + z + S.H / 2), t = w.tiles[ty * S.W + tx]; return (t === S.T.Grass || t === S.T.Forest) && !w.plot[ty * S.W + tx] && w.treeAt[ty * S.W + tx] < 0 && Math.abs(heightAt(c.x + x, c.y + z) - y) < 0.9; };
    // 1: a woodpile, and a block with an axe left in it
    const logG = (len: number) => new THREE.CylinderGeometry(0.09, 0.095, len, 6).rotateZ(Math.PI / 2);
    const pile = solid(mergeGeometries([[-0.2, 0.09, 0], [0, 0.09, 0], [0.2, 0.09, 0], [-0.1, 0.26, 0], [0.1, 0.26, 0], [0, 0.43, 0]].map(([px, py], k) => part(logG(0.9 + (k % 3) * 0.06).rotateY(Math.PI / 2).translate(px, py, (k % 2) * 0.03), "#5a3a22", "#9a6b3e", 0, 0.5))));
    const block = solid(mergeGeometries([part(new THREE.CylinderGeometry(0.2, 0.23, 0.3, 8).translate(0, 0.15, 0), "#5a3a22", "#b98a52", 0, 0.3), part(new THREE.CylinderGeometry(0.016, 0.02, 0.5, 5).rotateZ(-0.9).translate(0.16, 0.48, 0), "#6b4a2c", "#8a6238", 0.3, 0.7), part(new THREE.BoxGeometry(0.035, 0.16, 0.14).rotateZ(-0.9).translate(0.0, 0.34, 0), "#b9bfc7", "#d9dee4", 0.2, 0.5)]));
    block.position.set(0.75, 0, 0.35);
    const [wx, wz] = ([[2.75, -1.7], [-2.9, -1.3], [2.5, 2.7], [-2.3, 3.0], [0.6, 3.3]] as [number, number][]).find(([x, z]) => openAt(x, z) && openAt(x + 0.7, z + 0.3) && lay.clear(x + 0.3, z + 0.1, 0.05)) ?? [2.75, -1.7];
    const s1 = stand(wx, wz, pile, block); s1.rotation.y = 0.5;
    // 2: a shelter, on the tile kept for it
    const tentAt = cp.tent ? tileCentre(cp.tent[0], cp.tent[1]) : null, tx = tentAt ? tentAt.x - c.x : -3, tz = tentAt ? tentAt.y - c.y : 1;
    // (each side of the cloth runs from the ridge down and out to the ground)
    const cloth = (sx: number) => { const q = new THREE.PlaneGeometry(1.26, 1.5); q.rotateX(-Math.PI / 2).rotateZ(-sx * 0.94).translate(sx * 0.372, 0.5, 0); return part(q, "#b9a074", "#e3d2a6", 0, 1); };
    const tent = solid(mergeGeometries([cloth(1), cloth(-1), part(new THREE.CylinderGeometry(0.025, 0.025, 1.7, 5).rotateX(Math.PI / 2).translate(0, 0.99, 0), "#5a3a22", "#7a5636", 0, 1), ...[-0.78, 0.78].flatMap(z => [-1, 1].map(sx => part(new THREE.CylinderGeometry(0.022, 0.03, 1.25, 5).rotateZ(sx * 0.64).translate(sx * 0.36, 0.5, z), "#5a3a22", "#7a5636", 0, 1))),
      part(new THREE.BoxGeometry(0.5, 0.06, 1.2).translate(0, 0.04, 0), "#6f7fa8", "#8493b8", 0, 0.1)]), { side: THREE.DoubleSide });
    const s2 = stand(tx, tz, tent); s2.rotation.y = toFire(tx, tz) + Math.PI / 2;
    // 3: lanterns on posts, lit
    const lampM = new THREE.MeshBasicMaterial({ color: new THREE.Color("#ffc46a").multiplyScalar(2.6) });
    const lamp = (x: number, z: number) => stand(x, z, solid(mergeGeometries([part(new THREE.CylinderGeometry(0.035, 0.05, 1.7, 5).translate(0, 0.85, 0), "#3f2c1c", "#6b4a2c", 0, 1.7), part(new THREE.BoxGeometry(0.34, 0.035, 0.035).translate(0.15, 1.66, 0), "#3f2c1c", "#3f2c1c", 0, 1), part(new THREE.BoxGeometry(0.15, 0.03, 0.15).translate(0.28, 1.5, 0), "#2a2a2e", "#2a2a2e", 0, 1), part(new THREE.BoxGeometry(0.15, 0.03, 0.15).translate(0.28, 1.28, 0), "#2a2a2e", "#2a2a2e", 0, 1)])), put(new THREE.Mesh(new THREE.BoxGeometry(0.11, 0.19, 0.11), lampM), 0.28, 1.39, 0));
    const s3 = ([[2.9, 2.1], [-3.0, 2.7], [3.1, -3.0], [-3.2, -2.4], [0.2, 3.7], [3.8, 0.2], [-3.8, 0.4], [1.6, -3.7]] as [number, number][]).filter(([x, z]) => openAt(x, z) && lay.clear(x, z, 0.25)).slice(0, 4).map(([x, z]) => lamp(x, z));
    s3.forEach((l, k) => { l.rotation.y = k * 1.7; });
    // 4: a cabin, on its plot (staked out until then)
    const cabAt = cp.cabin ? { x: cp.cabin[0] + 1 - S.W / 2 - c.x, z: cp.cabin[1] + 1 - S.H / 2 - c.y } : { x: 0, z: -4 };
    const stakes = solid(mergeGeometries([...[[-0.9, -0.9], [0.9, -0.9], [-0.9, 0.9], [0.9, 0.9]].map(([px, pz]) => part(new THREE.CylinderGeometry(0.03, 0.04, 0.5, 5).translate(px, 0.25, pz), "#6b4a2c", "#c9a36a", 0, 0.5)), ...[0, 1, 2, 3].map(k => part(new THREE.BoxGeometry(1.8, 0.015, 0.015).translate(0, 0.4, 0.9).rotateY(k * Math.PI / 2), "#d8cfb8", "#d8cfb8", 0, 1))]));
    const windowM = new THREE.MeshBasicMaterial({ color: new THREE.Color("#ffb85a").multiplyScalar(2.2) });
    const cabin = new THREE.Group();
    cabin.add(solid(mergeGeometries([
      part(new THREE.BoxGeometry(1.86, 0.3, 1.66).translate(0, 0.0, 0), "#6e6a64", "#8a857d", -0.15, 0.15),
      ...[0, 1, 2, 3, 4].map(k => part(new THREE.BoxGeometry(1.8 + (k % 2) * 0.08, 0.2, 1.6 - (k % 2) * 0.08).translate(0, 0.25 + k * 0.2, 0), k % 2 ? "#6b4526" : "#7a5230", k % 2 ? "#8a6238" : "#9a6f42", 0, 1.3)),
      part(new THREE.ConeGeometry(1.52, 0.85, 4).rotateY(Math.PI / 4).scale(1, 1, 0.9).translate(0, 1.67, 0), "#4a3526", "#6b4a34", 1.25, 2.1),
      part(new THREE.BoxGeometry(0.4, 0.72, 0.06).translate(-0.35, 0.56, 0.82), "#3a2616", "#4a3220", 0, 1), part(new THREE.BoxGeometry(0.26, 0.6, 0.26).translate(0.55, 1.75, -0.3), "#6e6a64", "#8a857d", 1.4, 2.1),
    ])), put(new THREE.Mesh(new THREE.PlaneGeometry(0.36, 0.3), windowM), 0.42, 0.72, 0.815), put(new THREE.Mesh(new THREE.PlaneGeometry(0.3, 0.3), windowM), 0.91, 0.72, 0, Math.PI / 2));
    const s4 = stand(cabAt.x, cabAt.z, stakes, cabin); cabin.rotation.y = Math.round(toFire(cabAt.x, cabAt.z) / (Math.PI / 2)) * (Math.PI / 2);
    scene.add(g);
    const stage = (n: number) => { s1.visible = n >= 1; s2.visible = n >= 2; for (const l of s3) l.visible = n >= 3; stakes.visible = !!cp.cabin && n < 4; cabin.visible = !!cp.cabin && n >= 4; };
    stage(0);
    return { g, flames, glow, board, sign, papers, flagM, stage, at: new THREE.Vector3(c.x, y, c.y) };
  });
  // one light, at whichever fire is nearest: a light at every fire costs more than it shows
  const light = new THREE.PointLight("#ff9a4a", 8, 11, 1.5); scene.add(light);
  // embers and smoke, for every fire at once
  const EMB = 26, embG = new THREE.BufferGeometry(), embP = new Float32Array(EMB * camps.length * 3);
  embG.setAttribute("position", new THREE.BufferAttribute(embP, 3));
  const embers = new THREE.Points(embG, new THREE.PointsMaterial({ color: new THREE.Color("#ffb35a").multiplyScalar(2.5), size: 0.07, transparent: true, opacity: 0.95, blending: THREE.AdditiveBlending, depthWrite: false }));
  embers.frustumCulled = false; scene.add(embers);
  const SMK = 12, smokeG = new THREE.IcosahedronGeometry(0.16, 1), smokeM = new THREE.MeshBasicMaterial({ color: "#8a8580", transparent: true, opacity: 0.1, depthWrite: false });
  const smokeDay = new THREE.Color("#9a958e"), smokeNight = new THREE.Color("#3a4152");
  const smoke = new THREE.InstancedMesh(smokeG, smokeM, SMK * camps.length), o = new THREE.Object3D();
  smoke.frustumCulled = false; scene.add(smoke);

  function update(t: number, night: number, focus: THREE.Vector3) {
    time.value = t; smokeM.color.copy(smokeDay).lerp(smokeNight, night);
    let best = camps[0], bd = 1e9;
    camps.forEach((cp, i) => {
      const d = cp.at.distanceToSquared(focus); if (d < bd) { bd = d; best = cp; }
      const fl = 0.86 + Math.sin(t * 13 + i) * 0.08 + Math.sin(t * 7.3 + i * 2) * 0.07;
      (cp.glow.material as THREE.MeshBasicMaterial).opacity = (0.35 + night * 0.65) * fl;
      cp.flames.forEach((m, k) => { m.scale.set(1 + Math.sin(t * 9 + k * 2 + i) * 0.14, fl + Math.sin(t * 11 + k * 1.7) * 0.2, 1 + Math.cos(t * 8 + k) * 0.14); m.rotation.y = t * (0.7 + k * 0.4); m.rotation.z = Math.sin(t * 5 + k) * 0.06; });
      for (let e = 0; e < EMB; e++) {
        const life = (t * 0.4 + hash2(e, i)) % 1, j = (i * EMB + e) * 3;
        embP[j] = cp.at.x + Math.sin(e * 3.1 + t * 0.9) * 0.3 * life; embP[j + 1] = cp.at.y + 0.35 + life * 2.6; embP[j + 2] = cp.at.z + Math.cos(e * 2.3 + t * 0.8) * 0.3 * life;
      }
      for (let k = 0; k < SMK; k++) {
        const life = (t * 0.11 + k / SMK) % 1;
        o.position.set(cp.at.x + life * 1.8 + Math.sin(k * 5 + t * 0.4) * 0.25 * life, cp.at.y + 0.9 + life * 6, cp.at.z + life * 0.8); o.scale.setScalar((0.6 + life * 2.6) * Math.sin(Math.min(1, life * 5) * Math.PI / 2) * (1 - life) ** 0.6); o.rotation.set(k, t * 0.2 + k, 0); o.updateMatrix();
        smoke.setMatrixAt(i * SMK + k, o.matrix);
      }
    });
    smoke.instanceMatrix.needsUpdate = true; embG.attributes.position.needsUpdate = true;
    const fl = 0.86 + Math.sin(t * 13) * 0.08 + Math.sin(t * 7.3) * 0.07;
    light.position.set(best.at.x, best.at.y + 0.8, best.at.z); light.intensity = (5 + night * 9) * fl;
    return Math.sqrt(bd);
  }
  // how many notes are pinned at each camp (up to six papers show)
  const setNotes = (counts: number[]) => camps.forEach((cp, i) => cp.papers.forEach((p, k) => { p.visible = k < (counts[i] ?? 0); }));
  // how far each camp's been built (0..4), and whose colour its pennant flies (null: its own)
  const FLAG = new THREE.Color("#e0683c");
  const setBuilt = (i: number, n: number, colour: THREE.Color | null) => { camps[i]?.stage(n); camps[i]?.flagM.color.copy(colour ?? FLAG); camps[i]?.flagM.emissive.copy(colour ?? FLAG).multiplyScalar(0.22); };
  return { update, setNotes, setBuilt, boards: camps.map(cp => cp.board), signs: camps.map(cp => cp.sign), at: camps.map(cp => cp.at) };
}
