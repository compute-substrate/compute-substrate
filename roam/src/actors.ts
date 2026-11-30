// You and the creatures: built from simple shapes, coloured by hand, and moved by hand. Every joint
// eases toward where its current motion wants it, so walking runs into chopping into fighting into
// sitting down by the fire without a jump. What they do comes from the rules; how it looks is all here.
import * as THREE from "three";
import { mergeGeometries } from "three/addons/utils/BufferGeometryUtils.js";
import { paint } from "./gfx";
import type { Mastery } from "./capes";
import { type Look, lookOfKey, packLook, TONES, SKINS } from "./look";

const std = (color: THREE.ColorRepresentation, o: THREE.MeshStandardMaterialParameters = {}) => new THREE.MeshStandardMaterial({ color, roughness: 0.8, flatShading: true, ...o });
// people are rounder than the things they carry: cloth, skin and hair are shaded smooth, metal and wood keep their facets
const soft = (color: THREE.ColorRepresentation, o: THREE.MeshStandardMaterialParameters = {}) => new THREE.MeshStandardMaterial({ color, roughness: 0.82, ...o });
const lathe = (pts: [number, number][], seg = 18) => new THREE.LatheGeometry(pts.map(([r, y]) => new THREE.Vector2(r, y)), seg);
const ball = (r: number, sx = 1, sy = 1, sz = 1, w = 14, h = 10) => new THREE.SphereGeometry(r, w, h).scale(sx, sy, sz);
const mesh = (g: THREE.BufferGeometry, m: THREE.Material, x = 0, y = 0, z = 0) => { const b = new THREE.Mesh(g, m); b.position.set(x, y, z); b.castShadow = true; return b; };
const grp = (x: number, y: number, z: number, ...kids: THREE.Object3D[]) => { const g = new THREE.Group(); g.position.set(x, y, z); if (kids.length) g.add(...kids); return g; };
const part = (g: THREE.BufferGeometry, low: string, high: string, y0: number, y1: number, rough = 0.06) => paint(g.index ? g.toNonIndexed() : g, low, high, y0, y1, rough);
const ease = (x: number) => x <= 0 ? 0 : x >= 1 ? 1 : x * x * (3 - 2 * x);
const hsl = (h: number, s: number, l: number) => new THREE.Color().setHSL(h, s, l);
const hue = (key: string, salt: number) => { let h = salt; for (const c of key.toLowerCase()) h = (h * 31 + c.charCodeAt(0)) >>> 0; return h; };
const turn = (from: number, to: number, k: number) => { let d = to - from; while (d > Math.PI) d -= Math.PI * 2; while (d < -Math.PI) d += Math.PI * 2; return from + d * k; };
const WHITE = new THREE.Color("#ffffff");

// ── you ──
// what you're doing this frame, worked out by the page from the rules:
//   beat: for chopping and fighting, how far through the stroke you are (1 is the moment it lands)
//   perch: sat down already, on the ground (0) or on something as high as a log (1)
//   settle: sit down now (resting, and not waiting to see whether you'll stay)
//   downAt: when you were struck down (you go over and lie there). upAt: when you began getting up again
export type Doing = { moving: boolean; action: "idle" | "chop" | "fight" | "pick" | "mine" | "fish"; beat: number; swings: number; pickAt: number; hurtAt: number; cheerAt: number; resting: boolean; heading: number; perch?: number; settle?: boolean; downAt?: number; upAt?: number; waveAt?: number };
// the colour someone wears: their cape, their hat band, their feather
export const capeOf = (key: string) => hsl((hue(key, 7) % 360) / 360, 0.58, 0.44);
// `ghost`: see-through, so it can be faded in and out, and casting no shadow (someone's echo)
export function person(key: string, o: { ghost?: boolean } = {}) {
  const capeC = capeOf(key), cloth = [hsl(0.11, 0.3, 0.72), hsl(0.09, 0.22, 0.6), hsl(0.58, 0.14, 0.66), hsl(0.3, 0.14, 0.6)][hue(key, 11) % 4];
  // (skin and hair as they come with nothing chosen; `look`, below, paints them as chosen)
  const born = lookOfKey(key), skin = new THREE.Color(SKINS[born.skin]), hair = new THREE.Color(TONES[born.tone]);
  const M = { tunic: soft(cloth), dark: soft(cloth.clone().multiplyScalar(0.7), { side: THREE.DoubleSide }), cape: soft(capeC, { side: THREE.DoubleSide }), capeOut: soft("#ffffff", { side: THREE.FrontSide, roughness: 0.9 }), capeIn: soft(capeC.clone().multiplyScalar(0.55), { side: THREE.BackSide, roughness: 0.95 }), skin: soft(skin, { roughness: 0.7, emissive: skin.clone().multiplyScalar(0.2) }), hair: soft(hair, { roughness: 0.9, side: THREE.DoubleSide }), legs: soft("#3b4050"),
    leather: soft("#4a3324"), hat: soft(["#5b4130", "#6d5a44", "#40382f", "#7a4c30", "#4f4a3c"][hue(key, 13) % 5], { roughness: 0.9 }), steel: std("#d5d9e0", { metalness: 0.7, roughness: 0.28 }), blade: std("#8f9298", { metalness: 0.7, roughness: 0.3 }), tool: std("#8f9298", { metalness: 0.7, roughness: 0.34 }), hide: soft("#7a5536", { roughness: 0.95, side: THREE.DoubleSide }), fur: soft("#3d2a1d", { roughness: 1 }), wood: std("#7a5434"), gold: std("#e2b548", { metalness: 0.6, roughness: 0.35 }), eye: soft("#1d1a22", { roughness: 0.3 }),
    // the rare things found by chance: a golden feather, a lamp, a clover, an old crown, a wolf's pelt
    rGold: soft("#f2c14a", { metalness: 0.5, roughness: 0.35, emissive: "#8a5a10", emissiveIntensity: 0.7, side: THREE.DoubleSide }), rOld: soft("#b8923a", { metalness: 0.55, roughness: 0.5, side: THREE.DoubleSide }), rGem: soft("#c23a4a", { roughness: 0.25, emissive: "#5a0f1a", emissiveIntensity: 0.6 }),
    rIron: std("#3a3c42", { metalness: 0.6, roughness: 0.5 }), rGlow: new THREE.MeshBasicMaterial({ color: new THREE.Color("#ffc66a").multiplyScalar(2.1) }) as unknown as THREE.MeshStandardMaterial, rLeaf: soft("#4fbf55", { roughness: 0.6, emissive: "#0f3a12", emissiveIntensity: 0.5 }), rPelt: soft("#8d939c", { roughness: 1 }), rPeltDark: soft("#565b63", { roughness: 1 }),
    // and the two that are earned from Old Mossback: a rune cut in a stone, and a sapling off his back
    rStone: std("#6b655d", { roughness: 0.9 }), rRune: new THREE.MeshBasicMaterial({ color: new THREE.Color("#5df04e").multiplyScalar(1.15) }) as unknown as THREE.MeshStandardMaterial, rMoss: std("#6f9f41", { roughness: 1 }), rBark: std("#ece8dc", { roughness: 0.9 }), rBirch: std("#8fc04c", { roughness: 0.85, emissive: "#1f3a10", emissiveIntensity: 0.4 }) };
  const root = new THREE.Group(), body = new THREE.Group(); root.add(body);
  const leg = (x: number) => grp(x, 0.46, 0, mesh(new THREE.CapsuleGeometry(0.066, 0.24, 6, 12), M.legs, 0, -0.19, 0), mesh(ball(0.1, 0.72, 0.66, 1.16), M.leather, 0, -0.395, 0.035), mesh(new THREE.CylinderGeometry(0.076, 0.07, 0.05, 12), M.leather, 0, -0.325, 0));
  const legL = leg(-0.088), legR = leg(0.088);
  // tools: in the hand when they're in use, on the back and the belt when they're not
  const axeShape = () => grp(0, 0, 0, mesh(new THREE.CylinderGeometry(0.017, 0.021, 0.56, 6), M.wood, 0, 0.19, 0), mesh(new THREE.BoxGeometry(0.035, 0.15, 0.17), M.tool, 0, 0.4, 0.085), mesh(new THREE.BoxGeometry(0.045, 0.09, 0.05), M.leather, 0, 0.4, -0.02));
  const swordShape = () => grp(0, 0, 0, mesh(new THREE.CylinderGeometry(0.018, 0.018, 0.14, 6), M.leather, 0, 0.01, 0), mesh(new THREE.BoxGeometry(0.15, 0.03, 0.045), M.gold, 0, 0.09, 0), mesh(new THREE.BoxGeometry(0.045, 0.56, 0.016), M.blade, 0, 0.385, 0), mesh(new THREE.SphereGeometry(0.024, 6, 5), M.gold, 0, -0.07, 0));
  const pickShape = () => { const tip = (z: number, r: number) => { const m = mesh(new THREE.ConeGeometry(0.028, 0.2, 4), M.tool, 0, 0.43, z); m.rotation.x = r; return m; }; return grp(0, 0, 0, mesh(new THREE.CylinderGeometry(0.017, 0.021, 0.58, 6), M.wood, 0, 0.19, 0), mesh(new THREE.BoxGeometry(0.045, 0.06, 0.16), M.tool, 0, 0.46, 0), tip(0.16, 1.95), tip(-0.16, -1.95)); };
  // a rod: long, thin, a little whippy at the tip
  const rod = grp(0, 0, 0, mesh(new THREE.CylinderGeometry(0.008, 0.02, 1.55, 5), M.wood, 0, 0.72, 0), mesh(new THREE.CylinderGeometry(0.024, 0.024, 0.16, 6), M.leather, 0, 0.0, 0));
  const axe = axeShape(), sword = swordShape(), pickaxe = pickShape(), hand = grp(0, -0.31, 0.02, axe, sword, pickaxe, rod); hand.rotation.x = Math.PI / 2;
  const arm = (x: number, ...held: THREE.Object3D[]) => grp(x, 0.36, 0, mesh(new THREE.CapsuleGeometry(0.054, 0.2, 6, 12), M.tunic, 0, -0.14, 0), mesh(ball(0.053, 1, 1, 1, 10, 8), M.skin, 0, -0.31, 0), ...held);
  const armL = arm(-0.205), armR = arm(0.205, hand);
  // (the sword rides under the cape: its hilt shows over a shoulder, its point below the hem)
  const swordBack = swordShape(); swordBack.position.set(0.02, 0.1, -0.178); swordBack.rotation.set(0, 0, 2.5);
  const axeBelt = axeShape(); axeBelt.position.set(-0.2, 0.12, -0.04); axeBelt.rotation.set(0.25, 0, 3.0); axeBelt.scale.setScalar(0.85);
  // the head: a face, hair, and a wide hat with a feather in your colour
  const skull = mesh(ball(0.19, 1, 1.03, 0.97, 20, 14), M.skin, 0, 0.2, 0);
  const hairCap = mesh(new THREE.SphereGeometry(0.205, 18, 10, 0, Math.PI * 2, 0, Math.PI * 0.56), M.hair, 0, 0.21, -0.015); hairCap.rotation.x = -0.32;
  // (a brim that dips and turns up at its edge, a crown rounded over the top, a band in your colour)
  const hat = grp(0, 0.335, 0, mesh(lathe([[0.001, 0.012], [0.19, 0.012], [0.275, -0.006], [0.325, 0.004], [0.335, 0.022], [0.325, 0.03], [0.27, 0.018], [0.19, 0.03], [0.001, 0.03]], 22), M.hat),
    mesh(lathe([[0.18, 0.02], [0.176, 0.08], [0.162, 0.135], [0.13, 0.172], [0.07, 0.19], [0.001, 0.194]], 18), M.hat), mesh(new THREE.CylinderGeometry(0.18, 0.184, 0.048, 18, 1, true), M.cape, 0, 0.052, 0));
  const feather = mesh(new THREE.ConeGeometry(0.034, 0.32, 7).scale(1, 1, 0.42), M.cape, 0.14, 0.2, -0.05); feather.rotation.set(-0.5, 0, -0.5); hat.add(feather); hat.rotation.set(-0.1, 0, 0.06);
  // a winter hat, for whoever's fished one up: knitted, red, with a white band and a bobble
  const wool = soft("#c8372d", { roughness: 1 }), fleece = soft("#f4f1ea", { roughness: 1 });
  const winterHat = grp(0, 0.3, 0, mesh(new THREE.SphereGeometry(0.205, 18, 9, 0, Math.PI * 2, 0, Math.PI / 2).scale(1, 1.25, 1), wool, 0, 0.03, 0), mesh(new THREE.TorusGeometry(0.2, 0.04, 8, 20).rotateX(Math.PI / 2), fleece, 0, 0.045, 0), mesh(ball(0.066), fleece, 0.03, 0.31, -0.04)); winterHat.rotation.set(-0.12, 0, 0.05); winterHat.visible = false;
  // hair, the ways it can be worn: gathered at the nape, cropped (the cap alone), let down to the shoulders, or in a braid brought forward over one shoulder
  const bun = mesh(ball(0.125, 0.86, 0.66, 0.5), M.hair, 0, 0.1, -0.145);
  const fall = mesh(new THREE.CylinderGeometry(0.203, 0.19, 0.3, 14, 3, true, Math.PI * 0.42, Math.PI * 1.16).scale(1, 1, 0.94), M.hair, 0, 0.075, -0.012);
  const braid = grp(0, 0, 0, ...([[-0.15, 0.5, -0.06, 0.05], [-0.155, 0.435, 0.0, 0.047], [-0.137, 0.37, 0.093, 0.043], [-0.126, 0.305, 0.13, 0.04], [-0.116, 0.245, 0.14, 0.036]] as number[][]).map(([x, y, z, r]) => mesh(ball(r, 1, 1.1, 1, 8, 6), M.hair, x, y, z)), mesh(new THREE.CylinderGeometry(0.026, 0.026, 0.022, 8), M.cape, -0.113, 0.213, 0.144), mesh(ball(0.03, 1, 1.5, 1, 8, 6), M.hair, -0.111, 0.172, 0.146));
  // a beard: close over the jaw, or full and down onto the chest
  const jaw = () => new THREE.SphereGeometry(0.195, 16, 8, Math.PI * 0.11, Math.PI * 0.78, Math.PI * 0.655, Math.PI * 0.315).scale(1, 1.03, 0.985);
  const beardShort = mesh(jaw(), M.hair, 0, 0.2, 0.004);
  const beardFull = grp(0, 0, 0, mesh(jaw().scale(1.03, 1.02, 1.05), M.hair, 0, 0.2, 0.004), mesh(ball(0.105, 1.08, 1.3, 0.62, 12, 8), M.hair, 0, 0.035, 0.118));
  const head = grp(0, 0.43, 0, mesh(new THREE.CylinderGeometry(0.06, 0.07, 0.08, 10), M.skin, 0, 0.02, 0), skull, hairCap, bun, fall, beardShort, beardFull, hat, winterHat,
    mesh(ball(0.024, 1, 1.15, 1, 8, 6), M.eye, -0.066, 0.2, 0.168), mesh(ball(0.024, 1, 1.15, 1, 8, 6), M.eye, 0.066, 0.2, 0.168));
  // The cape: one piece of cloth, pinned across the shoulders, that hangs and swings. It wraps a little
  // round the shoulders at the top, widens toward a rounded hem, and is darker inside than out. What's
  // painted on it (plain, or a mastery cape's gold and colours) is a small picture laid over it.
  const COLS = 8, ROWS = 10, capeG = new THREE.BufferGeometry(), capeP = new Float32Array((COLS + 1) * (ROWS + 1) * 3), capeUV = new Float32Array((COLS + 1) * (ROWS + 1) * 2), capeI: number[] = [];
  for (let j = 0; j <= ROWS; j++) for (let i = 0; i <= COLS; i++) { capeUV[(j * (COLS + 1) + i) * 2] = i / COLS; capeUV[(j * (COLS + 1) + i) * 2 + 1] = 1 - j / ROWS; }
  for (let j = 0; j < ROWS; j++) for (let i = 0; i < COLS; i++) { const a = j * (COLS + 1) + i, b = a + 1, c = a + COLS + 1, d = c + 1; capeI.push(a, b, c, b, d, c); }
  capeG.setAttribute("position", new THREE.BufferAttribute(capeP, 3)); capeG.setAttribute("uv", new THREE.BufferAttribute(capeUV, 2)); capeG.setIndex(capeI);
  const cape = grp(0, 0.4, -0.198, mesh(capeG, M.capeOut), mesh(capeG, M.capeIn)); cape.children.forEach(c => { c.frustumCulled = false; });
  let capeLen = 0.56, capeWide = 1;
  function hang(bend: number, now: number) {
    for (let i = 0; i <= COLS; i++) {
      const u = i / COLS * 2 - 1, seg = capeLen / ROWS * (1 - 0.13 * u * u);
      let y = 0, z = 0;
      for (let j = 0; j <= ROWS; j++) {
        const v = j / ROWS, a = bend * (0.5 + 0.85 * v) + Math.sin(now * 5.2 - j * 0.75 + u * 1.2) * 0.05 * v * (1 + bend * 2.2);
        if (j) { y -= seg * Math.cos(a); z -= seg * Math.sin(a); }
        const k = (j * (COLS + 1) + i) * 3, hw = (0.168 + 0.085 * v ** 0.8) * (1 + (capeWide - 1) * v);
        capeP[k] = u * hw; capeP[k + 1] = y; capeP[k + 2] = z + 0.13 * u * u * (1 - 0.62 * v) - 0.025 * Math.sin(Math.PI * v) * (1 - u * u);
      }
    }
    capeG.attributes.position.needsUpdate = true; capeG.computeVertexNormals();
  }
  // the trunk: a tunic that's a little narrower front to back than side to side, belted
  // (two builds: one that's taken in at the waist and flares at the hem, as everyone's was at first; and one that's broad in the shoulder and falls straight)
  type Rim = [number, number][];
  const BUILD: { tunic: Rim; hem: Rim; skirt: Rim; arm: number; leg: number; thick: number; deep: number }[] = [
    { tunic: [[0.209, -0.02], [0.203, 0.05], [0.176, 0.17], [0.178, 0.28], [0.166, 0.36], [0.125, 0.42], [0.06, 0.448], [0.001, 0.452]], hem: [[0.24, -0.1], [0.222, -0.04], [0.207, 0.02]], skirt: [[0.268, -0.16], [0.24, -0.06], [0.217, 0.04]], arm: 0.205, leg: 0.088, thick: 1, deep: 0.88 },
    { tunic: [[0.204, -0.02], [0.204, 0.05], [0.199, 0.17], [0.208, 0.28], [0.2, 0.355], [0.142, 0.425], [0.062, 0.448], [0.001, 0.452]], hem: [[0.211, -0.115], [0.208, -0.04], [0.205, 0.02]], skirt: [[0.24, -0.16], [0.231, -0.06], [0.218, 0.04]], arm: 0.236, leg: 0.098, thick: 1.12, deep: 0.9 },
  ];
  const TUNIC = BUILD[0].tunic;
  const tunic = mesh(lathe(TUNIC), M.tunic), hem = mesh(lathe(BUILD[0].hem), M.dark);
  const trunk = grp(0, 0, 0, tunic, mesh(new THREE.TorusGeometry(0.2, 0.024, 7, 22).rotateX(Math.PI / 2), M.leather, 0, 0.07, 0),
    mesh(new THREE.CylinderGeometry(0.108, 0.158, 0.075, 18), M.cape, 0, 0.418, 0), hem);
  trunk.scale.z = 0.88;
  // a mastery cape's collar stands higher, in gold
  const goldCloth = soft("#e2b548", { metalness: 0.35, roughness: 0.5, side: THREE.DoubleSide });
  const highCollar = mesh(new THREE.LatheGeometry([[0.162, 0.385], [0.15, 0.43], [0.156, 0.468], [0.17, 0.48]].map(([r, y]) => new THREE.Vector2(r, y)), 14, Math.PI * 0.42, Math.PI * 1.16), goldCloth); highCollar.visible = false; trunk.add(highCollar);
  const torso = grp(0, 0.46, 0, trunk, mesh(new THREE.BoxGeometry(0.06, 0.06, 0.022), M.gold, 0, 0.07, 0.19),
    mesh(ball(0.075, 0.95, 1, 0.55), M.leather, 0.19, 0.01, 0.03), armL, armR, head, cape, swordBack, axeBelt, braid);
  // armour: a vest, then a coat's skirt, then studs and shoulders, then a fur mantle, as it gets better
  const vest = mesh(lathe(TUNIC.slice(1, 5).map(([r, y]) => [r + 0.012, y] as [number, number])), M.hide), skirt = mesh(lathe([[0.268, -0.16], [0.24, -0.06], [0.217, 0.04]]), M.hide);
  const studs = grp(0, 0, 0, ...[-0.09, 0, 0.09].map(x => mesh(new THREE.IcosahedronGeometry(0.022, 0), M.tool, x, 0.3, 0.155 - Math.abs(x) * 0.25)), mesh(new THREE.IcosahedronGeometry(0.085, 0), M.tool, -0.215, 0.39, 0), mesh(new THREE.IcosahedronGeometry(0.085, 0), M.tool, 0.215, 0.39, 0));
  const mantle = mesh(new THREE.TorusGeometry(0.17, 0.075, 8, 18).rotateX(Math.PI / 2), M.fur, 0, 0.4, -0.01);
  trunk.add(vest, skirt); torso.add(studs, mantle);
  // ── the rare things, each worn where it shows ──
  // a golden feather in the hat (whichever hat), longer than the one everyone has
  const goldFeather = mesh(new THREE.ConeGeometry(0.045, 0.46, 7).scale(1, 1, 0.4), M.rGold, 0.15, 0.6, -0.06); goldFeather.rotation.set(-0.5, 0, -0.55);
  // an old crown, resting on the brim round the hat
  const crown = grp(0, 0.375, 0, mesh(new THREE.CylinderGeometry(0.2, 0.2, 0.05, 18, 1, true), M.rOld),
    ...[0, 1, 2, 3, 4, 5, 6, 7].map(k => { const a = k / 8 * Math.PI * 2, m = mesh(new THREE.ConeGeometry(0.028, k % 2 ? 0.07 : 0.11, 4), M.rOld, Math.sin(a) * 0.2, k % 2 ? 0.055 : 0.075, Math.cos(a) * 0.2); m.rotation.y = a; return m; }),
    ...[0, 2, 4, 6].map(k => { const a = k / 8 * Math.PI * 2; return mesh(ball(0.02, 1, 1, 1, 8, 6), M.rGem, Math.sin(a) * 0.205, 0, Math.cos(a) * 0.205); }));
  crown.rotation.set(-0.1, 0, 0.06);
  head.add(goldFeather, crown);
  // a miner's lamp at the belt, lit
  const lamp = grp(-0.165, 0.0, 0.135, mesh(new THREE.CylinderGeometry(0.008, 0.008, 0.07, 5), M.rIron, 0, 0.075, 0), mesh(new THREE.CylinderGeometry(0.04, 0.045, 0.014, 8), M.rIron, 0, 0.04, 0), mesh(new THREE.CylinderGeometry(0.032, 0.032, 0.062, 8), M.rGlow, 0, 0.003, 0), mesh(new THREE.CylinderGeometry(0.045, 0.04, 0.016, 8), M.rIron, 0, -0.035, 0));
  // a four-leaf clover, pinned to the chest
  const clover = grp(-0.085, 0.31, 0.158, ...[[-1, 1], [1, 1], [-1, -1], [1, -1]].map(([x, y]) => mesh(ball(0.024, 1, 1, 0.45, 8, 6), M.rLeaf, x * 0.021, y * 0.021, 0)), mesh(new THREE.CylinderGeometry(0.005, 0.005, 0.05, 4), M.rLeaf, 0.012, -0.05, 0)); clover.rotation.set(-0.12, -0.35, 0.2);
  // a wolf's pelt over the shoulders: grey, its tail down the front, its head on one shoulder
  const pelt = grp(0, 0.405, -0.005, mesh(new THREE.TorusGeometry(0.182, 0.07, 8, 18).rotateX(Math.PI / 2).scale(1, 0.8, 0.94), M.rPelt),
    (() => { const t = mesh(new THREE.ConeGeometry(0.05, 0.3, 7), M.rPelt, 0.13, -0.17, 0.135); t.rotation.set(0.25, 0, Math.PI + 0.25); return t; })(), mesh(ball(0.03, 1, 1.4, 1, 8, 6), M.rPeltDark, 0.165, -0.31, 0.105),
    mesh(ball(0.072, 1, 0.8, 1.15, 10, 8), M.rPelt, -0.19, 0.035, 0.075), mesh(new THREE.ConeGeometry(0.026, 0.06, 4), M.rPeltDark, -0.225, 0.095, 0.05), mesh(new THREE.ConeGeometry(0.026, 0.06, 4), M.rPeltDark, -0.165, 0.1, 0.045), mesh(ball(0.016, 1, 1, 1, 6, 5), M.eye, -0.19, 0.03, 0.155));
  // Old Mossback's rune: a stone worn at the chest, with his mark cut in it, still lit
  const cut = (x: number, y: number, len: number, lean: number) => { const m = new THREE.Mesh(new THREE.BoxGeometry(0.011, len, 0.004), M.rRune); m.position.set(x, y, 0.011); m.rotation.z = lean; return m; };
  const rune = grp(0.015, 0.235, 0.176, mesh(new THREE.CylinderGeometry(0.047, 0.041, 0.018, 6).rotateX(Math.PI / 2), M.rStone), cut(0, 0, 0.056, 0), cut(0.013, 0.009, 0.03, -0.85), cut(-0.013, -0.007, 0.03, -0.85));
  rune.rotation.x = -0.1;
  // a sapling off his back: a birch a hand high, rooted in a clump of moss on one shoulder
  const sapling = grp(0.2, 0.41, -0.012, mesh(ball(0.062, 1.1, 0.5, 1, 8, 6), M.rMoss), mesh(new THREE.CylinderGeometry(0.007, 0.012, 0.21, 5), M.rBark, 0.004, 0.115, 0),
    mesh(new THREE.IcosahedronGeometry(0.052, 0), M.rBirch, 0.008, 0.245, 0), mesh(new THREE.IcosahedronGeometry(0.04, 0), M.rBirch, 0.042, 0.18, 0.012), mesh(new THREE.IcosahedronGeometry(0.035, 0), M.rBirch, -0.03, 0.16, -0.012));
  sapling.rotation.z = -0.16; sapling.scale.setScalar(1.2);
  torso.add(lamp, clover, pelt, rune, sapling);
  const rares = [goldFeather, lamp, clover, crown, pelt, rune, sapling];
  body.add(legL, legR, torso);
  root.scale.setScalar(1.18);
  // what they carry and wear, as good as it's been made: [blade, tools, armour], each 0..4
  const METAL = ["#8f9298", "#c98146", "#b3bac4", "#e9eff6", "#bfe6ff"];
  // what's on the cape: a small picture. A plain cape is its colour and nothing more; a mastery cape has
  // a gold border and hem, a band of colours above the hem for each skill mastered, and a mark in the middle
  const cloakCv = document.createElement("canvas"); cloakCv.width = 96; cloakCv.height = 160;
  const cloakTex = new THREE.CanvasTexture(cloakCv); cloakTex.colorSpace = THREE.SRGBColorSpace; M.capeOut.map = cloakTex;
  function paintCape(m: Mastery | null) {
    const x = cloakCv.getContext("2d")!, W = 96, H = 160, base = m ? m.colour : `#${capeC.getHexString()}`;
    x.fillStyle = base; x.fillRect(0, 0, W, H);
    if (m) {
      const gold = "#e9bd4f", deep = "#a8791f";
      // a soft fall of light down the cloth
      const g = x.createLinearGradient(0, 0, 0, H); g.addColorStop(0, "rgba(255,255,255,.10)"); g.addColorStop(1, "rgba(0,0,0,.16)"); x.fillStyle = g; x.fillRect(0, 0, W, H);
      // the hem: gold, and above it a band for each skill mastered
      const band = m.hem.length ? 13 : 0;
      if (band) { m.hem.forEach((c, k) => { x.fillStyle = c; x.fillRect(Math.round(k * W / m.hem.length), H - 15 - band, Math.ceil(W / m.hem.length), band); }); x.fillStyle = deep; x.fillRect(0, H - 17 - band, W, 2); }
      x.fillStyle = gold; x.fillRect(0, H - 15, W, 15); x.fillStyle = deep; x.fillRect(0, H - 16, W, 2); x.fillRect(0, H - 5, W, 1.5);
      // gold down both edges
      x.fillStyle = gold; x.fillRect(0, 0, 7, H); x.fillRect(W - 7, 0, 7, H); x.fillStyle = deep; x.fillRect(7, 0, 1.5, H - 15); x.fillRect(W - 8.5, 0, 1.5, H - 15);
      // the mark: a gold diamond with a star cut in it
      x.save(); x.translate(W / 2, H * 0.4); x.fillStyle = gold; x.beginPath(); x.moveTo(0, -24); x.lineTo(17, 0); x.lineTo(0, 24); x.lineTo(-17, 0); x.closePath(); x.fill();
      x.fillStyle = base; x.beginPath(); for (let k = 0; k < 8; k++) { const r = k % 2 ? 4 : 11, a = k * Math.PI / 4 - Math.PI / 2; x.lineTo(Math.cos(a) * r, Math.sin(a) * r * 1.25); } x.closePath(); x.fill(); x.restore();
    }
    cloakTex.needsUpdate = true;
  }
  let worn = "";
  function wear(g: number[], winter = 0, mastery: Mastery | null = null, rare = 0) {
    const k = g.join("") + winter + (mastery?.id ?? "") + "r" + rare; if (k === worn) return; worn = k;
    hat.visible = !winter; winterHat.visible = !!winter;
    rares.forEach((r, i) => { r.visible = !!(rare >> i & 1); });
    // (with the golden feather in, the plain one comes out; a crown sits a little wider on a winter hat)
    feather.visible = !(rare & 1); crown.position.y = winter ? 0.36 : 0.375; crown.scale.setScalar(winter ? 1.07 : 1);
    // a mastery cape: longer, fuller, a high gold collar, lined in gold, and catching the light a little
    capeLen = mastery ? 0.76 : 0.56; capeWide = mastery ? 1.16 : 1; highCollar.visible = !!mastery; paintCape(mastery);
    M.capeIn.color.set(mastery ? "#b98a2c" : capeC.clone().multiplyScalar(0.55)); M.capeOut.emissive.set(mastery ? mastery.colour : "#000000"); M.capeOut.emissiveIntensity = mastery ? 0.22 : 0;
    M.blade.color.set(METAL[g[0]] ?? METAL[0]); M.blade.emissive.set(g[0] >= 4 ? "#3a9cff" : "#000000"); M.blade.emissiveIntensity = 0.7;
    M.tool.color.set(METAL[g[1]] ?? METAL[0]); M.tool.emissive.set(g[1] >= 4 ? "#3a9cff" : "#000000"); M.tool.emissiveIntensity = 0.5;
    vest.visible = g[2] >= 1; skirt.visible = g[2] >= 2; studs.visible = g[2] >= 3; mantle.visible = g[2] >= 4 && !(rare & 16);   // (a wolf's pelt lies where the mantle would)
  }
  wear([0, 0, 0]);
  // how they look: as chosen, or as they always were (look.ts)
  let looks = -1;
  function look(l: Look) {
    const k = packLook(l); if (k === looks) return; looks = k;
    const b = BUILD[l.build] ?? BUILD[0], swap = (m: THREE.Mesh, rim: Rim) => { m.geometry.dispose(); m.geometry = lathe(rim); };
    swap(tunic, b.tunic); swap(hem, b.hem); swap(skirt, b.skirt); swap(vest, b.tunic.slice(1, 5).map(([r, y]) => [r + 0.012, y] as [number, number]));
    trunk.scale.z = b.deep;
    armL.position.x = -b.arm; armR.position.x = b.arm; legL.position.x = -b.leg; legR.position.x = b.leg;
    for (const limb of [armL, armR, legL, legR]) limb.scale.set(b.thick, 1, b.thick);
    studs.children[3].position.x = -b.arm - 0.01; studs.children[4].position.x = b.arm + 0.01;
    hairCap.visible = l.hair !== 4; bun.visible = l.hair === 0; fall.visible = l.hair === 2; braid.visible = l.hair === 3; braid.position.set(l.build ? -0.012 : 0, 0, l.build ? 0.032 : 0);
    beardShort.visible = l.beard === 1; beardFull.visible = l.beard === 2;
    M.hair.color.set(TONES[l.tone] ?? TONES[0]);
    M.skin.color.set(SKINS[l.skin] ?? SKINS[0]); M.skin.emissive.copy(M.skin.color).multiplyScalar(0.2);
  }
  look(born);
  if (o.ghost) { for (const m of Object.values(M)) m.transparent = true; root.traverse(x => { x.castShadow = false; }); }
  // how much of them shows (anyone solid is simply there or not)
  const fade = (v: number) => { root.visible = v > (o.ghost ? 0.02 : 0.5); if (o.ghost) for (const m of Object.values(M)) m.opacity = v; };
  const dispose = () => { root.traverse(x => { (x as THREE.Mesh).geometry?.dispose(); }); for (const m of Object.values(M)) m.dispose(); goldCloth.dispose(); wool.dispose(); fleece.dispose(); cloakTex.dispose(); };

  // every joint's angle now, and where it's heading
  const J = { legL: 0, legR: 0, aLx: 0, aLz: 0.08, aRx: 0, aRy: 0, aRz: -0.08, tx: 0, ty: 0, hx: 0, hy: 0, by: 0, bx: 0, bz: 0, cape: 0.12 };
  const T = { ...J };
  let phase = 0, face = 0, lastStep = 0, sit = 0, idleFor = 0;
  const JIG = 1.95, WAVE = 1.7;   // seconds of each
  function animate(d: Doing, now: number, dt: number, onStep?: () => void) {
    face = turn(face, d.heading, Math.min(1, dt * 13));
    const busy = d.action === "chop" || d.action === "fight" || d.action === "mine" || d.action === "fish";
    axe.visible = d.action === "chop" && !d.moving; pickaxe.visible = d.action === "mine" && !d.moving; rod.visible = d.action === "fish" && !d.moving; sword.visible = d.action === "fight" && !d.moving; axeBelt.visible = !axe.visible; swordBack.visible = !sword.visible;
    // glad of something (a level, a find, a thing made): a few steps of a jig, unless they're already off somewhere
    const since = now - d.cheerAt, jig = !d.moving && since >= 0 && since < JIG;
    idleFor = d.moving || busy || jig ? 0 : idleFor + dt;
    if (d.perch !== undefined && !d.moving) sit = 1; else sit += ((d.resting && !jig && (idleFor > 1.4 || d.settle) ? 1 : 0) - sit) * Math.min(1, dt * 5);
    const hurt = Math.max(0, 1 - (now - d.hurtAt) / 0.32), pick = now - d.pickAt < 0.6 ? Math.sin(((now - d.pickAt) / 0.6) * Math.PI) : 0;
    Object.assign(T, { legL: 0, legR: 0, aLx: 0, aLz: 0.09, aRx: 0, aRy: 0, aRz: -0.09, tx: 0, ty: 0, hx: 0, hy: 0, by: 0, bx: 0, bz: 0, cape: 0.2 + Math.sin(now * 1.3) * 0.025 });
    if (d.moving) {
      phase += dt * 10.5;
      const sw = Math.sin(phase);
      T.legL = sw * 0.9; T.legR = -sw * 0.9; T.aLx = -sw * 0.75; T.aRx = sw * 0.75; T.aLz = 0.14; T.aRz = -0.14;
      T.tx = 0.13; T.ty = sw * 0.14; T.hx = -0.06; T.by = Math.abs(Math.cos(phase)) * 0.055 - 0.015; T.cape = 0.62 + Math.sin(phase * 2) * 0.1;
      const step = Math.floor(phase / Math.PI); if (step !== lastStep) { lastStep = step; onStep?.(); }
    } else if (d.action === "chop" || d.action === "mine") {
      // back over the shoulder, then down hard; the stroke lands as beat reaches 1
      const p = d.beat, raise = ease((p - 0.42) / 0.46), strike = ease((p - 0.9) / 0.1), after = 1 - ease(p / 0.24);
      const a = p < 0.42 ? -0.45 + 0.55 * after : -0.45 - 2.35 * raise + 2.9 * strike;
      // (both hands to the one handle: each arm turned in toward the other. An arm on the left turns in with a positive angle, one on the right with a negative)
      T.aRx = a; T.aLx = a * 0.96; T.aRz = -0.24; T.aLz = 0.5; T.aRy = 0;
      T.tx = (p < 0.42 ? 0.3 * after : -0.2 * raise + 0.5 * strike); T.ty = (p < 0.42 ? -0.2 * after : 0.28 * raise - 0.48 * strike);
      T.legL = -0.28; T.legR = 0.22; T.hx = p < 0.42 ? 0.12 * after : -0.1 * raise; T.by = -0.03 - (p < 0.42 ? 0.04 * after : 0);
    } else if (d.action === "fish") {
      // stood easy, the rod out over the water; a lift of the tip as each cast comes round
      const lift = ease((d.beat - 0.86) / 0.1) * (1 - ease((d.beat - 0.97) / 0.03)), sway = Math.sin(now * 0.9) * 0.03;
      T.aRx = -0.95 - lift * 0.45 + sway; T.aRz = -0.12; T.aLx = -0.75 - lift * 0.3; T.aLz = 0.42; T.tx = 0.05 - lift * 0.08; T.hx = 0.12; T.legL = 0.06; T.legR = -0.08; T.cape = 0.2;
    } else if (d.action === "fight") {
      // a guard, then cuts from one side and the other in turn
      const p = d.beat, wind = ease((p - 0.5) / 0.45), cut = 1 - ease(p / 0.32), side = d.swings % 2 ? 1 : -1;
      T.aRx = -1.35 + 0.3 * cut - 0.25 * wind; T.aRz = -0.25 + side * (0.95 * wind - 1.35 * cut); T.aRy = side * 0.3 * wind;
      T.aLx = -0.7; T.aLz = 0.35; T.ty = side * (0.5 * wind - 0.65 * cut); T.tx = 0.1 + 0.12 * cut;
      T.legL = -0.32; T.legR = 0.26; T.bz = 0.1 * cut; T.by = -0.04; T.cape = 0.25 + cut * 0.4;
    } else {
      // standing: breathing, and now and then a look around
      const br = Math.sin(now * 1.9);
      T.tx = br * 0.015; T.aLz = 0.09 + br * 0.012; T.aRz = -0.09 - br * 0.012;
      T.hy = Math.sin(now * 0.43 + hue(key, 1) % 7) > 0.55 ? Math.sin(now * 0.9) * 0.45 : 0;
    }
    if (sit > 0.01) { const up = (d.perch ?? 0) * 0.6; T.legL = T.legL * (1 - sit) - (1.42 - up) * sit; T.legR = T.legR * (1 - sit) - (1.5 - up) * sit; T.by -= 0.3 * sit; T.tx -= 0.12 * sit; T.aLx -= 0.45 * sit; T.aRx -= 0.5 * sit; T.hx += 0.08 * sit; T.cape += 0.5 * sit; }
    if (pick) { T.tx += 0.8 * pick; T.aRx -= 1.25 * pick; T.aLx -= 0.9 * pick; T.by -= 0.15 * pick; T.legL -= 0.3 * pick; T.legR -= 0.35 * pick; T.hx += 0.2 * pick; }
    // struck down: over onto your side, and still; then, waking, up again
    const flat = d.downAt !== undefined ? ease((now - d.downAt) / 0.8) : d.upAt !== undefined ? 1 - ease((now - d.upAt) / 1.3) : 0;
    if (flat > 0.01) { sit *= 1 - flat; T.aLx = -0.5; T.aLz = 0.9; T.aRx = 0.3; T.aRz = -0.4; T.legL = 0.2 * flat; T.legR = -0.3 * flat; T.hy = 0.4; T.hx = 0.2; T.tx = 0; T.cape = 0.05; axe.visible = sword.visible = pickaxe.visible = rod.visible = false; }
    // the jig: three hops from foot to foot with the arms swinging, a turn on the spot with them held out, and a hand up to finish
    let spin = 0;
    if (jig && flat <= 0.01) {
      const s = Math.sin(since * Math.PI * 3.4), hop = Math.abs(s);
      T.bx = 0; T.bz = 0; T.ty = 0; T.hy = 0;
      if (since < 0.88) {
        T.legL = -0.8 * Math.max(0, s); T.legR = -0.8 * Math.max(0, -s);
        T.aLx = -0.35 + 0.6 * s; T.aRx = -0.35 - 0.6 * s; T.aLz = -0.55; T.aRz = 0.55; T.aRy = 0;
        T.ty = 0.3 * s; T.tx = 0.04; T.hx = -0.1; T.hy = 0.28 * s; T.by = hop * 0.085; T.cape = 0.45 + hop * 0.2;
      } else if (since < 1.5) {
        const u = (since - 0.88) / 0.62; spin = ease(u) * Math.PI * 2;
        T.legL = -0.1; T.legR = -0.5; T.aLx = -0.2; T.aRx = -0.2; T.aLz = -1.25; T.aRz = 1.25; T.aRy = 0;
        T.tx = -0.05; T.hx = -0.12; T.by = 0.04 + Math.sin(u * Math.PI) * 0.06; T.cape = 0.95;
      } else {
        const u = (since - 1.5) / (JIG - 1.5);
        T.legL = 0; T.legR = 0; T.aRx = -2.6; T.aRz = 0.6; T.aRy = 0; T.aLx = 0.1; T.aLz = -0.5;
        T.tx = -0.06; T.hx = -0.22; T.by = Math.sin(Math.min(1, u * 1.7) * Math.PI) * 0.07; T.cape = 0.5;
      }
    }
    // a wave: the right hand up and to and fro, whatever the rest of them is doing (unless it's busy, or they're down)
    const waved = d.waveAt === undefined ? -1 : now - d.waveAt;
    if (waved >= 0 && waved < WAVE && !busy && !jig && flat <= 0.01) {
      const up = Math.min(1, waved / 0.22) * Math.min(1, (WAVE - waved) / 0.3);
      T.aRx += (-2.72 - T.aRx) * up; T.aRz += (0.42 + Math.sin(waved * 12.5) * 0.4 - T.aRz) * up; T.aRy = 0; T.hx -= 0.07 * up;
    }
    root.rotation.y = face + spin;
    T.bx -= hurt * 0.3; T.bz -= hurt * 0.1;
    const k = 1 - Math.exp(-dt * (d.moving ? 26 : 20));
    for (const n in J) (J as any)[n] += ((T as any)[n] - (J as any)[n]) * k;
    legL.rotation.x = J.legL; legR.rotation.x = J.legR;
    armL.rotation.set(J.aLx, 0, J.aLz); armR.rotation.set(J.aRx, J.aRy, J.aRz);
    torso.rotation.set(J.tx, J.ty, 0); head.rotation.set(J.hx, J.hy - J.ty * 0.6, 0);
    body.position.set(0, J.by * (1 - flat) + 0.1 * flat + Math.sin(Math.min(1, flat * 1.4) * Math.PI) * 0.12, J.bz); body.rotation.x = J.bx; body.rotation.z = flat * 1.46;
    hang(J.cape, now);
  }
  return { root, animate, fade, dispose, wear, look };
}

// ── creatures ──
export type Kind = "slime" | "wolf" | "bear";
export type Being = { moving: boolean; speed: number; heading: number; attackAt: number; hurtAt: number; deadAt: number; hp: number; alert: boolean };
const SLIMES = [["#6fd45e", "#2f8a3a"], ["#58cfc0", "#1f7f86"], ["#9ad64a", "#4d8f24"]];

export function creature(kind: Kind, id: number) {
  const root = new THREE.Group(), body = new THREE.Group(); root.add(body);
  const mats: THREE.MeshStandardMaterial[] = [];
  const own = <M extends THREE.MeshStandardMaterial>(m: M) => { mats.push(m); m.userData.e = m.emissive.clone(); m.userData.o = m.opacity; return m; };
  // a bar over its head once it's been hurt
  const bar = new THREE.Group(), barFill = new THREE.Mesh(new THREE.PlaneGeometry(1, 1).translate(0.5, 0, 0), new THREE.MeshBasicMaterial({ color: "#7be05a", depthTest: false, transparent: true, fog: false }));
  const barBack = new THREE.Mesh(new THREE.PlaneGeometry(0.74, 0.11), new THREE.MeshBasicMaterial({ color: "#12151a", depthTest: false, transparent: true, opacity: 0.75, fog: false }));
  barFill.scale.set(0.7, 0.07, 1); barFill.position.set(-0.35, 0, 0.001); barBack.renderOrder = 20; barFill.renderOrder = 21; bar.add(barBack, barFill); bar.visible = false;
  let draw: (b: Being, now: number, dt: number, lunge: number, flash: number, dying: number) => void, tall = 1;

  if (kind === "slime") {
    const [c1, c2] = SLIMES[id % SLIMES.length];
    const g = new THREE.IcosahedronGeometry(0.4, 2), p = g.attributes.position;
    for (let i = 0; i < p.count; i++) if (p.getY(i) < -0.13) p.setY(i, -0.13);
    g.translate(0, 0.13, 0); g.computeVertexNormals();
    const jelly = own(std(c1, { transparent: true, opacity: 0.84, roughness: 0.18, emissive: new THREE.Color(c2).multiplyScalar(0.35) }));
    const blob = mesh(g, jelly), core = mesh(new THREE.IcosahedronGeometry(0.15, 1), own(std(c2, { roughness: 0.4 })), 0, 0.2, -0.02);
    const eyeW = std("#f7f8f4", { roughness: 0.3 }), eyeB = std("#141a14", { roughness: 0.2 });
    const eye = (x: number) => grp(x, 0.3, 0.3, mesh(new THREE.SphereGeometry(0.075, 8, 6), eyeW), mesh(new THREE.SphereGeometry(0.04, 7, 5), eyeB, 0, 0, 0.05));
    const shine = new THREE.Mesh(new THREE.IcosahedronGeometry(0.06, 1), new THREE.MeshBasicMaterial({ color: "#ffffff", transparent: true, opacity: 0.7 })); shine.position.set(-0.17, 0.42, 0.14);
    body.add(blob, core, eye(-0.13), eye(0.13), shine);
    tall = 0.85;
    let ph = id;
    draw = (b, now, dt, lunge, _flash, dying) => {
      ph += dt * (b.moving ? 9 : 2.6);
      const hop = b.moving ? Math.max(0, Math.sin(ph)) : 0, sq = b.moving ? Math.cos(ph) * 0.2 : Math.sin(ph) * 0.06;
      body.position.set(0, hop * 0.26, lunge * 0.32);
      body.scale.set((1 + sq) * (1 + dying * 0.9), Math.max(0.05, (1 - sq + lunge * 0.3) * (1 - dying * 0.95)), (1 + sq + lunge * 0.25) * (1 + dying * 0.9));
      core.position.y = 0.2 + Math.sin(now * 3 + id) * 0.03;
    };
  } else {
    const bear = kind === "bear";
    const [dark, mid, light] = bear ? ["#3d2a1d", "#6e4c33", "#8b6645"] : [id % 3 === 0 ? "#3f4349" : "#575d66", id % 3 === 0 ? "#6b7078" : "#8a9099", "#cfd2d6"];
    const fur = own(new THREE.MeshStandardMaterial({ vertexColors: true, roughness: 0.92, flatShading: true }));
    const k = bear ? 1.5 : 1, legLen = bear ? 0.36 : 0.42, bodyY = legLen * k + (bear ? 0.2 : 0.1);
    const torsoG = bear
      ? mergeGeometries([part(new THREE.IcosahedronGeometry(0.3, 1).scale(1, 0.95, 1.2).translate(0, 0, 0.14), light, mid, -0.3, 0.3), part(new THREE.IcosahedronGeometry(0.3, 1).scale(1.02, 1, 1.15).translate(0, 0, -0.26), light, mid, -0.3, 0.3), part(new THREE.IcosahedronGeometry(0.2, 1).translate(0, 0.2, 0.08), mid, dark, 0.1, 0.4)])
      : mergeGeometries([part(new THREE.IcosahedronGeometry(0.2, 1).scale(1, 1.02, 1.3).translate(0, 0.02, 0.17), light, mid, -0.2, 0.2), part(new THREE.IcosahedronGeometry(0.165, 1).scale(1, 0.95, 1.35).translate(0, 0, -0.2), light, mid, -0.17, 0.17), part(new THREE.ConeGeometry(0.16, 0.34, 6).rotateX(1.1).translate(0, 0.12, 0.3), mid, dark, 0, 0.3)]);
    const torso = mesh(torsoG, fur);
    const headG = bear
      ? mergeGeometries([part(new THREE.IcosahedronGeometry(0.19, 1).scale(1.05, 1, 1), mid, dark, -0.2, 0.2), part(new THREE.BoxGeometry(0.15, 0.12, 0.15).translate(0, -0.05, 0.17), light, light, 0, 1), part(new THREE.BoxGeometry(0.06, 0.04, 0.03).translate(0, -0.02, 0.25), "#1a1512", "#1a1512", 0, 1),
          part(new THREE.IcosahedronGeometry(0.06, 0).translate(-0.13, 0.15, -0.02), dark, dark, 0, 1), part(new THREE.IcosahedronGeometry(0.06, 0).translate(0.13, 0.15, -0.02), dark, dark, 0, 1)])
      : mergeGeometries([part(new THREE.IcosahedronGeometry(0.135, 1).scale(1, 0.95, 1.1), mid, dark, -0.13, 0.13), part(new THREE.BoxGeometry(0.1, 0.075, 0.2).translate(0, -0.015, 0.19), mid, mid, 0, 1), part(new THREE.BoxGeometry(0.05, 0.035, 0.03).translate(0, 0.01, 0.295), "#16161a", "#16161a", 0, 1),
          part(new THREE.ConeGeometry(0.045, 0.14, 4).translate(-0.075, 0.16, -0.03), dark, dark, 0, 1), part(new THREE.ConeGeometry(0.045, 0.14, 4).translate(0.075, 0.16, -0.03), dark, dark, 0, 1)]);
    const eyeM = bear ? std("#16110d", { roughness: 0.3 }) : new THREE.MeshBasicMaterial({ color: new THREE.Color("#ffc94a").multiplyScalar(1.8) });
    const jaw = grp(0, bear ? -0.1 : -0.055, bear ? 0.1 : 0.1, mesh(part(new THREE.BoxGeometry(bear ? 0.13 : 0.085, 0.035, bear ? 0.13 : 0.17).translate(0, 0, bear ? 0.07 : 0.085), light, light, 0, 1), fur));
    const head = grp(0, bear ? 0.1 : 0.2, bear ? 0.46 : 0.44, mesh(headG, fur), jaw, mesh(new THREE.SphereGeometry(bear ? 0.022 : 0.021, 6, 4), eyeM, bear ? -0.085 : -0.065, bear ? 0.04 : 0.035, bear ? 0.165 : 0.1), mesh(new THREE.SphereGeometry(bear ? 0.022 : 0.021, 6, 4), eyeM, bear ? 0.085 : 0.065, bear ? 0.04 : 0.035, bear ? 0.165 : 0.1));
    const legG = bear ? mergeGeometries([part(new THREE.CapsuleGeometry(0.085, legLen - 0.15, 3, 6).translate(0, -legLen / 2, 0), dark, mid, -legLen, 0), part(new THREE.BoxGeometry(0.17, 0.07, 0.2).translate(0, -legLen + 0.01, 0.03), dark, dark, 0, 1)])
      : mergeGeometries([part(new THREE.CapsuleGeometry(0.045, legLen - 0.1, 3, 6).translate(0, -legLen / 2, 0), dark, mid, -legLen, 0), part(new THREE.BoxGeometry(0.08, 0.05, 0.11).translate(0, -legLen + 0.01, 0.025), dark, dark, 0, 1)]);
    const lx = bear ? 0.17 : 0.105, legs = [[-lx, 0.22], [lx, 0.22], [-lx, -0.3], [lx, -0.3]].map(([x, z]) => grp(x, bear ? -0.14 : -0.06, z, mesh(legG, fur)));
    const tail = bear ? grp(0, 0.08, -0.56, mesh(part(new THREE.IcosahedronGeometry(0.07, 0), dark, dark, 0, 1), fur))
      : grp(0, 0.06, -0.42, mesh(part(new THREE.CylinderGeometry(0.055, 0.035, 0.24, 5).rotateX(-Math.PI / 2).translate(0, 0, -0.12), mid, mid, 0, 1), fur), grp(0, 0, -0.23, mesh(part(new THREE.ConeGeometry(0.045, 0.22, 5).rotateX(-Math.PI / 2).translate(0, 0, -0.1), light, light, 0, 1), fur)));
    const frame = grp(0, bodyY / k, 0, torso, head, tail, ...legs);
    body.add(frame); body.scale.setScalar(k);
    tall = bear ? 1.55 : 1.0;
    let ph = id * 1.7;
    draw = (b, now, dt, lunge, _flash, dying) => {
      const run = !bear && b.speed > 1.5;
      if (b.moving) ph += dt * (run ? 15 : bear ? 7 : 9.5);
      const sw = b.moving ? Math.sin(ph) : 0, amp = run ? 0.95 : 0.6;
      if (run) { legs[0].rotation.x = Math.sin(ph) * amp; legs[1].rotation.x = Math.sin(ph + 0.5) * amp; legs[2].rotation.x = Math.sin(ph + 2.4) * amp; legs[3].rotation.x = Math.sin(ph + 2.9) * amp; }
      else { legs[0].rotation.x = sw * amp; legs[3].rotation.x = sw * amp; legs[1].rotation.x = -sw * amp; legs[2].rotation.x = -sw * amp; }
      const breathe = Math.sin(now * (bear ? 1.4 : 2.2) + id) * 0.012;
      frame.position.y = bodyY / k + (b.moving ? Math.abs(Math.sin(ph * (run ? 0.5 : 1))) * (run ? 0.09 : 0.03) : breathe);
      frame.rotation.set(run ? Math.sin(ph + 1.2) * 0.11 : 0, 0, bear && b.moving ? Math.sin(ph) * 0.07 : 0);
      // the attack: a wolf lunges and snaps; a bear rears up and comes down
      if (bear) { frame.rotation.x -= Math.sin(lunge * Math.PI) * 0.75; frame.position.y += Math.sin(lunge * Math.PI) * 0.22; legs[0].rotation.x -= lunge * 1.3; legs[1].rotation.x -= lunge * 1.1; }
      else frame.position.z = Math.sin(lunge * Math.PI) * 0.3;
      jaw.rotation.x = lunge * 0.7 + (b.alert && !b.moving ? 0.12 + Math.sin(now * 9) * 0.04 : 0);
      head.rotation.set((b.alert ? 0.22 : 0) - lunge * 0.35 + (b.moving ? 0 : Math.sin(now * 0.6 + id) * 0.06), b.moving || b.alert ? 0 : Math.sin(now * 0.37 + id * 2) * 0.5, 0);
      tail.rotation.set(run ? 0.15 : -0.55 + (b.alert ? 0.5 : 0), Math.sin(now * (b.alert ? 11 : 3) + id) * (bear ? 0.1 : 0.32), 0);
      if (!bear) (tail.children[1] as THREE.Group).rotation.y = Math.sin(now * (b.alert ? 11 : 3) + id - 0.8) * 0.3;
      // dying: over onto its side
      body.rotation.z = ease(dying * 1.6) * (Math.PI / 2 - 0.1); body.position.y = -ease((dying - 0.45) / 0.55) * 0.35;
    };
  }
  let face = 0;
  function animate(b: Being, now: number, dt: number) {
    face = turn(face, b.heading, Math.min(1, dt * 9)); root.rotation.y = face;
    const lunge = Math.max(0, 1 - (now - b.attackAt) / 0.38), flash = Math.max(0, 1 - (now - b.hurtAt) / 0.16), recoil = Math.max(0, 1 - (now - b.hurtAt) / 0.22);
    const dying = b.deadAt ? Math.min(1, (now - b.deadAt) / 0.9) : 0;
    body.position.z = 0;
    draw(b, now, dt, b.deadAt ? 0 : lunge, flash, dying);
    // a flinch back when it's hit: from where it stands each time, never adding up
    body.position.z -= recoil * 0.16 * (b.deadAt ? 0 : 1);
    for (const m of mats) { m.emissive.copy(m.userData.e).lerp(WHITE, flash * 0.75); m.transparent = m.userData.o < 1 || dying > 0.5; m.opacity = m.userData.o * (1 - ease((dying - 0.5) / 0.5)); }
    const full = b.hp >= 1 || b.deadAt > 0;
    bar.visible = !full;
    if (!full) { barFill.scale.x = 0.7 * Math.max(0.02, b.hp); (barFill.material as THREE.MeshBasicMaterial).color.set(b.hp > 0.5 ? "#7be05a" : b.hp > 0.25 ? "#f0c04a" : "#f0624a"); }
  }
  return { root, bar, animate, tall };
}
