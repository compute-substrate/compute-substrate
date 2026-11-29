// Roam: a world in 3D that you play by tapping, saved to the network at campfires. Saving writes your
// taps since the last save, and where you ended up, as records; the next stretch of play is drawn
// from the block that save lands in. Opening the game reads your saves and checks every one by
// playing it again. No server keeps any of it.
import * as THREE from "three";
import { connect, writingKey } from "../../kit/src/index";
import { makeWriter, welcomeNew, HANDLED } from "../../games/writing";
import { sound } from "../../games/sound";
import * as S from "./sim";
import { saveText, PER_RECORD } from "./log";
import { makeNet, type Chain } from "./net";
import { build, heightAt, toWorld, tileCentre, seeThrough } from "./world3d";
import { person, creature, type Doing } from "./actors";

const $ = (id: string) => document.getElementById(id) as HTMLElement;
const esc = (s: string) => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
const get = <T,>(k: string, d: T): T => { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch { return d; } };
const put = (k: string, v: any) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch {} };
const phone = matchMedia("(max-width: 700px), (pointer: coarse)").matches;

// ── the network ──
const net = connect({ node: new URLSearchParams(location.search).get("node") ?? undefined });
const me = await writingKey("roam"), mine = me.address.toLowerCase();
const LOOK = { bg: "#121a20", edge: "#2a3a44", ink: "#eef1ec", muted: "#9aa8ac", accent: "#f3a33c", accentInk: "#1d1208", accentEdge: "#c77c22" };
let writerSaid = "";
const write = makeWriter(net, me, html => { writerSaid = html.replace(/<[^>]+>/g, ""); if (writerSaid && loadingOn) status(writerSaid); }, LOOK, ["csd.welcome"], () => {});
const roam = makeNet(net, mine);
welcomeNew(net, me).catch(() => {});

// ── the scene ──
const canvas = $("world") as HTMLCanvasElement;
const renderer = new THREE.WebGLRenderer({ canvas, antialias: !phone, powerPreference: "high-performance" });
renderer.setPixelRatio(Math.min(devicePixelRatio || 1, phone ? 1.5 : 2));
renderer.shadowMap.enabled = true; renderer.shadowMap.type = THREE.PCFShadowMap;
renderer.toneMapping = THREE.ACESFilmicToneMapping; renderer.toneMappingExposure = 1.05;
renderer.outputColorSpace = THREE.SRGBColorSpace;
const scene = new THREE.Scene();
const camera = new THREE.PerspectiveCamera(42, 1, 0.1, 500);
const world = build(scene, { grass: phone ? 22000 : 60000, shadows: phone ? 1024 : 2048 });
const you = person(mine); scene.add(you.root);
const foes = new Map<number, ReturnType<typeof creature> & { deadAt: number; hurtAt: number; attackAt: number; heading: number }>();
// a ring on the ground where you tapped, and under what you're pointing at
const ringG = new THREE.RingGeometry(0.32, 0.42, 32).rotateX(-Math.PI / 2);
const marker = new THREE.Mesh(ringG, new THREE.MeshBasicMaterial({ color: "#fff2c8", transparent: true, opacity: 0, depthWrite: false })); scene.add(marker);
const hoverRing = new THREE.Mesh(ringG, new THREE.MeshBasicMaterial({ color: "#ffe9a8", transparent: true, opacity: 0, depthWrite: false })); scene.add(hoverRing);
let markerAt = -10;

// ── particles: chips, sparks, leaves, dust ──
const PN = 400, pPos = new Float32Array(PN * 3), pCol = new Float32Array(PN * 3), pVel = new Float32Array(PN * 3), pLife = new Float32Array(PN);
const pGeo = new THREE.BufferGeometry(); pGeo.setAttribute("position", new THREE.BufferAttribute(pPos, 3)); pGeo.setAttribute("color", new THREE.BufferAttribute(pCol, 3));
const particles = new THREE.Points(pGeo, new THREE.PointsMaterial({ size: 0.09, vertexColors: true, transparent: true, depthWrite: false }));
particles.frustumCulled = false; scene.add(particles);
let pNext = 0;
function burst(at: THREE.Vector3, n: number, colors: string[], speed = 2.2, up = 2.5) {
  for (let i = 0; i < n; i++) {
    const k = pNext++ % PN, c = new THREE.Color(colors[i % colors.length]);
    pPos.set([at.x, at.y, at.z], k * 3); pCol.set([c.r, c.g, c.b], k * 3);
    pVel.set([(Math.random() - 0.5) * speed, up * (0.5 + Math.random()), (Math.random() - 0.5) * speed], k * 3); pLife[k] = 0.7 + Math.random() * 0.5;
  }
}
function stepParticles(dt: number) {
  for (let k = 0; k < PN; k++) {
    if (pLife[k] <= 0) { pPos[k * 3 + 1] = -100; continue; }
    pLife[k] -= dt; pVel[k * 3 + 1] -= 7 * dt;
    pPos[k * 3] += pVel[k * 3] * dt; pPos[k * 3 + 1] += pVel[k * 3 + 1] * dt; pPos[k * 3 + 2] += pVel[k * 3 + 2] * dt;
  }
  pGeo.attributes.position.needsUpdate = true; pGeo.attributes.color.needsUpdate = true;
}
// words that rise over someone and fade
const floats: { el: HTMLElement; at: THREE.Vector3; born: number; life: number }[] = [];
function float(at: THREE.Vector3, text: string, cls: string, life = 1.3) {
  const el = document.createElement("div"); el.className = `float ${cls}`; el.textContent = text; $("floats").appendChild(el);
  floats.push({ el, at: at.clone(), born: clock, life });
}

// ── play ──
let s: S.Session | null = null, seed = "", from: S.Player = S.NEW_PLAYER, log: S.Ev[] = [], pending: S.Ev[] = [], started = Date.now();
let playing = false, chain: Chain | null = null, clock = 0;
const prev = new Map<number, [number, number]>();
const liveKey = () => `roam.live.${mine}`;
const youAt = (a = 1) => { const p = toWorld(s!.px + (s!.x - s!.px) * a, s!.py + (s!.y - s!.py) * a); return new THREE.Vector3(p.x, heightAt(p.x, p.y), p.y); };
const doing: Doing = { moving: false, action: "idle", swingAt: -10, hurtAt: -10, deadAt: 0, heading: 0 };

function tick() {
  const ss = s!;
  prev.clear(); for (const f of ss.foes) prev.set(f.id, [f.x, f.y]);
  const now = pending.splice(0).map(e => ({ ...e, t: ss.tick }) as S.Ev);
  S.step(ss, now); log.push(...now);
  for (const f of ss.fx.splice(0)) effect(f);
  if (ss.saved) { ss.saved = false; saveNow(); }
}
function effect(f: S.Fx) {
  const p = toWorld(f.x, f.y), at = new THREE.Vector3(p.x, heightAt(p.x, p.y) + 1.2, p.y);
  const foeAt = () => { let best: number | null = null, bd = 1e9; for (const o of s!.foes) { const d = (o.x - f.x) ** 2 + (o.y - f.y) ** 2; if (d < bd) { bd = d; best = o.id; } } return best; };
  if (f.kind === "swing") { doing.swingAt = clock; sound.swing(false); }
  else if (f.kind === "hit") { float(at, String(f.n), "hit"); burst(at, 8, ["#ffffff", "#ffd27a"], 2.5, 2); const id = foeAt(); if (id !== null) foes.get(id) && (foes.get(id)!.hurtAt = clock); sound.swing(true); }
  else if (f.kind === "miss") { float(at, "miss", "miss", 0.9); }
  else if (f.kind === "hurt") {
    float(at, `-${f.n}`, "hurt"); doing.hurtAt = clock; sound.hurt();
    // whoever's closest did it
    let best: number | null = null, bd = 1e12; for (const o of s!.foes) { if (o.dead) continue; const d = (o.x - s!.x) ** 2 + (o.y - s!.y) ** 2; if (d < bd) { bd = d; best = o.id; } }
    if (best !== null && foes.get(best)) foes.get(best)!.attackAt = clock;
  }
  else if (f.kind === "kill") { burst(at, 20, ["#ffffff", "#d8d0c0", "#a8a090"], 3.5, 3); if (f.text) float(at, f.text, "loot"); sound.swing(true, true); }
  else if (f.kind === "chop") { doing.swingAt = clock; burst(new THREE.Vector3(at.x, at.y - 0.6, at.z), 7, ["#c9a26b", "#8a6a44", "#e0c08a"], 2.4, 2.2); sound.chop(); }
  else if (f.kind === "fall") {
    if (f.text) { float(youAt().setY(youAt().y + 2), f.text, "fallen", 2.2); return; }
    const w = S.theWorld(), tx = Math.floor(f.x / S.U), ty = Math.floor(f.y / S.U), i = w.treeAt[ty * S.W + tx];
    if (i >= 0) world.fell(i, clock);
    burst(new THREE.Vector3(at.x, at.y + 0.6, at.z), 26, ["#3f8446", "#5aa25a", "#c9a26b", "#2f6b3a"], 4, 2.5);
  }
  else if (f.kind === "log" || f.kind === "herb") { float(at, f.text!, f.kind); sound.loot("common"); if (f.kind === "herb") doing.swingAt = clock; }
  else if (f.kind === "level") { float(at.setY(at.y + 0.6), `${f.text}!`, "level", 2.4); sound.level(); levelRing(); }
  else if (f.kind === "heal") float(at, "Rested", "rest", 1.6);
  hud();
}
// a ring of light when you level up
const lvRing = new THREE.Mesh(new THREE.TorusGeometry(0.6, 0.05, 8, 48).rotateX(Math.PI / 2), new THREE.MeshBasicMaterial({ color: "#9fe7ff", transparent: true, opacity: 0, blending: THREE.AdditiveBlending, depthWrite: false }));
scene.add(lvRing); let lvAt = -10;
const levelRing = () => { lvAt = clock; };

// ── the camera: behind and above you, turned by dragging, closer by pinching or scrolling ──
const cam = { yaw: -0.75, pitch: 0.95, dist: phone ? 11.5 : 11.5, at: new THREE.Vector3(), orbit: 0 };
function placeCamera(dt: number, cinematic: boolean) {
  const target = s ? youAt(alpha) : new THREE.Vector3();
  cam.at.lerp(target.setY(target.y + 0.8), Math.min(1, dt * (cinematic ? 2 : 6)));
  const yaw = cinematic ? cam.yaw + (cam.orbit += dt * 0.07) : cam.yaw, pitch = cinematic ? 0.42 : cam.pitch, dist = cinematic ? 16 : cam.dist;
  camera.position.set(cam.at.x + Math.sin(yaw) * Math.cos(pitch) * dist, cam.at.y + Math.sin(pitch) * dist, cam.at.z + Math.cos(yaw) * Math.cos(pitch) * dist);
  camera.lookAt(cam.at);
}

// ── tapping ──
const ray = new THREE.Raycaster(), ndc = new THREE.Vector2();
function pick(cx: number, cy: number): { id: number | null; tx: number; ty: number } | null {
  if (!s) return null;
  const r = canvas.getBoundingClientRect(); ndc.set(((cx - r.left) / r.width) * 2 - 1, -((cy - r.top) / r.height) * 2 + 1);
  ray.setFromCamera(ndc, camera);
  const hits = ray.intersectObjects([...[...foes.values()].map(f => f.root), ...world.trees, ...world.herbs, world.terrain], true);
  for (const h of hits) {
    let o: THREE.Object3D | null = h.object;
    while (o && !o.userData.foe && o.parent) o = o.parent;
    if (o?.userData.foe !== undefined && !s.foes[o.userData.foe].dead) return { id: S.idOf.foe(o.userData.foe), tx: 0, ty: 0 };
    if (h.object.name === "trees" && h.instanceId !== undefined && s.treeBack[h.instanceId] <= s.tick) return { id: S.idOf.tree(s, h.instanceId), tx: 0, ty: 0 };
    if (h.object.name === "herbs" && h.instanceId !== undefined) return { id: S.idOf.herb(s, h.instanceId), tx: 0, ty: 0 };
    if (h.object.name === "land") {
      const tx = Math.floor(h.point.x + S.W / 2), ty = Math.floor(h.point.z + S.H / 2);
      // a tap on a fire means: go and stand by it
      const camp = S.theWorld().camps.find(c => Math.abs(c.x - tx) <= 1 && Math.abs(c.y - ty) <= 1);
      return camp ? { id: null, tx: camp.x, ty: camp.y + 1 } : { id: null, tx, ty };
    }
  }
  return null;
}
const pointers = new Map<number, { x: number; y: number; x0: number; y0: number; t0: number }>();
let pinch0 = 0, dist0 = 0;
canvas.addEventListener("pointerdown", e => { canvas.setPointerCapture(e.pointerId); pointers.set(e.pointerId, { x: e.clientX, y: e.clientY, x0: e.clientX, y0: e.clientY, t0: performance.now() }); if (pointers.size === 2) { const [a, b] = [...pointers.values()]; pinch0 = Math.hypot(a.x - b.x, a.y - b.y); dist0 = cam.dist; } });
canvas.addEventListener("pointermove", e => {
  const p = pointers.get(e.pointerId);
  if (!p) { if (e.pointerType === "mouse" && playing) hover(e.clientX, e.clientY); return; }
  if (pointers.size === 2) { p.x = e.clientX; p.y = e.clientY; const [a, b] = [...pointers.values()]; cam.dist = Math.max(6, Math.min(24, dist0 * pinch0 / Math.max(20, Math.hypot(a.x - b.x, a.y - b.y)))); return; }
  cam.yaw -= (e.clientX - p.x) * 0.006; cam.pitch = Math.max(0.35, Math.min(1.25, cam.pitch + (e.clientY - p.y) * 0.004));
  p.x = e.clientX; p.y = e.clientY;
});
canvas.addEventListener("pointerup", e => {
  const p = pointers.get(e.pointerId); pointers.delete(e.pointerId);
  if (!p || pointers.size || !playing) return;
  if (Math.hypot(e.clientX - p.x0, e.clientY - p.y0) > 9 || performance.now() - p.t0 > 600) return;
  const a = pick(e.clientX, e.clientY); if (!a) return;
  if (a.id !== null) pending.push({ t: 0, k: "on", id: a.id });
  else if (a.tx >= 0 && a.ty >= 0 && a.tx < S.W && a.ty < S.H) {
    pending.push({ t: 0, k: "to", x: a.tx, y: a.ty });
    const c = tileCentre(a.tx, a.ty); marker.position.set(c.x, heightAt(c.x, c.y) + 0.06, c.y); markerAt = clock;
  }
});
canvas.addEventListener("pointercancel", e => pointers.delete(e.pointerId));
canvas.addEventListener("wheel", e => { cam.dist = Math.max(6, Math.min(24, cam.dist * (1 + e.deltaY * 0.001))); e.preventDefault(); }, { passive: false });
let hovered: number | null = null;
function hover(x: number, y: number) { const a = pick(x, y); hovered = a?.id ?? null; canvas.style.cursor = hovered !== null ? "pointer" : "default"; }

// ── the loading screen: the world behind, slowly turning; a bar; hints while you wait ──
const HINTS = [
  "Fires keep you safe. Nothing follows you into their light.",
  "Rest by a fire to heal.",
  "Big trees give more logs before they fall.",
  "Bears roam the far edges of the island. Come back when you're stronger.",
  "Wolves are quick. If a fight goes badly, run for a fire.",
  "Herbs grow back a while after you pick them.",
  "Fall in a fight and you wake at your last fire, having dropped half of what you carried.",
  "Tap a creature to fight it, a tree to chop it, an herb to pick it.",
  "Drag to look around. Pinch or scroll to come closer.",
  "Saving writes your moves since the last save to a public record that nobody owns.",
  "Anyone can check a save by playing it again. It takes a few thousandths of a second.",
  "No server keeps this world. Close the page and it's still here, the same for everyone.",
  "After each save the creatures and their dice come from a block nobody could know in advance.",
  "The longer you play between saves, the more there is to write down.",
];
let loadingOn = false, hintAt = 0, hintIx = Math.floor(Math.random() * HINTS.length), barT0 = 0, barExpect = 3000;
function status(line: string) { $("status").textContent = line; }
function loading(title: string, line: string, expect = 3000) {
  loadingOn = true; $("loading").hidden = false; $("loading").classList.remove("out");
  $("ltitle").textContent = title; status(line); barT0 = performance.now(); barExpect = expect;
  ($("bar").firstElementChild as HTMLElement).style.width = "0%";
  showHint(); $("hud").classList.add("away");
}
function showHint() { hintAt = performance.now(); hintIx = (hintIx + 1) % HINTS.length; const h = $("hint"); h.classList.remove("in"); setTimeout(() => { h.textContent = HINTS[hintIx]; h.classList.add("in"); }, 350); }
async function done() {
  ($("bar").firstElementChild as HTMLElement).style.width = "100%";
  await new Promise(r => setTimeout(r, 400));
  $("loading").classList.add("out"); $("hud").classList.remove("away");
  await new Promise(r => setTimeout(r, 900));
  $("loading").hidden = true; loadingOn = false;
}

// ── opening: read your saves, check every one, carry on where you left off ──
async function open() {
  loading("Roam", "Finding your way back", 6000);
  for (;;) {
    try {
      chain = await roam.chain((n, of) => status(`Checking your saves: ${n} of ${of}`));
      if (chain.waiting) { status("Your last save is still settling into the network"); await roam.landed(chain.waiting.tag); continue; }
      break;
    } catch (e) { console.error(e); status("Can't reach the network just now. Trying again"); await new Promise(r => setTimeout(r, 8000)); }
  }
  const good = chain.saves.filter(x => x.good).length, mins = Math.round(chain.ticks / S.TPS / 60);
  status(chain.saves.length ? `Checked ${good === 1 ? "your save" : `all ${good} saves`} (${mins < 1 ? "under a minute" : `${mins} minute${mins === 1 ? "" : "s"}`} of play) by playing ${good === 1 ? "it" : "them"} again, in ${chain.checkedMs < 10 ? chain.checkedMs.toFixed(1) : Math.round(chain.checkedMs)} ms` : "A new world");
  from = chain.you; seed = chain.seed;
  const live = get<{ seed: string; evs: S.Ev[]; tick: number; at: number } | null>(liveKey(), null);
  if (live && live.seed === seed) { s = S.replay(from, seed, live.evs, live.tick); log = live.evs; started = live.at; }
  else { s = S.start(from, seed); log = []; started = Date.now(); }
  syncFoes(true);
  await new Promise(r => setTimeout(r, 2200));
  await done();
  playing = true; hud(); showSaves();
}

// ── saving: a loading screen while it's written down and lands ──
async function saveNow() {
  playing = false; pending = [];
  const ss = s!, mins = Math.max(1, Math.round(ss.tick / S.TPS / 60));
  loading("Saving", "Writing down your journey", 150_000);
  try {
    const r = await roam.save(write, ss.you, log, seed, (i, n) => status(n > 1 ? `Writing your save: part ${i} of ${n}` : `Writing your save: ${mins} minute${mins === 1 ? "" : "s"} of play`));
    status("Waiting for the network to take it in. This takes a minute or two");
    put(liveKey(), { seed, evs: log, tick: ss.tick, at: started, saving: r.tag });
    const l = await roam.landed(r.tag);
    from = structuredClone(ss.you); seed = l.seed; log = []; started = Date.now(); put(liveKey(), null);
    status("Saved. The world wakes again");
    s = S.start(from, seed); syncFoes(true);
    chain = await roam.chain().catch(() => chain);
    await new Promise(r => setTimeout(r, 1200));
  } catch (e: any) {
    // nothing was written (out of what it costs, or the network didn't answer): carry on playing
    if (e !== HANDLED) console.error(e);
    status(writerSaid || "That didn't go through. Nothing was spent. Your journey is still here; try again by the fire.");
    await new Promise(r => setTimeout(r, 3500));
  }
  await done(); playing = true; hud(); showSaves();
}

// ── creatures: one model each, kept in step with the sim ──
function syncFoes(reset = false) {
  if (reset) { for (const f of foes.values()) scene.remove(f.root); foes.clear(); }
  for (const f of s!.foes) {
    let m = foes.get(f.id);
    if (!m) { m = Object.assign(creature(f.kind), { deadAt: 0, hurtAt: -10, attackAt: -10, heading: 0 }); m.root.userData.foe = f.id; m.root.traverse(o => { o.userData.foe ??= f.id; }); foes.set(f.id, m); scene.add(m.root); }
    if (f.dead && !m.deadAt) m.deadAt = clock;
    if (!f.dead && m.deadAt) m.deadAt = 0;
  }
}

// ── what's on screen besides the world ──
let lastHud = "";
function hud() {
  if (!s) return;
  const skill = (i: 0 | 1 | 2, icon: string) => {
    const xp = s!.you.xp[i], l = S.levelOf(xp), a = S.xpFor(l), b = S.xpFor(Math.min(99, l + 1));
    return `<div class="skill" title="${S.SKILLS[i]}"><span class="ic">${icon}</span><b>${l}</b><i><u style="width:${l >= 99 ? 100 : Math.floor((xp - a) / (b - a) * 100)}%"></u></i></div>`;
  };
  const SW = `<svg viewBox="0 0 16 16"><path d="M3 13l7-7M10 3l3 3-2 2-3-3zM2 12l2 2" stroke="currentColor" stroke-width="1.6" fill="none" stroke-linecap="round"/></svg>`;
  const AX = `<svg viewBox="0 0 16 16"><path d="M4 14L11 4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/><path d="M9 2c3 0 5 2 5 5l-4-1z" fill="currentColor"/></svg>`;
  const LF = `<svg viewBox="0 0 16 16"><path d="M3 13C3 6 8 3 14 3c0 6-3 11-10 10zM3 13l6-6" stroke="currentColor" stroke-width="1.4" fill="none" stroke-linecap="round"/></svg>`;
  const html = `<div class="hp"><i style="width:${Math.max(0, s.you.hp / S.maxHp(s.you) * 100)}%"></i><span>${s.you.hp} / ${S.maxHp(s.you)}</span></div>
    <div class="skills">${skill(0, SW)}${skill(1, AX)}${skill(2, LF)}</div>
    <div class="pack"><span><b>${s.you.logs}</b> logs</span><span><b>${s.you.herbs}</b> herbs</span><span><b>${s.you.hides}</b> hides</span></div>`;
  if (html !== lastHud) { $("hudbox").innerHTML = html; lastHud = html; }
  const mins = Math.floor((Date.now() - started) / 60000), chars = saveText(s.you, log).length;
  $("unsaved").textContent = log.length ? `Not saved for ${mins < 1 ? "under a minute" : `${mins} min`}` : "";
  $("unsaved").title = `${chars} characters, ${Math.ceil(chars / PER_RECORD)} record${Math.ceil(chars / PER_RECORD) === 1 ? "" : "s"}`;
  $("save").hidden = !playing || S.atCamp(s) < 0 || !log.length;
}
setInterval(hud, 1000);
function showSaves() {
  const list = chain?.saves ?? [];
  $("saves").innerHTML = list.length ? list.slice(-12).reverse().map((sv, i) => `<li><b>Save ${list.length - i}</b> ${sv.records} record${sv.records === 1 ? "" : "s"}, ${sv.chars} characters${sv.good ? "" : " <em>(didn't check out, passed over)</em>"}</li>`).join("") : `<li class="muted">Nothing saved yet. Find a campfire.</li>`;
  $("who").textContent = me.doorway ? "You're playing with your Doorway key." : "You're playing with a key kept in this browser.";
}
$("save").onclick = () => { if (playing && s) pending.push({ t: 0, k: "save" }); };
$("menu").onclick = () => { $("panel").hidden = !$("panel").hidden; };
$("close").onclick = () => { $("panel").hidden = true; };
sound.button($("sound") as HTMLButtonElement);
sound.sea();

// ── the loop: the world at 20 ticks a second, drawn as often as the screen allows ──
let last = performance.now(), acc = 0, kept = 0, alpha = 0;
function frame(now: number) {
  const dt = Math.min(0.1, (now - last) / 1000); last = now; clock += dt;
  if (s && playing) {
    acc += dt * 1000;
    while (acc >= 1000 / S.TPS) { tick(); acc -= 1000 / S.TPS; }
    alpha = acc / (1000 / S.TPS);
    if (now - kept > 2000) { kept = now; put(liveKey(), { seed, evs: log, tick: s.tick, at: started }); }
  }
  if (s) {
    syncFoes();
    // you
    const p = youAt(alpha), moving = s.x !== s.px || s.y !== s.py;
    you.root.position.copy(p);
    doing.moving = moving;
    doing.action = s.task?.kind ?? "idle";
    if (moving) doing.heading = Math.atan2(s.x - s.px, s.y - s.py);
    else if (s.task) {
      const w = S.theWorld(), t = s.task;
      const g = t.kind === "fight" ? toWorld(s.foes[t.id].x, s.foes[t.id].y) : t.kind === "chop" ? tileCentre(w.trees[t.id].x, w.trees[t.id].y) : tileCentre(w.herbs[t.id].x, w.herbs[t.id].y);
      doing.heading = Math.atan2(g.x - p.x, g.y - p.z);
    }
    you.animate(doing, clock, dt);
    // them
    for (const f of s.foes) {
      const m = foes.get(f.id)!, pr = prev.get(f.id) ?? [f.x, f.y];
      const q = toWorld(pr[0] + (f.x - pr[0]) * alpha, pr[1] + (f.y - pr[1]) * alpha);
      const far = Math.abs(q.x - p.x) + Math.abs(q.y - p.z) > 40;
      m.root.visible = !far && (!m.deadAt || clock - m.deadAt < 2.2);
      if (!m.root.visible) continue;
      m.root.position.set(q.x, heightAt(q.x, q.y), q.y);
      const mv = pr[0] !== f.x || pr[1] !== f.y;
      if (mv) m.heading = Math.atan2(f.x - pr[0], f.y - pr[1]);
      else if (Math.abs(q.x - p.x) + Math.abs(q.y - p.z) < 3) m.heading = Math.atan2(p.x - q.x, p.z - q.y);
      m.animate({ moving: mv, action: "idle", swingAt: 0, hurtAt: m.hurtAt, deadAt: m.deadAt, heading: m.heading }, clock, dt, m.attackAt);
    }
    // rings
    const mk = clock - markerAt; (marker.material as THREE.MeshBasicMaterial).opacity = Math.max(0, 0.9 - mk * 1.2); marker.scale.setScalar(1 + mk * 0.6);
    const hv = hovered !== null ? targetPos(hovered) : null;
    (hoverRing.material as THREE.MeshBasicMaterial).opacity = hv ? 0.55 + Math.sin(clock * 5) * 0.15 : 0; if (hv) hoverRing.position.copy(hv);
    const lv = clock - lvAt; lvRing.position.copy(p).setY(p.y + 0.1 + lv * 1.2); lvRing.scale.setScalar(1 + lv * 2); (lvRing.material as THREE.MeshBasicMaterial).opacity = Math.max(0, 0.9 - lv * 0.7);
  }
  stepParticles(dt);
  world.update(clock, s, cam.at);
  placeCamera(dt, loadingOn);
  // the words over people
  const w2 = canvas.clientWidth, h2 = canvas.clientHeight;
  for (let i = floats.length - 1; i >= 0; i--) {
    const f = floats[i], age = (clock - f.born) / f.life;
    if (age > 1) { f.el.remove(); floats.splice(i, 1); continue; }
    const v = f.at.clone().setY(f.at.y + age * 0.9).project(camera);
    f.el.style.transform = `translate(${(v.x * 0.5 + 0.5) * w2}px, ${(-v.y * 0.5 + 0.5) * h2}px) translate(-50%, -50%) scale(${age < 0.15 ? 0.6 + age * 2.7 : 1})`;
    f.el.style.opacity = String(Math.min(1, (1 - age) * 2.5));
  }
  if (loadingOn) {
    const k = (performance.now() - barT0) / barExpect;
    ($("bar").firstElementChild as HTMLElement).style.width = `${Math.min(96, (1 - Math.exp(-k * 1.7)) * 100)}%`;
    if (performance.now() - hintAt > 7000) showHint();
  }
  // size
  const cw = canvas.clientWidth, ch = canvas.clientHeight;
  if (canvas.width !== Math.round(cw * renderer.getPixelRatio()) || canvas.height !== Math.round(ch * renderer.getPixelRatio())) { renderer.setSize(cw, ch, false); camera.aspect = cw / ch; camera.updateProjectionMatrix(); }
  // where you are on screen, for the treetops in front of you to open up
  if (s && !loadingOn) {
    const pr = renderer.getPixelRatio(), v = you.root.position.clone().setY(you.root.position.y + 0.9), vv = v.clone().project(camera);
    seeThrough.at.value.set((vv.x * 0.5 + 0.5) * cw * pr, (vv.y * 0.5 + 0.5) * ch * pr);
    seeThrough.depth.value = -v.applyMatrix4(camera.matrixWorldInverse).z; seeThrough.r.value = Math.min(cw, ch) * pr * 0.16;
  } else seeThrough.r.value = 0;
  renderer.render(scene, camera);
  requestAnimationFrame(frame);
}
function targetPos(id: number): THREE.Vector3 | null {
  const w = S.theWorld();
  if (id < s!.foes.length) { const f = s!.foes[id]; if (f.dead) return null; const q = toWorld(f.x, f.y); return new THREE.Vector3(q.x, heightAt(q.x, q.y) + 0.05, q.y); }
  const t = id - s!.foes.length;
  if (t < w.trees.length) { const c = tileCentre(w.trees[t].x, w.trees[t].y); return new THREE.Vector3(c.x, heightAt(c.x, c.y) + 0.05, c.y); }
  const h = w.herbs[t - w.trees.length]; const c = tileCentre(h.x, h.y); return new THREE.Vector3(c.x, heightAt(c.x, c.y) + 0.05, c.y);
}
requestAnimationFrame(frame);
open();
