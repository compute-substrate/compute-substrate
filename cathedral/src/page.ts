// The Cathedral: one building, raised a stone at a time by whoever turns up. A stone is a record;
// where it goes in the fixed design is the dice's to say (src/rules.ts); anyone replays the records
// to the same building. Nobody runs it, and it never needs running: it stands as far as it's been
// built, for as long as the network does.
//   ?demo=<stones>  a stand-in with that many stones and no network, to look at it part-built
import * as THREE from "three";
import * as R from "./rules";
import { COURSES, TOTAL } from "./plan";

const $ = (id: string) => document.getElementById(id) as HTMLElement;
const esc = (s: string) => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
const ordinal = (n: number) => `${n}${n % 100 >= 11 && n % 100 <= 13 ? "th" : ["th", "st", "nd", "rd"][n % 10] ?? "th"}`;
const say = (html: string) => { $("said").innerHTML = html || "&nbsp;"; };
const demo: string | null = new URLSearchParams(location.search).get("demo") ?? ((globalThis as any).CATHEDRAL_DEMO !== undefined ? String((globalThis as any).CATHEDRAL_DEMO) : null);

// ── the picture ──
const canvas = $("c") as HTMLCanvasElement;
const renderer = new THREE.WebGLRenderer({ canvas, antialias: true });
renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
const scene = new THREE.Scene();
scene.background = new THREE.Color("#b9c8d8"); scene.fog = new THREE.Fog("#b9c8d8", 170, 420);
const cam = new THREE.PerspectiveCamera(34, 1, 1, 900);
scene.add(new THREE.HemisphereLight("#ffffff", "#7a705f", 1.35));
const sun = new THREE.DirectionalLight("#fff0d4", 2.3); sun.position.set(-50, 70, -20); scene.add(sun);
const ground = new THREE.Mesh(new THREE.CircleGeometry(420, 48), new THREE.MeshLambertMaterial({ color: "#8ea57b" })); ground.rotation.x = -Math.PI / 2; scene.add(ground);
const CZ = 26, MAX = TOTAL + 6000;
const box = new THREE.BoxGeometry(0.96, 0.96, 0.96);
const built = new THREE.InstancedMesh(box, new THREE.MeshLambertMaterial(), MAX); built.count = 0; scene.add(built);
// (what isn't built yet, faintly, so the whole of it can be seen from the first stone)
const ghost = new THREE.InstancedMesh(box, new THREE.MeshBasicMaterial({ color: "#ffffff", transparent: true, opacity: 0.045, depthWrite: false }), TOTAL); scene.add(ghost);
const mark = new THREE.Mesh(new THREE.BoxGeometry(1.14, 1.14, 1.14), new THREE.MeshBasicMaterial({ color: "#f0c36a", transparent: true, opacity: 0.9, wireframe: true })); mark.visible = false; scene.add(mark);
const o = new THREE.Object3D(), col = new THREE.Color();
const put = (m: THREE.InstancedMesh, i: number, at: readonly number[]) => { o.position.set(at[0], at[1] + 0.5, at[2] - CZ); o.updateMatrix(); m.setMatrixAt(i, o.matrix); };

let stones: R.Stone[] = [], shown = Infinity, mine = "", names = (a: string) => a;
function draw() {
  const upto = Math.min(shown, stones.length), have = new Set<string>();
  for (let i = 0; i < upto && i < MAX; i++) {
    const s = stones[i], [x, y, z] = s.at; put(built, i, s.at); have.add(s.at.join());
    const h = ((x * 73856093) ^ (y * 19349663) ^ (z * 83492791)) >>> 0;
    if (s.by === mine) col.set("#f0c36a"); else col.setHSL(s.paved ? 0.08 : 0.09, s.paved ? 0.1 : 0.17, (s.paved ? 0.5 : 0.62) + (h % 100) / 100 * 0.15);
    built.setColorAt(i, col);
  }
  built.count = Math.min(upto, MAX); built.instanceMatrix.needsUpdate = true; if (built.instanceColor) built.instanceColor.needsUpdate = true;
  built.computeBoundingSphere();
  let g = 0; for (const c of COURSES) for (const at of c) if (!have.has(at.join())) put(ghost, g++, at);
  ghost.count = g; ghost.instanceMatrix.needsUpdate = true;
}

// looking: drag to turn, pinch or wheel to come closer; it turns slowly by itself when left alone
const view = { yaw: 3.75, pitch: 0.3, dist: 150, at: new THREE.Vector3(0, 15, 0), to: null as THREE.Vector3 | null, idle: 0 };
const ptrs = new Map<number, { x: number; y: number }>(); let pinch = 0, moved = 0;
canvas.addEventListener("pointerdown", e => { canvas.setPointerCapture(e.pointerId); ptrs.set(e.pointerId, { x: e.clientX, y: e.clientY }); moved = 0; view.idle = performance.now(); });
canvas.addEventListener("pointermove", e => {
  const p = ptrs.get(e.pointerId);
  if (!p) return hover(e.clientX, e.clientY);
  const dx = e.clientX - p.x, dy = e.clientY - p.y; p.x = e.clientX; p.y = e.clientY; moved += Math.abs(dx) + Math.abs(dy); view.idle = performance.now();
  if (ptrs.size === 1) { view.yaw -= dx * 0.006; view.pitch = Math.min(1.35, Math.max(0.06, view.pitch + dy * 0.005)); }
  else { const [a, b] = [...ptrs.values()], d = Math.hypot(a.x - b.x, a.y - b.y); if (pinch) view.dist = Math.min(320, Math.max(22, view.dist * pinch / d)); pinch = d; }
});
const lift = (e: PointerEvent) => { ptrs.delete(e.pointerId); pinch = 0; if (moved < 6) hover(e.clientX, e.clientY, true); };
canvas.addEventListener("pointerup", lift); canvas.addEventListener("pointercancel", lift);
canvas.addEventListener("wheel", e => { e.preventDefault(); view.dist = Math.min(320, Math.max(22, view.dist * (1 + Math.sign(e.deltaY) * 0.08))); view.idle = performance.now(); }, { passive: false });
// whose stone is under the pointer
const ray = new THREE.Raycaster(), ndc = new THREE.Vector2();
const ago = (t: number) => { const d = (Date.now() / 1000 - t) / 86400; return d < 1 ? "today" : d < 2 ? "yesterday" : d < 60 ? `${Math.floor(d)} days ago` : d < 730 ? `${Math.floor(d / 30)} months ago` : `${Math.floor(d / 365)} years ago`; };
function hover(x: number, y: number, tap = false) {
  ndc.set(x / innerWidth * 2 - 1, -(y / innerHeight) * 2 + 1); ray.setFromCamera(ndc, cam);
  const hit = ray.intersectObject(built)[0], s = hit?.instanceId !== undefined ? stones[hit.instanceId] : undefined, tip = $("tip");
  if (!s) { tip.hidden = true; return; }
  tip.innerHTML = `${s.by === mine ? "Yours" : esc(names(s.by))}${s.for ? `<small>${esc(s.for)}</small>` : ""}<small>${s.paved ? "in the square" : `${ordinal(s.course + 1)} course`}, ${ago(s.time)}</small>`;
  tip.hidden = false; tip.style.left = `${Math.min(innerWidth - 270, x + 14)}px`; tip.style.top = `${Math.max(8, y - 54)}px`;
  if (tap) setTimeout(() => { tip.hidden = true; }, 3500);
}
function frame(now: number) {
  const w = innerWidth, h = innerHeight;
  if (canvas.width !== Math.floor(w * renderer.getPixelRatio()) || canvas.height !== Math.floor(h * renderer.getPixelRatio())) { renderer.setSize(w, h, false); cam.aspect = w / h; cam.updateProjectionMatrix(); }
  if (now - view.idle > 4000 && !ptrs.size) view.yaw += 0.0009;
  if (view.to) { view.at.lerp(view.to, 0.05); if (view.at.distanceTo(view.to) < 0.05) view.to = null; }
  const narrow = w < h ? 1.45 : 1;
  cam.position.set(view.at.x + Math.sin(view.yaw) * Math.cos(view.pitch) * view.dist * narrow, view.at.y + Math.sin(view.pitch) * view.dist * narrow, view.at.z + Math.cos(view.yaw) * Math.cos(view.pitch) * view.dist * narrow);
  cam.lookAt(view.at);
  if (mark.visible) mark.rotation.y = now / 900;
  renderer.render(scene, cam);
  requestAnimationFrame(frame);
}
function lookAt(s: R.Stone) { mark.position.set(s.at[0], s.at[1] + 0.5, s.at[2] - CZ); mark.visible = true; view.to = new THREE.Vector3(s.at[0] * 0.5, Math.max(8, s.at[1]), (s.at[2] - CZ) * 0.5); view.dist = Math.min(view.dist, 90); view.idle = performance.now() + 9000; }

// ── what it says ──
let nextAt = 0, tip = 0, waiting = false;
function tell() {
  const p = R.progress(stones);
  $("count").textContent = p.done ? `Finished: all ${TOTAL.toLocaleString("en-US")} stones are laid${p.paved ? `, and ${p.paved.toLocaleString("en-US")} more pave the square` : ""}.`
    : stones.length ? `${p.laid.toLocaleString("en-US")} of ${TOTAL.toLocaleString("en-US")} stones laid. They're on the ${ordinal(p.course + 1)} course of ${p.courses}.` : `No stone is laid yet. It will take ${TOTAL.toLocaleString("en-US")}.`;
  ($("bar").firstElementChild as HTMLElement).style.width = `${Math.min(100, p.laid / TOTAL * 100)}%`;
  const slider = $("when") as HTMLInputElement; $("rise").hidden = stones.length < 12; slider.max = String(stones.length); if (shown >= stones.length) slider.value = slider.max;
  const yours = stones.filter(s => s.by === mine);
  ($("go") as HTMLButtonElement).disabled = waiting || !!nextAt || !mine;
  if (waiting) return;
  if (nextAt) { const hrs = Math.max(1, Math.round((nextAt - tip) * 2 / 60)); say(`You've laid today's stone${yours.length > 1 ? `, your ${ordinal(yours.length)}` : ""}. <button type="button" id="find">Show me</button> The next is in about ${hrs} ${hrs === 1 ? "hour" : "hours"}.`); }
  else if (yours.length) say(`You've laid ${yours.length === 1 ? "a stone" : `${yours.length} stones`} here. <button type="button" id="find">Show me</button>`);
  else say(stones.length ? "Lay one, and it's there for good." : "Lay the first, and it's there for good.");
  const find = document.getElementById("find"); if (find && yours.length) find.onclick = () => lookAt(yours[yours.length - 1]);
}
($("when") as HTMLInputElement).oninput = e => { const v = Number((e.target as HTMLInputElement).value); shown = v >= stones.length ? Infinity : v; mark.visible = false; draw(); };

// ── the stand-in: stones nobody laid, to see it part-built ──
if (demo !== null) {
  const n = Math.max(0, Math.min(TOTAL + 400, Number(demo) || 0)), id = (i: number) => "0x" + i.toString(16).padStart(64, "0");
  const who = (i: number) => "0x" + ((i * 7919) % 211 + 1).toString(16).padStart(40, "0");
  const hashOf = async (h: number) => "0x" + (Math.imul(h, 2654435761) >>> 0).toString(16).padStart(64, "c");
  const { friendlyName } = await import("../../kit/src/friendly");
  names = friendlyName; mine = "0x" + "ee".repeat(20);
  let rows: R.Row[] = Array.from({ length: n }, (_, i) => ({ id: id(i + 1), text: i % 9 === 4 ? "s|for Ada" : "s", height: 150000 + i * R.DAY, time: Date.now() / 1000 - (n - i) * 3600, author: who(i) }));
  const again = async () => { stones = await R.build(rows, hashOf); tip = 150000 + Math.max(0, rows.length - 1) * R.DAY + 1; nextAt = R.nextFor(stones, mine, tip); draw(); tell(); };
  await again();
  $("lay").onsubmit = async e => {
    e.preventDefault(); waiting = true; tell(); say("Laying your stone…");
    await new Promise(r => setTimeout(r, 900));
    rows = [...rows, { id: id(rows.length + 1), text: R.write(($("for") as HTMLInputElement).value), height: 150000 + rows.length * R.DAY, time: Date.now() / 1000, author: mine }];
    waiting = false; await again(); const s = stones.filter(x => x.by === mine).pop(); if (s) lookAt(s);
  };
} else {
  // ── the network ──
  const [{ connect, writingKey }, { blockReader }, { readAll }, { nameOf, loadNames }, { makeWriter, welcomeNew, FREE_STARTS }] = await Promise.all([
    import("../../kit/src/index"), import("../../games/blocks"), import("../../games/history"), import("../../games/names"), import("../../games/writing")]);
  const net = connect({ node: new URLSearchParams(location.search).get("node") ?? undefined });
  // the same key as on the island: there and here you're one person
  const me = await writingKey("stillwater-lamplight");
  mine = me.address.toLowerCase(); names = nameOf;
  const LOOK = { bg: "#1c1814", edge: "#4a4034", ink: "#f4efe6", muted: "#cfc6b6", accent: "#f0c36a", accentInk: "#2a1e08", accentEdge: "#b98a2e" };
  const write = makeWriter(net, me, html => say(html), LOOK, FREE_STARTS, () => {}, { kicker: "Before your stone", kept: ["Nothing is lost", "Every stone already laid stays where it is. Only this one is waiting."] });
  welcomeNew(net, me).catch(() => {});
  const block = blockReader(net.node);
  let misses = 0, onItsWay = false;
  async function refresh() {
    try {
      tip = (await net.api.tip()).height; block.setTip(tip);
      const rows = await readAll(net as any, R.TOPIC, tip) as R.Row[];
      const had = stones.length;
      stones = await R.build(rows, async h => (await block(h)).hash);
      nextAt = R.nextFor(stones, mine, tip);
      onItsWay = rows.some(r => r.pending && r.author?.toLowerCase() === mine);
      loadNames(net.node, tip).then(changed => { if (changed) tell(); });
      misses = 0; draw(); tell();
      if (waiting && stones.length > had && stones[stones.length - 1]) { const s = stones.filter(x => x.by === mine).pop(); if (s && s.height > tip - 30) { waiting = false; tell(); lookAt(s); say(`Your stone is laid, in the ${s.paved ? "square" : `${ordinal(s.course + 1)} course`}. It's there for good.`); } }
    } catch { if (++misses > 2 && !waiting) say("Couldn't reach the network just now. It tries again by itself."); }
  }
  $("lay").onsubmit = async e => {
    e.preventDefault(); if (waiting || nextAt) return;
    waiting = true; tell(); say("Laying your stone…");
    try {
      await write(R.TOPIC, R.write(($("for") as HTMLInputElement).value));
      say("Your stone is on its way. It's set in place in a minute or two, and the dice choose where.");
      ($("for") as HTMLInputElement).value = "";
      for (let i = 0; i < 40 && waiting; i++) { await new Promise(r => setTimeout(r, 15000)); await refresh(); }
    } catch (err: any) { waiting = false; tell(); if (!err?.handled) say(esc(String(err?.message ?? err))); return; }
    waiting = false; tell();
  };
  await refresh();
  setInterval(() => { if (!document.hidden) refresh(); }, 60000);
  void onItsWay;
}
requestAnimationFrame(frame);
