// A traveller, stood for their portrait: the same figure the island draws (actors.ts), in what they
// carry and as they've chosen to look, on a page that isn't the island (the hiscores). They turn to
// face you as the page opens, and wave. Drag and they turn round; tap and they wave again.
//
// It's a file of its own, fetched only when someone's page is opened: it brings everything that
// draws a person with it, which a table of names and numbers has no use for.
import * as THREE from "three";
import { person, type Doing } from "./actors";
import { lookOf } from "./look";
import { capeShown } from "./capes";
import { rareShown } from "./goals";

// who's to be drawn: what a save says of them
export type Sitter = { addr: string; gear: number[]; hat: number; xp: number[]; rare: number; look?: number };
const hashOf = (a: string) => { let h = 7; for (const c of a) h = (h * 31 + c.charCodeAt(0)) >>> 0; return h; };
const FRONT = 0.42, AWAY = 2.75, TURN = 1.25;   // facing you (a little to one side), facing away, and the seconds between

export function portrait(canvas: HTMLCanvasElement) {
  const renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true, powerPreference: "low-power" });
  renderer.toneMapping = THREE.ACESFilmicToneMapping; renderer.outputColorSpace = THREE.SRGBColorSpace; renderer.setClearColor(0x000000, 0);
  const scene = new THREE.Scene(), camera = new THREE.PerspectiveCamera(27, 1, 0.5, 30);
  camera.position.set(0, 1.4, 4.7); camera.lookAt(0, 1.04, 0);
  // the island's own daylight (sky.ts), from over your left shoulder, and a little from behind so a dark hat stands off a dark page
  const sun = new THREE.DirectionalLight("#ffd9a8", 2.6), back = new THREE.DirectionalLight("#bcd0ff", 0.9);
  sun.position.set(-2.4, 4.2, 3.4); back.position.set(2.6, 2.4, -3.2);
  scene.add(new THREE.HemisphereLight("#cfe0ff", "#5a4a32", 1.1), sun, back);
  // something to stand on: a soft shadow, and nothing else
  const blot = document.createElement("canvas"); blot.width = blot.height = 64;
  const g = blot.getContext("2d")!, fall = g.createRadialGradient(32, 32, 2, 32, 32, 32);
  fall.addColorStop(0, "rgba(0,0,0,.5)"); fall.addColorStop(1, "rgba(0,0,0,0)"); g.fillStyle = fall; g.fillRect(0, 0, 64, 64);
  const shade = new THREE.Mesh(new THREE.CircleGeometry(0.78, 28), new THREE.MeshBasicMaterial({ map: new THREE.CanvasTexture(blot), transparent: true, depthWrite: false, toneMapped: false }));
  shade.rotation.x = -Math.PI / 2; shade.position.y = 0.004; shade.scale.z = 0.8; scene.add(shade);

  const d: Doing = { moving: false, action: "idle", beat: 0, swings: 0, pickAt: -99, hurtAt: -99, cheerAt: -99, resting: false, heading: AWAY };
  let fig: ReturnType<typeof person> | null = null, whose = "", frame = 0, last = 0, began = 0, turned = false, held = false, fresh = false;
  const clock = () => performance.now() / 1000;
  // (someone who's asked their device for less movement finds them already turned round, and not waving unasked)
  const calm = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
  function fit() {
    const w = canvas.clientWidth, h = canvas.clientHeight; if (!w || !h) return;
    renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 2)); renderer.setSize(w, h, false); camera.aspect = w / h; camera.updateProjectionMatrix();
  }
  function draw() {
    frame = requestAnimationFrame(draw);
    if (!fig || document.hidden) return;
    // (the first picture of someone can take a moment to make: their turn to face you begins once it's there to be seen)
    if (fresh) { fresh = false; fig.animate(d, clock(), 1); renderer.render(scene, camera); began = last = clock(); if (!calm) d.waveAt = began + TURN - 0.05; return; }
    const now = clock(), dt = Math.min(0.05, now - last); last = now;
    // (turning to face you as the page opens, until they've been taken hold of)
    const u = Math.min(1, (now - began) / TURN);
    if (!turned) d.heading = AWAY + (FRONT - AWAY) * u * u * (3 - 2 * u);
    fig.animate(d, now, dt); renderer.render(scene, camera);
  }
  // Stand someone there: a different traveller comes in afresh and turns round to you; the same one
  // in something new (a better coat since their last rest) just has it on
  function show(who: Sitter) {
    if (who.addr !== whose) {
      if (fig) { scene.remove(fig.root); fig.dispose(); }
      fig = person(who.addr); scene.add(fig.root); whose = who.addr;
      turned = calm; fresh = true; d.heading = calm ? FRONT : AWAY; d.waveAt = undefined;
    }
    fig!.wear(who.gear, who.hat, capeShown(who.xp, hashOf(who.addr)), rareShown(who.rare, hashOf(who.addr))); fig!.look(lookOf(who.addr, who.look));
    fit(); if (!frame) { last = clock(); draw(); }
  }
  function stop() { cancelAnimationFrame(frame); frame = 0; }

  // a hold and a drag turns them; a tap and they wave
  let fromX = 0, moved = 0;
  canvas.addEventListener("pointerdown", e => { held = true; fromX = e.clientX; moved = 0; try { canvas.setPointerCapture(e.pointerId); } catch {} });
  canvas.addEventListener("pointermove", e => { if (!held) return; const dx = e.clientX - fromX; fromX = e.clientX; moved += Math.abs(dx); if (moved > 4) { turned = true; d.heading += dx * 0.0125; } });
  const let_go = (e: PointerEvent) => { if (!held) return; held = false; if (moved <= 4 && e.type === "pointerup") d.waveAt = clock(); };
  canvas.addEventListener("pointerup", let_go); canvas.addEventListener("pointercancel", let_go);
  new ResizeObserver(fit).observe(canvas);
  return { show, stop };
}
