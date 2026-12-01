// Roam: an island you play by tapping, saved at campfires. This is the page that puts it together:
// the picture (sky, land, plants, camps, creatures, you), the sound, the camera, your taps, and the
// little there is to read. Your progress is kept on the network; nothing here says how, on purpose.
// What does show is that you're not alone on it: the others by the fires, their last journeys walking
// past, the notes they've pinned up, and where everyone's got to.
import * as THREE from "three";
import { EffectComposer } from "three/addons/postprocessing/EffectComposer.js";
import { RenderPass } from "three/addons/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/addons/postprocessing/UnrealBloomPass.js";
import { OutputPass } from "three/addons/postprocessing/OutputPass.js";
import { connect, writingKey, keyFromPrivate, hexToBytes, live, liveDoors, type Live } from "../../kit/src/index";
import { HERE, EARSHOT, WAVE, tellHere, readHere, tellSaid, tidySaid, readAloud, tellSince, readSince, isLater, mastered, type Stance } from "./here";
import { saveCopy } from "../../games/keepsafe";
import { makeWriter, welcomeNew, HANDLED, FREE_STARTS } from "../../games/writing";
import * as S from "./sim";
import { makeNet, totalLevel, GRACE, type Island } from "./net";
import { firstsOf } from "./chain";
import { G } from "./gfx";
import { makeSky } from "./sky";
import { makeLand, heightAt, toWorld, tileCentre, waterNear, kindAt } from "./land";
import { makeFlora } from "./flora";
import { makeCamps, CAMP_NAMES, layoutOf } from "./camp";
import { makeLife } from "./life";
import { makeFx } from "./fx";
import { makeShips, shipIn, passage } from "./ships";
import { makeSights, sightIn, sightsOf, whaleOf, stagOf, type Kind as SightKind } from "./sights";
import { lookOf, lookToKeep, BUILDS, HAIRS, BEARDS, TONES, SKINS, type Look } from "./look";
import { person, creature, capeOf, type Doing, type Being, type Kind as Creature } from "./actors";
import { mossback } from "./moss";
import { makeOthers } from "./others";
import { masteryOf, capeShown } from "./capes";
import { nextAt, newAt, raresOf, rareShown } from "./goals";
import { nameOf, chose, loadNames } from "../../games/names";
import { tidyNote, NOTE_MAX } from "./log";
import { audio } from "./audio";
import { makeCathedral } from "./cathedral";
import { LODGE, onGround, insideAt } from "./precinct";
import * as R from "../../cathedral/src/rules";
import { TOTAL, FLOOR } from "../../cathedral/src/plan";
import { readAll } from "../../games/history";

const $ = (id: string) => document.getElementById(id) as HTMLElement;
const get = <T,>(k: string, d: T): T => { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch { return d; } };
const put = (k: string, v: any) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch {} };
const wait = (ms: number) => new Promise(r => setTimeout(r, ms));
const param = new URLSearchParams(location.search);
const phone = matchMedia("(max-width: 700px), (pointer: coarse)").matches;
const esc = (t: string) => t.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" } as Record<string, string>)[c]);
// someone's name: the one they chose if they have one, else the two words their key makes
// (a chosen name is written as it was chosen, all small letters: here it gets a capital, like everyone's two words have)
const pretty = (a: string) => chose(a) ? nameOf(a).replace(/^\p{L}/u, c => c.toUpperCase()) : nameOf(a).split("-").map(w => w ? w[0].toUpperCase() + w.slice(1) : w).join(" ");
const ago = (sec: number) => { const d = Math.max(0, Date.now() / 1000 - sec); return d < 90 ? "just now" : d < 3300 ? `${Math.round(d / 60)} minutes ago` : d < 5400 ? "an hour ago" : d < 82800 ? `${Math.round(d / 3600)} hours ago` : d < 129600 ? "yesterday" : `${Math.round(d / 86400)} days ago`; };

// ── the network ──
const net = connect({ node: param.get("node") ?? undefined });
// (the same key as the two earlier games on this site: one traveller, wherever on it they are)
// (was there a key in this browser before this visit? One made just now has nothing saved under it to look for)
let hadKey = true; try { hadKey = !!localStorage.getItem("stillwater-lamplight.key"); } catch {}
const me = await writingKey("stillwater-lamplight"), mine = me.address.toLowerCase(), newKey = !hadKey && (me as any).slot === "stillwater-lamplight.key";
const LOOK = { bg: "#121a20", edge: "#2a3a44", ink: "#eef1ec", muted: "#9aa8ac", accent: "#f3a33c", accentInk: "#1d1208", accentEdge: "#c77c22" };
let writerSaid = "";
// (what the writer has to say on its way isn't put on the screen: saves are written behind the game, and
// the one thing worth stopping anyone for, having nothing left to write with, has a panel of its own)
const write = makeWriter(net, me, () => {}, LOOK, FREE_STARTS, () => {}, {
  kicker: "Your rest is waiting to be written", keptToo: true,
  lead: "Each rest is written down for good, so everyone sees the same island and nobody can take it back. Writing one down costs a little, and you've used what you had.",
  leadNone: "Each rest is written down for good, so everyone sees the same island and nobody can take it back. Writing one down costs a little. Newcomers get a free start, but none are left just now.",
  kept: ["Nothing is lost", "What you've done is kept on this device, and is written by itself as soon as it can be. You can go on playing."],
});
const roam = makeNet(net, mine);
welcomeNew(net, me).catch(() => {});

// ── the picture ──
// how much to draw: phones start a step down, and anything that can't keep up steps down by itself
const Q = { level: param.has("q") ? +param.get("q")! : phone ? 1 : 2, locked: param.has("q"), pr: 1, bloom: true, steps: 0 };
Q.pr = Math.min(devicePixelRatio || 1, Q.level >= 2 ? 2 : Q.level === 1 ? 1.5 : 1); Q.bloom = Q.level >= 1;
const canvas = $("world") as HTMLCanvasElement;
const renderer = new THREE.WebGLRenderer({ canvas, antialias: false, powerPreference: "high-performance" });
renderer.setPixelRatio(Q.pr);
renderer.shadowMap.enabled = true; renderer.shadowMap.type = THREE.PCFShadowMap;
renderer.toneMapping = THREE.ACESFilmicToneMapping; renderer.outputColorSpace = THREE.SRGBColorSpace;
const scene = new THREE.Scene(), camera = new THREE.PerspectiveCamera(40, 1, 0.2, 900);
const sky = makeSky(scene, Q.level >= 2 ? 2048 : 1024), land = makeLand(scene), flora = makeFlora(scene, { grass: Q.level >= 2 ? 85000 : Q.level === 1 ? 38000 : 16000 });
const camps = makeCamps(scene), life = makeLife(scene), fx = makeFx(scene), ships = makeShips(scene), minster = makeCathedral(scene);
// (?ship: the clock the ships sail by is set on to when the next one is part of the way across, for a look)
const shipClock = param.has("ship") ? shipIn(Date.now() / 1000, +(param.get("ship") || 0.5)) : 0;
// (?sight=whale, stag or stars: the clock the island's sights go by is set on to when the next of that kind is part of the way through, for a look)
const sightClock = param.has("sight") ? sightIn(Date.now() / 1000, param.get("sight") as SightKind, +(param.get("at") || 0.3)) : 0;
const sights = makeSights(scene, { mist: fx.bits, glow: fx.sparks, told: {
  blow: near => audio.blow(near), song: near => audio.whale(near), splash: (near, big) => audio.splash(near, big),
} });
const you = person(mine); scene.add(you.root);
// Old Mossback, where he sleeps
const lair = tileCentre(S.MOSS.x, S.MOSS.y), moss = mossback(heightAt, lair.x, lair.y); scene.add(moss.root, moss.ground);
const bobber = new THREE.Mesh(new THREE.SphereGeometry(0.07, 8, 6), new THREE.MeshStandardMaterial({ color: "#e2452f", roughness: 0.5 })); bobber.add(new THREE.Mesh(new THREE.SphereGeometry(0.071, 8, 4, 0, Math.PI * 2, 0, Math.PI / 2), new THREE.MeshStandardMaterial({ color: "#f6f1e7", roughness: 0.5 }))); bobber.visible = false; scene.add(bobber);
const others = makeOthers(scene, { layer: $("names"), name: pretty, tap: (a, echo) => showWho(a, echo) });
// the glow: bright things (fire, the sun on water, the old stones' light) spill a little
const composer = new EffectComposer(renderer, new THREE.WebGLRenderTarget(4, 4, { type: THREE.HalfFloatType, samples: Q.level >= 2 ? 4 : 0 }));
composer.addPass(new RenderPass(scene, camera));
// (One pixel that isn't a number, out of any shader on any card, would be smeared by the glow into a dark
// square half the screen across, for a frame. So what goes into the glow is looked at first, by its bits
// (a test no compiler tidies away), and anything that isn't a number goes in as nothing.)
const bloom = new UnrealBloomPass(new THREE.Vector2(256, 256), 0.5, 0.7, 1.35);
{
  const m = bloom.materialHighPassFilter, take = "vec4 texel = texture2D( tDiffuse, vUv );";
  if (param.has("rawglow")) {}   // (to see what it's like without)
  else if (m.fragmentShader.includes(take)) { m.fragmentShader = m.fragmentShader.replace(take, `${take}
    if ( any( equal( floatBitsToUint( texel.rgb ) & uvec3( 0x7F800000u ), uvec3( 0x7F800000u ) ) ) ) texel = vec4( 0.0 );
    texel.rgb = clamp( texel.rgb, vec3( 0.0 ), vec3( 64.0 ) );`); m.needsUpdate = true; }
  else console.warn("the glow's first step has changed: it isn't being checked for pixels that aren't numbers");
}
composer.addPass(bloom);
composer.addPass(new OutputPass());

// ── winter: from the 20th of December to the 1st of January (by the blocks' own clock) snow lies on
// the island and falls on it. (?winter shows it out of season, for a look) ──
const FLAKES = Q.level >= 2 ? 1400 : Q.level === 1 ? 800 : 400, flakeP = new Float32Array(FLAKES * 3), flakeG = new THREE.BufferGeometry();
for (let i = 0; i < FLAKES * 3; i++) flakeP[i] = Math.random();
flakeG.setAttribute("position", new THREE.BufferAttribute(new Float32Array(FLAKES * 3), 3));
const flakes = new THREE.Points(flakeG, new THREE.PointsMaterial({ color: "#ffffff", size: 0.11, transparent: true, opacity: 0.9, depthWrite: false })); flakes.frustumCulled = false; flakes.visible = false; scene.add(flakes);
function snowfall(t: number, focus: THREE.Vector3) {
  const deep = param.has("winter") || (s?.winter ?? 0) > 0; G.snow.value += ((deep ? 1 : 0) - G.snow.value) * 0.03; flakes.visible = G.snow.value > 0.05;
  if (!flakes.visible) return;
  const a = flakeG.attributes.position as THREE.BufferAttribute;
  for (let i = 0; i < FLAKES; i++) { const x = flakeP[i * 3], y = flakeP[i * 3 + 1], z = flakeP[i * 3 + 2], fall = ((y + t * (0.05 + x * 0.03)) % 1); a.setXYZ(i, focus.x + (x - 0.5) * 46 + Math.sin(t * 0.6 + i) * 0.5, focus.y + 15 - fall * 19, focus.z + (z - 0.5) * 46 + Math.cos(t * 0.5 + i * 1.7) * 0.5); }
  a.needsUpdate = true;
}

// ── words and pictures that rise over someone and fade ──
const IC = {
  eye: `<svg viewBox="0 0 20 20"><path d="M1.5 10C3.600 6 6.600 4 10 4s6.400 2 8.500 6c-2.100 4-5.100 6-8.500 6s-6.400-2-8.500-6z" fill="none" stroke="currentColor" stroke-width="1.600"/><circle cx="10" cy="10" r="2.600" fill="currentColor"/></svg>`,
  log: `<svg viewBox="0 0 20 20"><rect x="2" y="6" width="14" height="8" rx="4" fill="#9a6b3c"/><ellipse cx="16" cy="10" rx="2.6" ry="4" fill="#e2bf86"/><ellipse cx="16" cy="10" rx="1.1" ry="1.8" fill="#b98a52"/></svg>`,
  herb: `<svg viewBox="0 0 20 20"><path d="M10 18V9" stroke="#5aa552" stroke-width="2" stroke-linecap="round"/><path d="M10 12C5 12 3 9 3 6c4 0 7 2 7 6zM10 10c0-4 3-6 7-6 0 3-2 6-7 6z" fill="#6fbf5f"/><circle cx="10" cy="5" r="2.4" fill="#c79bff"/></svg>`,
  hide: `<svg viewBox="0 0 20 20"><path d="M5 3l2 2h6l2-2 2 3-2 3 1 6-3 2-3-1-3 1-3-2 1-6-2-3z" fill="#b98f62"/></svg>`,
  pen: `<svg viewBox="0 0 20 20"><path d="M3 17l1-4.2L13.8 3l3.2 3.2L7.2 16z" fill="currentColor"/></svg>`,
  pick: `<svg viewBox="0 0 20 20"><path d="M5 17L12 7" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><path d="M5.5 5.6c4-2.7 8.6-2.1 11.2 1.4-3.1-1-6.6-.6-9.6 1.2z" fill="currentColor"/></svg>`,
  ore: `<svg viewBox="0 0 20 20"><path d="M3 13l3-7 5-2 5 3 1 6-4 4H6z" fill="#7b756f"/><path d="M8 8l2.2 1.8-1.6 2.6L7 11zM12.6 9.4l2 1.1-1 2.4z" fill="#ffb24a"/></svg>`,
  tonic: `<svg viewBox="0 0 20 20"><path d="M8 2h4v1.5h-.7v3.2l3.6 6.3A2.8 2.8 0 0 1 12.5 17h-5a2.8 2.8 0 0 1-2.4-4l3.6-6.3V3.5H8z" fill="#d6ecdf"/><path d="M6.7 12.2h6.6l1 1.8a1.7 1.7 0 0 1-1.5 2.5H7.2A1.7 1.7 0 0 1 5.7 14z" fill="#4fbf78"/></svg>`,
  shield: `<svg viewBox="0 0 20 20"><path d="M10 2l6 2v5c0 4-2.6 7-6 9-3.4-2-6-5-6-9V4z" fill="currentColor"/></svg>`,
  rod: `<svg viewBox="0 0 20 20"><path d="M3 17L15 3" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><path d="M15 3c2 2.500 2 5 .5 8" fill="none" stroke="currentColor" stroke-width="1.1" stroke-linecap="round"/><circle cx="15.5" cy="12.6" r="1.7" fill="currentColor"/></svg>`,
  pot: `<svg viewBox="0 0 20 20"><path d="M3.500 9h13v3.500a5 5 0 0 1-5 5h-3a5 5 0 0 1-5-5z" fill="currentColor"/><path d="M2 9h16" stroke="currentColor" stroke-width="1.800" stroke-linecap="round"/><path d="M7.500 6.500c-.8-1.200.8-1.800 0-3.200M11.500 6.500c-.8-1.200.8-1.800 0-3.200" fill="none" stroke="currentColor" stroke-width="1.200" stroke-linecap="round" opacity=".7"/></svg>`,
  fish: `<svg viewBox="0 0 20 20"><path d="M2 10c2.500-3.800 7-5 11-2.200L17.500 5v10L13 12.200C9 15 4.500 13.800 2 10z" fill="#8fb7cf"/><circle cx="6" cy="9.300" r="1" fill="#16242c"/></svg>`,
  meal: `<svg viewBox="0 0 20 20"><ellipse cx="10" cy="13" rx="8" ry="3.600" fill="#e9dcc0"/><path d="M4.500 11.500c2-2.800 6-3.600 9-1.600l2.500-1.700v5l-2.500-1.400c-3 2-7 1.400-9-.3z" fill="#d98a4a"/></svg>`,
  flame: `<svg viewBox="0 0 20 20"><path d="M10 2c.5 3-3.5 4.5-3.5 8.5 0 1.200.4 2.200 1 3-.2-1.600.5-2.800 1.500-3.500.2 1.500 1.500 2 1.500 3.800 0 .8-.3 1.500-.8 2 2.600-.5 4.300-2.600 4.300-5.300C14 6.500 11 5 10 2z" fill="#ffab3d"/></svg>`,
  sword: `<svg viewBox="0 0 20 20"><path d="M15.5 2.5l2 2-8 8-2.2.2.2-2.2z" fill="currentColor"/><path d="M5 11l4 4M4.5 15.5l-2 2" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>`,
  axe: `<svg viewBox="0 0 20 20"><path d="M5 17L13 6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><path d="M10.5 3c4-.6 7 2 7 5.6l-5.2-1.2z" fill="currentColor"/></svg>`,
  leaf: `<svg viewBox="0 0 20 20"><path d="M4 16C4 8 9.5 4 16.5 4c0 7-3.6 12.6-12.5 12z" fill="currentColor"/><path d="M4 16l7-7" stroke="#0008" stroke-width="1.2" stroke-linecap="round"/></svg>`,
};
const floats: { el: HTMLElement; at: THREE.Vector3; born: number; life: number }[] = [];
function float(at: THREE.Vector3, html: string, cls: string, life = 1.25) {
  const el = document.createElement("div"); el.className = `float ${cls}`; el.innerHTML = html; $("floats").appendChild(el);
  floats.push({ el, at: at.clone(), born: clock, life });
}
// the flowers that come up when a skill levels, a colour for each: poppy red for fighting, blossom for the
// woods, a steel blue, violet, the sea's blue, and the orange of a cooking fire
const FLOWERS = ["#d83a3a", "#e4f4cc", "#8fb0e0", "#b57be0", "#4fb4e0", "#ff9a4a"];
// things that happen a moment later (a tree hitting the ground)
const later: { at: number; run: () => void }[] = [];

// ── play ──
// (a stretch of play: where it began, the save it follows, and the block its dice came from)
let s: S.Session | null = null, seed = "", seedBlock = 0, winter = 0, rules = S.RULES, before = "", from: S.Player = S.NEW_PLAYER, log: S.Ev[] = [], pending: S.Ev[] = [], started = Date.now();
let playing = false, saving = false, clock = 0, alpha = 0;
// struck down: for a few seconds the world holds still, and you're drawn where it happened (the rules have already put you by your fire)
let dead: { at: number; where: THREE.Vector3; cut: boolean } | null = null, had = [0, 0, 0, 0];
// a first journey (nothing saved yet) can only be so long: see GRACE in chain.ts. Said twice as it nears; past it, it can't be kept
let firstJourney = false, warned = 0;
const FIRST = (GRACE - 1800) * S.TPS;
const prev = new Map<number, [number, number]>();
const liveKey = () => `roam.live3.${mine}`;
const at3 = (sx: number, sy: number, up = 0) => { const p = toWorld(sx, sy); return new THREE.Vector3(p.x, heightAt(p.x, p.y) + up, p.y); };
const youAt = (a = 1) => at3(s!.px + (s!.x - s!.px) * a, s!.py + (s!.y - s!.py) * a);
const doing: Doing = { moving: false, action: "idle", beat: 1, swings: 0, pickAt: -10, hurtAt: -10, cheerAt: -10, resting: false, heading: 0 };
type Foe = ReturnType<typeof creature> & { deadAt: number; hurtAt: number; attackAt: number; heading: number };
const foes = new Map<number, Foe>();
let hurtFlash = 0;

function tick() {
  const ss = s!;
  prev.clear(); for (const f of ss.foes) prev.set(f.id, [f.x, f.y]);
  const now = pending.splice(0).map(e => ({ ...e, t: ss.tick }) as S.Ev);
  had = S.STUFF.map(k => ss.you[k]);
  S.step(ss, now); log.push(...now);
  for (const f of ss.fx.splice(0)) effect(f);
  if (ss.saved) { ss.saved = false; saveNow(); }
  if (firstJourney && warned < 2 && ss.tick > FIRST - [30, 5][warned] * 60 * S.TPS) { warned++; heard.push([warned === 1 ? "You've been out a long while. Rest at a fire soon to keep it." : "Rest at a fire now, or this journey can't be kept.", null]); }
}
function effect(f: S.Fx) {
  const ss = s!, w = S.theWorld(), foe = f.id !== undefined ? ss.foes[f.id] : null, model = f.id !== undefined ? foes.get(f.id) : undefined;
  const mid = (up: number) => at3(f.x, f.y, up);
  if (f.kind === "swing") { doing.swings++; fx.slash(youAt(), doing.heading, doing.swings % 2 ? 1 : -1, clock); audio.swing(); }
  else if (f.kind === "hit") {
    const at = foe?.kind === "troll" ? mossHit() : mid((model?.tall ?? 1) * 0.55);
    if (foe?.kind === "troll") moss.hurt(clock);
    float(at.clone().setY(at.y + 0.5), String(f.n), (f.n ?? 0) >= 4 ? "hit big" : "hit"); fx.impact(at, clock); fx.sparks(at, { n: 9, colors: ["#fff6da", "#ffd27a"], speed: 3, up: 2.2, size: 0.13, life: 0.4, glow: 2.4 });
    if (model) model.hurtAt = clock; audio.hit(); fx.shake(0.14);
  }
  else if (f.kind === "miss") float(mid(1.3), "miss", "miss", 0.8);
  else if (f.kind === "hurt" || f.kind === "dodge") {
    if (model) model.attackAt = clock;
    if (foe && foe.kind !== "troll") audio.foe(foe.kind, "attack");
    if (f.kind === "hurt") { float(youAt().setY(youAt().y + 1.9), `-${f.n}`, "hurt"); doing.hurtAt = clock; hurtFlash = 1; fx.shake(0.22 + (f.n ?? 1) * 0.04); fx.bits(youAt().setY(youAt().y + 1), { n: 6, colors: ["#d8402c", "#ff8a6a"], speed: 2, up: 2, size: 0.08, life: 0.5 }); audio.hurt(); }
    else audio.dodge();
  }
  else if (f.kind === "kill") {
    const at = mid(0.5), c = foe?.kind === "slime" ? ["#7fe06a", "#c8f5b8", "#3f9a4a"] : foe?.kind === "bear" ? ["#8b6645", "#d8c6b0", "#ffffff"] : ["#a8adb6", "#e6e8ec", "#ffffff"];
    fx.bits(at, { n: 26, colors: c, speed: 3.2, up: 3.4, size: 0.13, life: 0.9, spread: 0.5 }); fx.sparks(at, { n: 14, colors: ["#ffffff", "#ffe9a8"], speed: 2, up: 3, size: 0.12, life: 0.7, glow: 2 }); fx.ring(at3(f.x, f.y), clock, "#ffe9a8", 0.3, 1.8, 0.5);
    if (f.text) float(at.clone().setY(at.y + 0.9), `${IC.hide}<b>+${f.text.replace(/\D/g, "")}</b>`, "gain", 1.5);
    if (foe) audio.foe(foe.kind, "die"); audio.kill(); fx.shake(0.2); bump("hides");
  }
  else if (f.kind === "chop") {
    const i = w.treeAt[Math.floor(f.y / S.U) * S.W + Math.floor(f.x / S.U)], t = mid(0.75), p = youAt().setY(t.y);
    if (i >= 0) flora.shake(i, clock);
    fx.bits(t.clone().lerp(p, 0.3), { n: 8, colors: ["#d8b47c", "#9a6f44", "#efd3a0"], speed: 2.6, up: 2.4, size: 0.085, life: 0.6 });
    if (i >= 0) fx.bits(flora.crown(i), { n: 4, colors: ["#5aa25a", "#3f8446", "#c9a24a"], speed: 0.9, up: 0.3, size: 0.11, life: 1.6, gravity: 1.6, spread: 1 });
    audio.chop(); fx.shake(0.06);
  }
  else if (f.kind === "fall" && !f.text) {
    const i = w.treeAt[Math.floor(f.y / S.U) * S.W + Math.floor(f.x / S.U)], t = mid(0), p = youAt(), away = Math.atan2(t.x - p.x, t.z - p.z);
    if (i >= 0) flora.fell(i, clock, away);
    audio.treeFall();
    later.push({ at: clock + 0.95, run: () => { const land2 = new THREE.Vector3(t.x + Math.sin(away) * 1.4, t.y + 0.2, t.z + Math.cos(away) * 1.4); fx.bits(land2, { n: 30, colors: ["#5aa25a", "#3f8446", "#c9a24a", "#8a6a44"], speed: 3, up: 2.6, size: 0.12, life: 1.1, spread: 1.4 }); fx.bits(land2, { n: 14, colors: ["#cfc3a8", "#b5a88c"], speed: 1.6, up: 0.8, size: 0.22, life: 0.9, gravity: 0.6, spread: 1.6 }); fx.shake(0.4); } });
  }
  else if (f.kind === "fall") fallen(f);
  else if (f.kind === "log") { float(youAt().setY(youAt().y + 1.9), `${IC.log}<b>+1</b>`, "gain", 1.4); audio.log(); bump("logs"); }
  else if (f.kind === "herb") { doing.pickAt = clock; float(youAt().setY(youAt().y + 1.9), `${IC.herb}<b>+${f.n ?? 1}</b>${f.text ? `<small class="what">${f.text}</small>` : ""}`, "gain", 1.4); fx.sparks(youAt().setY(youAt().y + 0.4), { n: 12, colors: ["#d7b2ff", "#ffffff"], speed: 1.2, up: 2.4, size: 0.11, life: 0.8, gravity: 2, glow: 2.2 }); audio.pick(); bump("herbs"); }
  else if (f.kind === "mine") { const at = mid(0.55); fx.sparks(at, { n: 7, colors: ["#ffd9a0", "#ffffff", "#ff9a3c"], speed: 2.6, up: 2.2, size: 0.1, life: 0.35, glow: 2.6 }); fx.bits(at, { n: 5, colors: ["#6f6a66", "#8d8880", "#4f4a47"], speed: 2, up: 2, size: 0.08, life: 0.6 }); audio.mine(); fx.shake(0.07); }
  else if (f.kind === "ore") { float(youAt().setY(youAt().y + 1.9), `${IC.ore}<b>+1</b>${ss.rules >= 3 ? `<small class="what">${S.FINDS.ore[f.n ?? 0][2]}</small>` : ""}`, "gain", 1.4); audio.ore(); bump("ore"); }
  // an old tree or a rich vein that wants more skill than you have: it says so, and nothing else happens
  else if (f.kind === "needs") { float(youAt().setY(youAt().y + 1.9), `<span class="needs">Needs ${f.text} ${f.n}</span>`, "gain", 2.4); audio.dodge(); }
  // something rare: a moment made of it
  else if (f.kind === "rare") { doing.cheerAt = clock; fx.found(youAt(), clock); toast(S.RARES[f.n ?? 0].name, "Found"); audio.level(); audio.made(); }
  else if (f.kind === "spent") { fx.bits(mid(0.4), { n: 18, colors: ["#6f6a66", "#8d8880", "#4f4a47"], speed: 2.2, up: 1.6, size: 0.13, life: 0.9, spread: 0.6 }); audio.spent(); }
  else if (f.kind === "made") {
    const at = youAt().setY(youAt().y + 1);
    fx.sparks(at, { n: 16, colors: ["#ffe9a8", "#ffffff", "#ffb85a"], speed: 1.6, up: 2.6, size: 0.12, life: 0.9, gravity: 1.5, glow: 2.4 });
    if (f.n === 3) { float(youAt().setY(youAt().y + 1.9), `${IC.tonic}<b>+1</b>`, "gain", 1.4); audio.brewed(); bump("tonics"); }
    else { doing.cheerAt = clock; toast(S.GEAR[f.n ?? 0].steps[ss.you.gear[f.n ?? 0]], "Made"); audio.made(); }
    drawCamp();
  }
  else if (f.kind === "gave") {
    const c = S.atCamp(ss), fire = c >= 0 ? camps.at[c].clone().setY(camps.at[c].y + 0.5) : youAt();
    float(fire.clone().setY(fire.y + 1.2), `${IC.flame}<b>+${f.n}</b>`, "gain", 1.6);
    fx.sparks(fire, { n: 22, colors: ["#ffb35a", "#ffe9a8", "#ff7a2e"], speed: 1.4, up: 3.4, size: 0.12, life: 1.2, gravity: 0.6, glow: 2.6 });
    audio.gave(); syncCamps(); drawCamp();
  }
  else if (f.kind === "drink") { float(youAt().setY(youAt().y + 1.9), `${IC.tonic}`, "gain", 1.2); fx.sparks(youAt().setY(youAt().y + 0.8), { n: 14, colors: ["#8ff0b0", "#ffffff"], speed: 1, up: 2.2, size: 0.11, life: 0.9, gravity: 1, glow: 2 }); audio.drink(); bump("tonics"); }
  else if (f.kind === "cast") { audio.cast(); }
  else if (f.kind === "hat") { doing.cheerAt = clock; fx.found(youAt(), clock); toast(`Winter hat of ${f.n}`, "Fished up"); audio.level(); }
  else if (f.kind === "fish") { const at = mid(0); at.y = 0.08; fx.bits(at, { n: 12, colors: ["#dff3ff", "#ffffff", "#9fd2ea"], speed: 1.8, up: 3, size: 0.09, life: 0.7, spread: 0.3 }); float(youAt().setY(youAt().y + 1.9), `${IC.fish}<b>+1</b>${ss.rules >= 3 ? `<small class="what">${S.FINDS.fish[f.n ?? 0][2]}</small>` : ""}`, "gain", 1.4); audio.fish(); bump("fish"); }
  else if (f.kind === "cooked") { const burnt = +(f.text ?? 0); float(youAt().setY(youAt().y + 1.9), `${IC.meal}<b>+${f.n}</b>${burnt ? `<small>${burnt} burnt</small>` : ""}`, "gain", 2); fx.sparks(youAt().setY(youAt().y + 0.8), { n: 12, colors: ["#ffb85a", "#ffe9a8"], speed: 1, up: 2.2, size: 0.1, life: 0.9, gravity: 1, glow: 2 }); audio.cooked(); bump("meals"); drawCamp(); }
  else if (f.kind === "eat") { float(youAt().setY(youAt().y + 1.9), `${IC.meal}`, "gain", 1.2); audio.eat(); bump("meals"); }
  else if (f.kind === "level") { const skill = S.SKILLS.indexOf((f.text ?? "").replace(/ \d+$/, "") as any), got = ss.rules >= 3 ? newAt(skill, f.n ?? 0) : []; doing.cheerAt = clock; fx.levelUp(youAt(), clock, FLOWERS[skill], (f.n ?? 0) % 10 === 0 || f.n === 99); toast(f.text ?? "", "", got.length ? `Now: ${got.join(", ")}` : ""); audio.level(); }
  // Old Mossback: a swat, his fists going up, his fists coming down, losing interest, and sitting back down
  else if (f.kind === "swat") { moss.swat(clock); audio.moss("swat"); }
  else if (f.kind === "wind") { moss.wind(clock, S.MOSS.wind / S.TPS); audio.moss("wind"); }
  else if (f.kind === "slam") {
    moss.slam(clock); audio.moss("slam"); fx.shake(f.n ? 0.75 : 0.5);
    // (dust where they land, a moment after they start down, and a ring of it rolling out to how far they reach)
    later.push({ at: clock + 0.1, run: () => { const g = at3(f.x, f.y), R = S.MOSS.slam / S.U; fx.ring(g, clock, "#f1e6cc", 0.8, R * 2.05, 0.6, 1.1); for (let i = 0; i < 10; i++) { const a = i / 10 * Math.PI * 2 + 0.3, q = new THREE.Vector3(g.x + Math.sin(a) * 2.1, 0, g.z + Math.cos(a) * 2.1); q.y = heightAt(q.x, q.z) + 0.15; fx.bits(q, { n: 7, colors: ["#cfc3a8", "#b5a88c", "#8a7a55", "#9db86a"], speed: 2.6, up: 2.2, size: 0.2, life: 0.9, gravity: 1.2, spread: 0.9 }); } } });
  }
  else if (f.kind === "shrug") { moss.shrug(clock); audio.moss("shrug"); }
  else if (f.kind === "bested") {
    const got = f.n ?? -1; put("roam.moss.met", 1);
    // (he takes a couple of seconds over sitting down: what you carry away is said once he has)
    later.push({ at: clock + 2.3, run: () => { doing.cheerAt = clock; if (got >= 0) { fx.found(youAt(), clock); toast(S.RARES[got].name, "Earned"); audio.level(); audio.made(); } else toast("Old Mossback", "Back to sleep", times(s?.you.mossN ?? 0)); } });
  }
  else if (f.kind === "heal") { fx.sparks(youAt().setY(youAt().y + 0.6), { n: 10, colors: ["#b6f0a8", "#ffffff"], speed: 0.8, up: 2, size: 0.1, life: 0.9, gravity: 1, glow: 1.8 }); audio.rested(); }
  hud();
}
// dying: you go down where you stood, the colour drains, and it says so; then you wake at your fire
function fallen(f?: S.Fx) {
  const ss = s!, lost = S.STUFF.map((k, i) => had[i] - ss.you[k]);
  $("lost").innerHTML = f ? S.STUFF.map((k, i) => lost[i] > 0 ? `<span>${BAG_ICON[k]}&minus;${lost[i]}</span>` : "").join("") : "";
  dead = { at: clock, where: f ? at3(f.x, f.y) : youAt(), cut: false }; doing.downAt = clock; doing.upAt = undefined; pending = [];
  audio.fell(); $("fallen").classList.remove("cut"); $("fallen").classList.add("on"); canvas.classList.add("grey");
}
// (called every frame while you're down) a few seconds where it happened; then dark for a moment, and you wake by your fire
function dying() {
  const t = clock - dead!.at;
  if (t > 3 && !dead!.cut) { dead!.cut = true; $("fallen").classList.add("cut"); }
  if (t > 3.6) { dead = null; doing.downAt = undefined; doing.upAt = clock; cam.at.copy(youAt()).setY(youAt().y + 0.8); $("fallen").classList.remove("on", "cut"); canvas.classList.remove("grey"); audio.woke(); hud(); }
}

// ── the camera: above and behind you, turned by dragging, closer by pinching or scrolling. While a
// loading screen is up it drifts wide round where you are, and swoops back in when it's done ──
const camp0 = S.theWorld().camps[0], c0 = tileCentre(camp0.x, camp0.y);
const cam = { yaw: -0.75, pitch: 0.95, dist: 11.5, at: new THREE.Vector3(c0.x, heightAt(c0.x, c0.y) + 0.8, c0.y), wide: 1, wideTo: 1, orbit: -0.75, lift: 0, dress: 0 };
const camTo = new THREE.Vector3(), camAt = new THREE.Vector3();
const smooth = (x: number) => x * x * (3 - 2 * x);
let spy: number | null = null, gaze: THREE.Vector3 | null = null;   // (?debug) a creature, or a place, for the camera to watch instead of you
function placeCamera(dt: number) {
  if (s) { const target = gaze ? gaze.clone() : spy !== null ? at3(s.foes[spy].x, s.foes[spy].y) : dead ? dead.where.clone() : youAt(alpha); cam.at.lerp(target.setY(target.y + 0.8), Math.min(1, dt * 7)); }
  cam.wide += Math.sign(cam.wideTo - cam.wide) * Math.min(Math.abs(cam.wideTo - cam.wide), dt / (cam.wideTo ? 1.6 : 2.6));
  if (cam.wide > 0) cam.orbit += dt * 0.055;
  // (struck down, the camera comes slowly closer)
  const k = smooth(cam.wide), yaw = cam.yaw + (cam.orbit - cam.yaw) * k, dist = (cam.dist + (21 - cam.dist) * k) * (dead ? 1 - 0.24 * smooth(Math.min(1, (clock - dead.at) / 2.8)) : 1);
  // never inside a hill: if the ground stands between the camera and you, look from higher up
  let pitch = cam.pitch + (0.3 - cam.pitch) * k;
  for (let n = 0; n < 12; n++, pitch += 0.07) {
    let clear = true;
    for (let i = 1; i <= 6 && clear; i++) { const f = i / 6, d = dist * f; if (heightAt(cam.at.x + Math.sin(yaw) * Math.cos(pitch) * d, cam.at.z + Math.cos(yaw) * Math.cos(pitch) * d) + 0.6 > cam.at.y + Math.sin(pitch) * d + k * 1.5 * f) clear = false; }
    if (clear || pitch > 1.4) break;
  }
  cam.lift += (pitch - (cam.pitch + (0.3 - cam.pitch) * k) - cam.lift) * Math.min(1, dt * 5);
  pitch = cam.pitch + (0.3 - cam.pitch) * k + cam.lift;
  camera.position.set(cam.at.x + Math.sin(yaw) * Math.cos(pitch) * dist, cam.at.y + Math.sin(pitch) * dist + k * 1.5, cam.at.z + Math.cos(yaw) * Math.cos(pitch) * dist).add(fx.offset);
  camAt.set(cam.at.x, cam.at.y + k * 2.2, cam.at.z);
  // Choosing how you look: the camera comes round to your face and in close, and the picture is slid over
  // so that you stand in the part of the screen the choices leave free (above them, or beside them on a
  // screen that's wide and short). Dragging still turns it, to see yourself from the back.
  cam.dress += ((dressing ? 1 : 0) - cam.dress) * Math.min(1, dt * 4.5);
  if (cam.dress > 0.003 && s) {
    const d = smooth(Math.min(1, cam.dress)), p = youAt(alpha), W = innerWidth, H = innerHeight, r = $("looks").firstElementChild!.getBoundingClientRect(), below = r.left < W * 0.35;
    const freeH = below ? Math.max(120, r.top) : H, cx = below ? W / 2 : r.left / 2, cy = below ? freeH / 2 : H / 2, far = Math.max(4.4, Math.min(11, 2.05 / (0.728 * 0.84 * freeH / H)));
    camTo.set(p.x + Math.sin(cam.yaw) * Math.cos(0.13) * far, p.y + 0.95 + Math.sin(0.13) * far, p.z + Math.cos(cam.yaw) * Math.cos(0.13) * far);
    camera.position.lerp(camTo, d); camAt.lerp(camTo.set(p.x, p.y + 0.95, p.z), d);
    camera.setViewOffset(W, H, (W / 2 - cx) * d, (H / 2 - cy) * d, W, H);
  } else if (camera.view) camera.clearViewOffset();
  camera.lookAt(camAt);
}
const goWide = () => { cam.orbit = cam.yaw; cam.wideTo = 1; };
const comeIn = () => { cam.yaw = cam.orbit + 0.8; cam.wideTo = 0; };

// ── tapping ──
const ray = new THREE.Raycaster(), ndc = new THREE.Vector2();
// (`rock`: one of the cathedral's stones, by its place in the order they were laid. `lodge`: the masons' lodge. `footing`: a wall's footing, nothing on it yet)
type Thing = { id: number | null; tx: number; ty: number; who?: string; echo?: boolean; live?: boolean; board?: number; sign?: number; stone?: number; sight?: string; moss?: boolean; rock?: number; lodge?: boolean; footing?: boolean };
// Everything under the pointer, nearest first: whatever a line from the eye through that spot passes
// through, down to the ground. A creature within a finger's width of the spot comes before anything
// else, so one standing among the trees can always be got at (`reach`: how near, on the screen).
function pickAll(cx: number, cy: number, reach = 22): Thing[] {
  if (!s) return [];
  const r = canvas.getBoundingClientRect(); ndc.set(((cx - r.left) / r.width) * 2 - 1, -((cy - r.top) / r.height) * 2 + 1);
  ray.setFromCamera(ndc, camera);
  const out: Thing[] = [], seen = new Set<string>(), add = (t: Thing) => { const k = `${t.id}|${t.who ?? ""}|${t.board ?? ""}|${t.sign ?? ""}|${t.stone ?? ""}|${t.sight ?? ""}|${t.moss ? "m" : ""}|${t.rock ?? ""}|${t.lodge ? "l" : ""}|${t.footing ? "f" : ""}|${t.id === null ? `${t.tx},${t.ty}` : ""}`; if (!seen.has(k)) { seen.add(k); out.push(t); } };
  const v = new THREE.Vector3(), near: [number, number][] = [];
  for (const [i, f] of foes) { if (!f.root.visible || s.foes[i].dead) continue; v.copy(f.root.position).setY(f.root.position.y + 0.45).project(camera); if (v.z > 1) continue; const d = Math.hypot((v.x + 1) / 2 * r.width + r.left - cx, (1 - v.y) / 2 * r.height + r.top - cy); if (d < reach) near.push([d, i]); }
  for (const [, i] of near.sort((a, b) => a[0] - b[0])) add({ id: S.idOf.foe(i), tx: 0, ty: 0 });
  const hits = ray.intersectObjects([...[...foes.values()].filter(f => f.root.visible).map(f => f.root), ...others.roots, ...sights.roots.filter(x => x.visible), ...(moss.root.visible ? [moss.root] : []), ...camps.boards, ...camps.signs, ...flora.stones, ...flora.pick, minster.built, minster.footing, minster.touch, land.terrain], true);
  for (const h of hits) {
    const one = thingAt(h); if (one) add(one);
    if (h.object.name === "land") break;
  }
  return out;
}
const pick = (cx: number, cy: number): Thing | null => pickAll(cx, cy)[0] ?? null;
function thingAt(h: THREE.Intersection): Thing | null {
  if (!s) return null;
  {
    if (h.object.userData.sight !== undefined) return { id: null, tx: -1, ty: -1, sight: h.object.userData.sight };
    if (h.object.userData.sign !== undefined) return { id: null, tx: -1, ty: -1, sign: h.object.userData.sign };
    if (h.object.userData.stone !== undefined) return { id: null, tx: -1, ty: -1, stone: h.object.userData.stone };
    if (h.object.userData.camp !== undefined) return { id: null, tx: -1, ty: -1, board: h.object.userData.camp };
    if (h.object.userData.lodge) return { id: null, tx: -1, ty: -1, lodge: true };
    // the cathedral's stones: one in a wall is something to read; one underfoot is ground to walk on, that can be read too.
    // (and what isn't being drawn, so that you can be seen, isn't in a tap's way either)
    if (h.object === minster.footing) return { id: null, tx: -1, ty: -1, footing: true };
    if (h.object === minster.built) {
      const st = h.instanceId !== undefined ? minster.stoneOf(h.instanceId) : undefined; if (!st) return null;
      if (minster.unseen(h.instanceId!, h.point, camera, v => [(v.x * 0.5 + 0.5) * canvas.width, (v.y * 0.5 + 0.5) * canvas.height])) return null;
      if (!st.paved && st.course !== FLOOR) return { id: null, tx: -1, ty: -1, rock: h.instanceId };
      const tx = Math.floor(h.point.x + S.W / 2), ty = Math.floor(h.point.z + S.H / 2);
      return tx < 0 || ty < 0 || tx >= S.W || ty >= S.H ? null : { id: null, tx, ty, rock: h.instanceId };
    }
    let o: THREE.Object3D | null = h.object;
    while (o && o.userData.foe === undefined && o.userData.other === undefined && !o.userData.moss && o.parent) o = o.parent;
    // (Old Mossback: up, he's someone to fight; asleep, or already seen off, a hill to look at)
    if (o?.userData.moss) return S.mossUp(s) ? { id: S.idOf.foe(S.mossOf(s)!.id), tx: 0, ty: 0 } : { id: null, tx: -1, ty: -1, moss: true };
    if (o?.userData.other !== undefined) return { id: null, tx: -1, ty: -1, who: o.userData.other, echo: o.userData.echo, live: !!o.userData.live };
    if (o?.userData.foe !== undefined) return s.foes[o.userData.foe].dead ? null : { id: S.idOf.foe(o.userData.foe), tx: 0, ty: 0 };
    if (h.object.name === "trees" && h.instanceId !== undefined) { const i = flora.treeOf(h.object, h.instanceId); return s.treeBack[i] <= s.tick ? { id: S.idOf.tree(s, i), tx: 0, ty: 0 } : null; }
    if (h.object.name === "herbs" && h.instanceId !== undefined) return { id: S.idOf.herb(s, h.instanceId), tx: 0, ty: 0 };
    if (h.object.name === "spots" && h.instanceId !== undefined) return s.spotBack[h.instanceId] <= s.tick ? { id: S.idOf.spot(s, h.instanceId), tx: 0, ty: 0 } : null;
    if (h.object.name === "veins" && h.instanceId !== undefined) return s.veinBack[h.instanceId] <= s.tick ? { id: S.idOf.vein(s, h.instanceId), tx: 0, ty: 0 } : null;
    if (h.object.name === "land") {
      const tx = Math.floor(h.point.x + S.W / 2), ty = Math.floor(h.point.z + S.H / 2);
      // (past the edge of the map: the rocks drawn there, which nobody can walk on. Nothing to do there, and nothing that needs saying)
      if (tx < 0 || ty < 0 || tx >= S.W || ty >= S.H) return null;
      // a tap on a camp means: go and stand by the fire
      const camp = S.theWorld().camps.find(c => Math.abs(c.x - tx) <= 1 && Math.abs(c.y - ty) <= 1);
      return camp ? { id: null, tx: camp.x, ty: camp.y + 1 } : { id: null, tx, ty };
    }
  }
  return null;
}
const pointers = new Map<number, { x: number; y: number; x0: number; y0: number; t0: number }>();
let pinch0 = 0, dist0 = 0;
canvas.addEventListener("pointerdown", e => {
  shut(); if (e.pointerType === "mouse" && e.button !== 0) return;
  // held still on something: the same as a right click
  const id = e.pointerId, x = e.clientX, y = e.clientY; if (e.pointerType !== "mouse") setTimeout(() => { const p = pointers.get(id); if (p && pointers.size === 1 && Math.hypot(p.x - x, p.y - y) < 9) { p.t0 = -1e9; menu(x, y); } }, 520);
  canvas.setPointerCapture(e.pointerId); pointers.set(e.pointerId, { x: e.clientX, y: e.clientY, x0: e.clientX, y0: e.clientY, t0: performance.now() }); if (pointers.size === 2) { const [a, b] = [...pointers.values()]; pinch0 = Math.hypot(a.x - b.x, a.y - b.y); dist0 = cam.dist; } });
canvas.addEventListener("pointermove", e => {
  const p = pointers.get(e.pointerId);
  if (!p && e.pointerType === "mouse" && (!playing || dead)) { point(""); return; }
  if (!p) { if (e.pointerType === "mouse" && playing && !dead && performance.now() - hoverAt > 70) { hoverAt = performance.now(); const a = pick(e.clientX, e.clientY), w = a && (a.id !== null || a.who || a.board !== undefined || a.sign !== undefined || a.stone !== undefined || a.sight !== undefined || a.moss || a.lodge || a.footing || (a.rock !== undefined && a.tx < 0)) ? what(a) : null; point(w ? w.verb : ""); hover(w ? `<b>${w.verb}</b> ${esc(w.name)}` : "", e.clientX, e.clientY); } return; }
  hover("", 0, 0);
  if (pointers.size === 2) { p.x = e.clientX; p.y = e.clientY; const [a, b] = [...pointers.values()]; cam.dist = Math.max(6, Math.min(22, dist0 * pinch0 / Math.max(20, Math.hypot(a.x - b.x, a.y - b.y)))); return; }
  // (tilted as far down as it goes, the camera looks out level across the island: the sea to the horizon, and the sky over it)
  if (playing) { cam.yaw -= (e.clientX - p.x) * 0.006; cam.pitch = Math.max(0.1, Math.min(1.25, cam.pitch + (e.clientY - p.y) * 0.004)); }
  p.x = e.clientX; p.y = e.clientY;
});
canvas.addEventListener("pointerup", e => {
  const p = pointers.get(e.pointerId); pointers.delete(e.pointerId);
  if (!p || pointers.size || !playing || !s || dead || dressing) return;
  if (Math.hypot(e.clientX - p.x0, e.clientY - p.y0) > 9 || performance.now() - p.t0 > 600) return;
  const a = pick(e.clientX, e.clientY); if (a) act(a, e.clientX, e.clientY);
});
// ── the pointer: over something you can work at, it's the tool for the job (an axe over a tree, a rod
// over the ripples), turned so its working end is where the arrow's tip would be. Drawn from the same
// little pictures as the skills, once, at the size of a pointer and at twice that for sharp screens ──
const TOOLS: Record<string, [string, boolean, number, number]> = {   // the picture, turned round or not, and where its point is
  Fight: [IC.sword, true, 8, 8], Chop: [IC.axe, true, 8, 8], Mine: [IC.pick, true, 8, 11], Fish: [IC.rod, true, 9, 7], Pick: [IC.leaf, true, 8, 8], Read: [IC.eye, false, 16, 16], See: [IC.eye, false, 16, 16],
};
const toolCursors: Record<string, string[]> = {};   // for each, the ways of saying it, plainest first (a browser keeps the last one it understands)
for (const [verb, [icon, turned, hx, hy]] of Object.entries(TOOLS)) {
  const inner = icon.replace(/^<svg[^>]*>/, "").replace(/<\/svg>$/, "");
  // (cream, with a dark edge all round so it shows on grass, sand and water alike)
  const svg = (px: number) => `<svg xmlns="http://www.w3.org/2000/svg" width="${px}" height="${px}" viewBox="-2.5 -2.5 25 25"><defs><filter id="e" x="-25%" y="-25%" width="150%" height="150%"><feMorphology in="SourceAlpha" operator="dilate" radius="1.25" result="d"/><feFlood flood-color="#17110a" flood-opacity=".92"/><feComposite in2="d" operator="in" result="edge"/><feMerge><feMergeNode in="edge"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs><g filter="url(#e)" style="color:#fff4e2"${turned ? ' transform="translate(20 0) scale(-1 1)"' : ""}>${inner}</g></svg>`;
  const drawn = (px: number) => new Promise<string>((done, no) => { const im = new Image(); im.onload = () => { try { const c = document.createElement("canvas"); c.width = c.height = px; c.getContext("2d")!.drawImage(im, 0, 0, px, px); done(c.toDataURL("image/png")); } catch (e) { no(e); } }; im.onerror = no; im.src = `data:image/svg+xml,${encodeURIComponent(svg(px))}`; });
  Promise.all([drawn(32), drawn(64)]).then(([one, two]) => { toolCursors[verb] = [`url("${one}") ${hx} ${hy}, pointer`, `-webkit-image-set(url("${one}") 1x, url("${two}") 2x) ${hx} ${hy}, pointer`, `image-set(url("${one}") 1x, url("${two}") 2x) ${hx} ${hy}, pointer`]; if (pointing === verb) { pointing = ""; point(verb); } }).catch(() => {});
}
let pointing = "";
function point(verb: string) {
  if (verb === pointing) return; pointing = verb;
  canvas.style.cursor = verb ? "pointer" : "default";
  for (const way of toolCursors[verb] ?? []) canvas.style.cursor = way;
}
type Picked = Thing;
function act(a: Picked, x = innerWidth / 2, y = innerHeight / 2) {
  audio.tap(); lodgeWanted = false;
  if (a.who) showWho(a.who, !!a.echo);
  else if (a.lodge) goLodge();
  else if (a.sign !== undefined || a.stone !== undefined || a.sight !== undefined || a.moss || a.footing || (a.rock !== undefined && a.tx < 0)) say1(what(a).look, x, y);
  else if (a.board !== undefined) openCamp("notes", a.board);
  else if (a.id !== null) pending.push({ t: 0, k: "on", id: a.id });
  else if (a.tx >= 0 && a.ty >= 0 && a.tx < S.W && a.ty < S.H) { pending.push({ t: 0, k: "to", x: a.tx, y: a.ty }); const c = tileCentre(a.tx, a.ty); fx.tap(new THREE.Vector3(c.x, heightAt(c.x, c.y), c.y), clock); }
}
// ── what a thing is, before you do anything to it: its name by the pointer as you pass over it; and on a
// right click (or a finger held still), a little list: do it, or have a look ──
const TREES = { oak: "oak", pine: "pine", birch: "birch", gold: "golden tree", red: "red maple" }, FOES = { slime: "A slime. Slow and soft, and it never starts a fight.", wolf: "A wolf. Quick, and it bites. Better met with a real blade and something on your back.", bear: "A bear. Best left alone until you're well kitted out." };
function what(a: Picked): { verb: string; name: string; look: string } {
  const ss = s!, w = S.theWorld();
  if (a.who) return { verb: "See", name: pretty(a.who), look: a.live ? `${pretty(a.who)}, here on the island right now.` : a.echo ? `${pretty(a.who)}'s last journey, playing over.` : `${pretty(a.who)}, resting by the fire.` };
  if (a.sight === "stag") return { verb: "Look at", name: "the white stag", look: "A white stag. It knows you're there, and doesn't mind. Whoever else is on the island is seeing it too." };
  if (a.sight === "whale") return { verb: "Look at", name: "the whale", look: "A whale, out past the shallows. It blows, rolls, and goes under again." };
  if (a.stone !== undefined) return { verb: "Read", name: "the standing stone", look: stoneSays(flora.keeps[a.stone]) };
  if (a.moss) return { verb: "Look at", name: mossMet() ? "Old Mossback" : "the hillock", look: mossSays() };
  if (a.lodge) return { verb: "Go to", name: "the masons' lodge", look: lodgeSays() };
  if (a.footing) return { verb: "Look at", name: "the footing", look: "The footing of a wall. Nothing stands on it here yet." };
  if (a.rock !== undefined && a.tx < 0) { const st = minster.stoneOf(a.rock); return { verb: "Read", name: "the stone", look: st ? rockSays(st) : "A stone." }; }
  if (a.sign !== undefined) return { verb: "Read", name: "the sign", look: `${CAMP_NAMES[a.sign]} camp.${built[a.sign] > 0 ? ` It has ${HAS[built[a.sign]]}.` : ""} The board under it points to the nearest water${a.sign === 0 ? ", and the way there from here is a quiet one" : ""}.` };
  if (a.board !== undefined) { const n = (isle?.notes ?? []).filter(x => x.camp === a.board).length; return { verb: "Read", name: `the board at ${CAMP_NAMES[a.board]}`, look: n ? `${n === 1 ? "One note is" : `${n} notes are`} pinned to it.` : "Nothing's pinned to it yet." }; }
  if (a.id !== null) {
    if (a.id < ss.foes.length) { const k = ss.foes[a.id].kind; return k === "troll" ? { verb: "Fight", name: "Old Mossback", look: mossSays() } : { verb: "Fight", name: `the ${k}`, look: FOES[k] }; }
    const t = a.id - ss.foes.length;
    if (t < w.trees.length) return { verb: "Chop", name: `the ${TREES[flora.kind(t)]}`, look: w.trees[t].big ? `An old one. More wood in it before it falls.${ss.rules >= 3 && S.levelOf(ss.you.xp[1]) < S.NEEDS ? ` It wants Woodcutting ${S.NEEDS}.` : ""}` : "A good tree for wood." };
    const h = t - w.trees.length;
    if (h < w.herbs.length) return { verb: "Pick", name: "the herb", look: "An herb. Two of them make a tonic." };
    if (h - w.herbs.length >= w.veins.length) return { verb: "Fish", name: "here", look: "Something's moving under the water. Nothing hunts on the sand, so take your time." };
    const v = w.veins[h - w.herbs.length];
    return { verb: "Mine", name: v.rich ? "the rich ore" : "the ore", look: v.rich ? `A rich vein. A good deal of ore before it's worked out.${ss.rules >= 3 && S.levelOf(ss.you.xp[2]) < S.NEEDS ? ` It wants Mining ${S.NEEDS}.` : ""}` : "Ore, showing in the rock." };
  }
  const camp = w.camps.findIndex(c => c.x === a.tx && c.y + 1 === a.ty), t = w.tiles[a.ty * S.W + a.tx];
  if (a.rock !== undefined) { const st = minster.stoneOf(a.rock); return { verb: "Walk", name: "here", look: st ? rockSays(st) : "A flagstone." }; }
  if (camp >= 0) return { verb: "Go to", name: CAMP_NAMES[camp], look: `The fire at ${CAMP_NAMES[camp]}. Nothing follows you into its light.` };
  return { verb: "Walk", name: "here", look: t === S.T.Sand ? "Sand. The sea's just there." : t === S.T.Forest ? "The woods." : t === S.T.Rock ? "Rock. There's no way up." : t === S.T.Water ? "The sea." : "Open grass." };
}
let hoverAt = 0;
function hover(html: string, x: number, y: number) { const el = $("hover"); if (!html) { el.hidden = true; return; } if (el.innerHTML !== html) el.innerHTML = html; el.hidden = false; el.style.transform = `translate(${Math.min(x + 14, innerWidth - el.offsetWidth - 8)}px, ${y + 18}px)`; }
function shut() { $("menu").hidden = true; }
const putMenu = (x: number, y: number) => { const el = $("menu"); el.hidden = false; el.style.transform = `translate(${Math.max(8, Math.min(x, innerWidth - el.offsetWidth - 8))}px, ${Math.max(8, Math.min(y, innerHeight - el.offsetHeight - 8))}px)`; };
// a line about something, by the pointer, for a few seconds
let said1 = 0;
function say1(line: string, x: number, y: number) { const el = $("menu"), n = ++said1; hover("", 0, 0); el.onclick = shut; el.innerHTML = `<p>${esc(line)}</p>`; putMenu(x, y); setTimeout(() => { if (said1 === n && el.querySelector("p")) shut(); }, 4200); }
// The list: everything under the pointer (a creature near it first, so one among the trees can't hide
// behind them), each with what you'd do to it and a way to just look
function menu(x: number, y: number) {
  if (!playing || !s || dead || dressing) return;
  const all = pickAll(x, y, 46).slice(0, 5); if (!all.length) return;
  const ws = all.map(what), el = $("menu");
  hover("", 0, 0); said1++;
  el.innerHTML = ws.map((w, i) => `<div class="row"><button type="button" data-do="act" data-i="${i}"><b>${w.verb}</b> ${esc(w.name)}</button><button type="button" class="eye" data-do="look" data-i="${i}" aria-label="Look at ${esc(w.name)}">${IC.eye}</button></div>`).join("");
  // (each with the pointer its doing has: the axe over "Chop", the rod over "Fish")
  el.querySelectorAll<HTMLElement>('button[data-do="act"]').forEach((b, i) => { for (const way of toolCursors[ws[i].verb] ?? []) b.style.cursor = way; });
  putMenu(x, y);
  el.onclick = e => {
    const b = (e.target as HTMLElement).closest("[data-do]") as HTMLElement | null; if (!b) return;
    const i = +b.dataset.i!;
    if (b.dataset.do === "act") { shut(); act(all[i], x, y); }
    else say1(ws[i].look, x, y);
  };
}
canvas.addEventListener("contextmenu", e => { e.preventDefault(); if ($("menu").hidden) menu(e.clientX, e.clientY); });
canvas.addEventListener("pointerleave", () => hover("", 0, 0));
canvas.addEventListener("pointercancel", e => pointers.delete(e.pointerId));
canvas.addEventListener("wheel", e => { cam.dist = Math.max(6, Math.min(22, cam.dist * (1 + e.deltaY * 0.001))); e.preventDefault(); }, { passive: false });

// ── the loading screen: the island turning slowly behind a title, a bar, and something to read: a
// thing about the island, then a piece of news from it (who rested where, a note someone left) ──
const LORE = [
  "Fires keep you safe. Nothing follows you into their light.",
  "The figures by the fires are other travellers, resting where they last saved.",
  "Old trees give more wood before they fall. They want a practised hand: Woodcutting 15.",
  "The better you fish, the better what you bring up: minnows, then trout, pike, salmon, sturgeon.",
  "Herbs and ore are the same: the more you know, the more you find worth taking.",
  "Now and then, to someone at their work, something rare turns up. It's worn from then on.",
  "Not every hill on the island is a hill.",
  "Ore shows as bright metal in the rock. Tap it to mine it.",
  "Nothing hunts on the sand. Where rings spread on the water, there are fish.",
  "Cook your catch at a fire. A meal is eaten by itself as you go, and mends you a little at a time.",
  "At a fire you can make a better blade, better tools, and armour, from what you carry.",
  "Brew tonics from herbs at a fire. You drink one by yourself when a fight goes badly.",
  "What travellers bring to a camp builds it up: a woodpile, a shelter, lanterns, a cabin.",
  "A camp's pennant flies the colour of whoever has built the most of it.",
  "Tilt your view right down to look out over the sea, and up at the sky.",
  "Bears roam the far edges of the island. Come back stronger.",
  "The pointed board on a camp's sign shows the way to the nearest water. From Heartfire it's a quiet walk.",
  "A note pinned at a fire stays there for whoever comes by.",
  "Wolves are quick. If a fight turns, run for a fire.",
  "The fainter figures out walking are travellers' last journeys, playing over.",
  "Herbs grow back a while after you pick them.",
  "Die, and you wake at your last fire with half of what you carried.",
  "The island has its own day and night. Everyone on it sees the same sky.",
  `Five fires: ${CAMP_NAMES.join(", ")}.`,
  "The standing stones were here before anyone. Each one keeps a name.",
  "Fireflies come out after dark.",
  "Most online games end the day their company shuts them down. Nobody can shut this one down.",
  "No company keeps your save. Nobody can wipe it, or take it from you.",
  "There's no hurry here. Come back when you like, and the fire will be lit.",
];
const WINTER = "It's winter. Snow lies on the island until the new year, and there's a hat to be fished up by the patient.";
function news(): string[] {
  if (!isle) return s?.winter ? [WINTER] : [];
  const them = isle.travellers.filter(t => t.addr !== mine), out: string[] = [];
  const notes = isle.notes.filter(n => !n.pending && n.by !== mine).slice(0, 4).map(n => `<q>${esc(n.text)}</q><cite>${esc(pretty(n.by))}, at ${CAMP_NAMES[n.camp]}</cite>`);
  const rests: string[] = [];
  for (const t of [...them].sort((x, y) => y.time - x.time).slice(0, 4)) {
    rests.push(`${esc(pretty(t.addr))} rested at ${CAMP_NAMES[t.you.camp]} ${ago(t.time)}.`);
    const l = t.last, i = l ? SKILL_IX.find(k => S.levelOf(l.you.xp[k]) > S.levelOf(l.from.xp[k])) : undefined;
    if (l && i !== undefined) rests.push(`${esc(pretty(t.addr))} reached ${S.SKILLS[i]} ${S.levelOf(l.you.xp[i])}.`);
    if (l && l.you.hat && !l.from.hat) rests.push(`${esc(pretty(t.addr))} fished up the winter hat of ${l.you.hat}.`);
    if (l && (l.you.mossN ?? 0) > (l.from.mossN ?? 0)) rests.push(`${esc(pretty(t.addr))} ${mossDid(l.you.mossN)}.`);
    if (l) S.RARES.slice(0, S.FOUND).forEach((r, i) => { if ((l.you.rare >> i & 1) && !(l.from.rare >> i & 1)) rests.push(`${esc(pretty(t.addr))} found ${raresOf(1 << i, t.nth)[0].replace(/^./, c => c.toLowerCase()).replace(/^/, /^[aeiou]/i.test(r.name) ? "an " : "a ")}.`); });
    if (l) S.SKILLS.forEach((name, i) => { if (S.levelOf(l.you.xp[i]) >= 99 && S.levelOf(l.from.xp[i]) < 99) rests.push(`${esc(pretty(t.addr))} has mastered ${name.toLowerCase()}, and wears its cape.`); });
    const k = l ? [0, 1, 2].find(k => l.you.gear[k] > l.from.gear[k]) : undefined;
    if (l && k !== undefined) rests.push(`${esc(pretty(t.addr))} made ${k === 1 ? "" : /^[AEIOU]/.test(S.GEAR[k].steps[l.you.gear[k]]) ? "an " : "a "}${S.GEAR[k].steps[l.you.gear[k]].replace(/^./, c => c.toLowerCase())}.`);
  }
  for (let k = 0; k < Math.max(notes.length, rests.length); k++) { if (rests[k]) out.push(rests[k]); if (notes[k]) out.push(notes[k]); }
  CAMP_NAMES.forEach((name, c) => { if (built[c] > 0) out.push(`${name} has ${HAS[built[c]]} now, built from what travellers brought.`); });
  // what the stones say, and the ones still waiting
  const waiting: string[] = [], cut: string[] = [];
  if (isleWhole) for (let k = 0; k < CAMP_NAMES.length + 2; k++) { const f = cutOn(k); if (!f) waiting.push(`Nobody has ${did(k)} yet. A standing stone is waiting for a name.`); else if (f.addr !== mine) cut.push(`${esc(pretty(f.addr))} was the first to ${deed(k)}. A standing stone says so.`); }
  out.push(...cut.slice(0, 2), ...waiting.slice(0, 2));
  if (s?.winter) out.push(WINTER);
  if (them.length > 1) out.push(`${them.length} other travellers have rested by these fires.`);
  return out;
}
let loadingOn = false, hintAt = 0, hintIx = Math.floor(Math.random() * LORE.length) * 2 - 1, barT0 = 0, barExpect = 3000;
function status(line: string) { $("status").textContent = line; }
function loading(title: string, under: string, expect: number) {
  loadingOn = true; $("loading").hidden = false; $("loading").classList.remove("out", "ready");
  $("ltitle").textContent = title; $("lunder").textContent = under; status(""); barT0 = performance.now(); barExpect = expect;
  ($("bar").firstElementChild as HTMLElement).style.width = "0%";
  showHint(); $("hud").classList.add("away"); goWide(); audio.hush(true);
}
function showHint() {
  hintAt = performance.now(); hintIx++;
  const told = news(), from = hintIx % 2 && told.length ? told : LORE, line = from[(hintIx >> 1) % from.length], h = $("hint");
  h.classList.remove("in"); setTimeout(() => { h.innerHTML = line; h.classList.add("in"); }, 400);
}
async function done() {
  ($("bar").firstElementChild as HTMLElement).style.width = "100%";
  await wait(350);
  $("loading").classList.add("out"); $("hud").classList.remove("away"); comeIn(); audio.hush(false);
  await wait(1100);
  $("loading").hidden = true; loadingOn = false;
}
// the first time in: wait for a tap, so the sound can start with the swoop down
const begin = () => new Promise<void>(res => { $("loading").classList.add("ready"); const go = () => { removeEventListener("pointerup", go); removeEventListener("keydown", go); audio.begin(); res(); }; addEventListener("pointerup", go); addEventListener("keydown", go); });

// ── opening: find where you left off ──
async function open() {
  loading("Fathom", "An island nobody can shut down", 5000);
  for (;;) {
    try {
      // (a key brought here from somewhere else has its saves looked for through the island's whole history, which can take a while: say so)
      const chain = await roam.chain({ fresh: newKey, told: () => status("Looking for where you left off") });
      from = chain.you; before = chain.before; firstJourney = chain.began === null && !chain.ahead.length;
      // how you look: as your saves say, unless you've chosen since and not rested yet
      lookSaid = chain.look; if (lookNext && (lookNext.look ?? undefined) === lookSaid) { lookNext = null; try { localStorage.removeItem(lookSlot); } catch {} }
      wearLook();
      // the stretch you were in the middle of, if it follows on from the same save; else a new one, with fresh dice
      // (it carries on under the rules it was begun under: one from before rules were numbered, under the first)
      const live = get<{ block: number; before: string; evs: S.Ev[]; tick: number; at: number; rules?: number } | null>(liveKey(), null);
      if (live && live.block && live.before === before) { seedBlock = live.block; rules = live.rules ?? 1; ({ seed, winter } = await roam.seedFor(seedBlock, before, rules)); s = S.replay(from, seed, live.evs, live.tick, winter, rules); log = live.evs; started = live.at; }
      else { const f = await roam.fresh(before, chain.block); seedBlock = f.block; seed = f.seed; winter = f.winter; rules = f.rules; s = S.start(from, seed, winter, rules); log = []; started = Date.now(); keepLive(); }
      for (const tag of chain.ahead) flying(tag);
      pump(true);
      break;
    } catch (e) { console.error(e); status("Can't reach the island just now. Trying again."); await wait(8000); status(""); }
  }
  loadIsland();
  syncFoes(true); cam.at.copy(youAt()).setY(youAt().y + 0.8);
  await wait(1200);
  await begin();
  await done();
  playing = true; hud(); goLive();
  // someone who's only just arrived: here you are, and you can be whoever you like
  if (firstJourney && !get(lookedSlot, 0) && s && S.atCamp(s) >= 0) openLooks(true);
}
const keepLive = () => { if (s) put(liveKey(), { block: seedBlock, before, evs: log, tick: s.tick, at: started, rules }); };

// ── saving: at a fire. You rest a moment, the save is kept here, and you carry on. It's written and
// lands by itself, behind the game (a small wheel turns until it has), and nothing waits on that: on
// the network a record has to settle before what's left from it can pay for the next, so writing can
// take a block or two, and nobody should sit and watch it ──
const inFlight = new Set<string>();
let savedAt = 0, wroteIn = 0;   // (wroteIn: how long the last save took to put into words, for ?debug)
function wheel() {
  const el = $("saving"), busy = inFlight.size > 0, done = !busy && performance.now() - savedAt < 3500 && savedAt > 0;
  el.hidden = !busy && !done; el.classList.toggle("done", done); setText(el.querySelector("span"), busy ? "Saving" : "Saved");
}
async function flying(tag: string) {
  if (inFlight.has(tag)) return;
  inFlight.add(tag); wheel();
  await roam.landed(tag);
  inFlight.delete(tag); savedAt = performance.now(); wheel(); setTimeout(wheel, 3600);
  if (playing) audio.saved();
  loadIsland();
}
// Writing what's kept: tried when a save is made, when the page opens with some still to write, and
// now and then after that (less and less often while it isn't getting through)
let pumping = false, tryAt = 0, backoff = 15_000;
async function pump(now = false) {
  if (now) { tryAt = 0; backoff = 15_000; }
  if (pumping || !roam.unsent() || performance.now() < tryAt) return;
  pumping = true;
  const ok = await roam.send(write).catch(() => false);
  pumping = false;
  if (ok) backoff = 15_000;
  // nothing left to write with, and the panel has said so: leave it until the next rest, or the next visit
  else if (write.usedUp) tryAt = Infinity;
  else { tryAt = performance.now() + backoff; backoff = Math.min(backoff * 2, 5 * 60_000); }
}
setInterval(() => pump(), 5000);
// leaving while a save is still to be written: the browser asks first (it's kept here, and written next visit)
addEventListener("beforeunload", e => { if (roam.unsent()) { e.preventDefault(); (e as any).returnValue = ""; } });
const within = <T,>(ms: number, p: Promise<T>) => Promise.race([p, new Promise<never>((_, no) => setTimeout(() => no(new Error("slow")), ms))]);
async function saveNow() {
  playing = false; saving = true; pending = []; writerSaid = "";
  const ss = s!, t0 = performance.now();
  loading("Resting", "Kept where no one can delete it", 5600);
  try {
    // a first journey that's run too long wouldn't count for anyone: say so, and don't write it
    if (firstJourney && ss.tick > FIRST) { writerSaid = "That first journey ran too long without a rest to be kept. You're back at the start."; s = S.start(from, seed, winter, rules); log = []; started = Date.now(); warned = 0; keepLive(); syncFoes(true); throw HANDLED; }
    const looks = lookCode(), o = await roam.saveOf({ block: seedBlock, before, seed, rules, winter, you: from }, ss.you, log, noteNext, looks);
    wroteIn = performance.now() - t0;
    // dice for the stretch after it, from a block that's already there. (If the island can't be reached
    // nothing has changed: carry on, and try again at the fire)
    let f: Awaited<ReturnType<typeof roam.fresh>> | null = null;
    for (let i = 0; !f; i++) { try { f = await within(7000, roam.fresh(o.tag, seedBlock)); } catch (e) { if (i >= 2) throw e; await wait(1500); } }
    // kept: from here it's written behind the game, and the next stretch starts now
    roam.hold(o);
    lookSaid = looks; if (lookNext) { lookNext = null; try { localStorage.removeItem(lookSlot); } catch {} }
    from = structuredClone(ss.you); before = o.tag; seedBlock = f.block; seed = f.seed; winter = f.winter; rules = f.rules; log = []; started = Date.now();
    s = S.start(from, seed, winter, rules); syncFoes(true); noteNext = ""; firstJourney = false; keepLive();
    flying(o.tag); pump(true);
    // (a rest is a rest: long enough to sit, read the line on the screen, and breathe out)
    await wait(Math.max(0, 4400 - (performance.now() - t0)));
  } catch (e: any) {
    if (e !== HANDLED) console.error(e);
    status(writerSaid || "Couldn't reach the island just now. Your journey is safe here. Try again at the fire.");
    await wait(3800);
  }
  saving = false;
  await done(); playing = true; hud();
  if (isle?.newer) heard.push([MOVED_ON, null]);
}

// ── Old Mossback (moss.ts draws him; the rules say what he's doing) ──
let mossSeen = false, snoreAt = 0, mossKnown = !!get("roam.moss.met", 0);
// have you seen him up? (till then he's a hillock, and that's all anything says of him)
const mossMet = () => mossKnown || (s?.you.mossN ?? 0) > 0;
const times = (n: number) => n < 2 ? "" : n === 2 ? "Twice now" : `${n} times now`;
// what's said of someone who's come back from seeing him off (`n`: how many times that makes)
const mossDid = (n: number) => `sent Old Mossback back to sleep${n === 1 ? ", and carries his rune" : n === 5 ? " for the fifth time, and carries a sapling off his back" : ""}`;
// where a blow on him lands: his near side, at about your shoulder's reach
function mossHit() { const m = S.mossOf(s!)!, g = at3(m.x, m.y, 2.0), p = youAt(), d = Math.hypot(p.x - g.x, p.z - g.z) || 1; return g.set(g.x + (p.x - g.x) / d * 1.05, g.y, g.z + (p.z - g.z) / d * 1.05); }
// when he's next up, in the words of wherever you are (his day is by the island's clock, which may not be yours)
function mossWhen(): string {
  const at = (S.visitOf(Date.now() / 1000) + 1) * 7 * 86400 + 2 * 86400, d = new Date(at * 1000), h = d.getHours();
  // (most of a week off, it's "next Saturday": said on his own day, "on Saturday" would sound like today)
  const day = `${at - Date.now() / 1000 > 5.5 * 86400 ? "next " : ""}${["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"][d.getDay()]}`, on = day.startsWith("next") ? "" : "on ";
  return h < 5 ? `early ${on}${day}` : h < 12 ? `${on}${day} morning` : h < 17 ? `${on}${day} afternoon` : h < 21 ? `${on}${day} evening` : `late ${on}${day}`;
}
function mossSays(): string {
  const ss = s!, m = S.mossOf(ss);
  if (m && S.mossUp(ss)) { const left = m.hp / S.KINDS.troll.hp; return left >= 1 ? "Old Mossback, up for the day. He minds his own business, as long as you mind yours." : left > 0.6 ? "Old Mossback. Wide awake, and not best pleased." : left > 0.25 ? "Old Mossback. He's starting to yawn." : "Old Mossback. He can hardly keep his eyes open."; }
  if (!mossMet()) return "A mossy hillock, with a birch growing on it. Warm, for a hill.";
  const now = S.clockOf(ss), yours = ss.rules >= 4 && ss.you.moss === S.visitOf(now) && S.visiting(now), first = isle?.memory.moss ?? null, last = S.visitOf(Date.now() / 1000), n = (isle?.travellers ?? []).filter(t => (t.you.moss ?? 0) === last).length;
  return [yours ? "Old Mossback, fast asleep again. That was you." : "Old Mossback, fast asleep.", `He'll be up again ${mossWhen()}.`,
    !isleWhole ? "" : !first ? (ss.you.mossN ? "" : "Nobody has sent him back to sleep yet.") : `${first.addr === mine ? "You were" : `${pretty(first.addr)} was`} the first to send him back to sleep.`,
    !isleWhole || !first || n < 2 ? "" : `${n} travellers ${S.visiting(Date.now() / 1000) ? "have today" : "did, the last time he was up"}.`].filter(Boolean).join(" ");
}
// (every frame) how he is, and whether he's in a fight with you
function mossNow(ss: S.Session, p: THREE.Vector3, dt: number): boolean {
  const m = S.mossOf(ss), up = !!m && S.mossUp(ss), dx = p.x - lair.x, dz = p.z - lair.y, far = Math.hypot(dx, dz);
  moss.root.visible = moss.ground.visible = far < 70;
  moss.set(up, clock, !mossSeen); mossSeen = true;
  const fighting = !!m && ss.task?.kind === "fight" && ss.task.id === m.id, roused = up && (fighting || ss.dodge || m!.hp < S.KINDS.troll.hp || (m!.wind ?? 0) > 0);
  const turned = moss.update(clock, dt, { tired: up ? 1 - m!.hp / S.KINDS.troll.hp : 0, toward: up && !dead && (roused || far < 9) ? Math.atan2(dx, dz) : null, roused, winding: up && (m!.wind ?? 0) > 0 });
  if (turned) {
    // one shape gives way to the other in a puff of dust and a few leaves
    const g = new THREE.Vector3(lair.x, heightAt(lair.x, lair.y) + 0.5, lair.y);
    fx.bits(g, { n: 34, colors: ["#cfc3a8", "#b5a88c", "#8a7a55"], speed: 2.4, up: 1.6, size: 0.24, life: 1.1, gravity: 0.8, spread: 1.7 }); fx.bits(g.clone().setY(g.y + 1.6), { n: 16, colors: ["#a6cb5a", "#7fae48", "#c6de7a"], speed: 1.2, up: 1.2, size: 0.11, life: 2.0, gravity: 1.3, spread: 1.2 });
    if (far < 16) { audio.moss(turned === "sat" ? "sit" : "rise", 1 - far / 20); fx.shake(0.3 * (1 - far / 16)); }
    if (turned === "sat") snoreAt = clock + 2.6;
  }
  if (up && far < 13 && !mossKnown) { mossKnown = true; put("roam.moss.met", 1); }
  // asleep, and you near enough to hear it: he snores
  if (!moss.standing && far < 7 && playing && !saving && clock > snoreAt) { snoreAt = clock + 5.4; audio.moss("snore", 1 - far / 7.5); }
  return roused && far < 9;
}

// ── the cathedral (cathedral.ts draws it; cathedral/src says how it's built from what's been written) ──
// Its stones are read when the island is, and again every minute or so. One is laid at the masons' lodge:
// walked to, like everything here. A stone is a record of its own, apart from your rests: it asks nothing
// of the rules and they give nothing for it.
let stoneNext = 0, stoneTip = 0, stonesBusy = false, stonesAt = 0, laying = false, layWait = false, layAt = 0, laySaid = "", lodgeWanted = false, lodgeTick = 0, wasOnGround = false;
const ordinal = (n: number) => `${n}${n % 100 >= 11 && n % 100 <= 13 ? "th" : ["th", "st", "nd", "rd"][n % 10] ?? "th"}`;
const many = (n: number) => n.toLocaleString("en-US");
const rockPut = (st: R.Stone) => st.paved ? "in the square" : st.course === FLOOR ? "in the floor" : `in the ${ordinal(st.course + 1)} course`;
const rockSays = (st: R.Stone) => `${st.by === mine ? "Yours" : `Laid by ${pretty(st.by)}`}, ${ago(st.time)}, ${rockPut(st)}.${st.for ? ` \u201c${st.for}\u201d` : ""}`;
function lodgeSays(): string {
  const p = R.progress(minster.stones);
  return `The masons' lodge. The model on the bench is the cathedral as it will be: ${many(TOTAL)} stones, each laid by someone. ${p.done ? "All of them are." : p.laid ? `${many(p.laid)} ${p.laid === 1 ? "is" : "are"}, so far.` : "None is, yet."}`;
}
async function loadStones() {
  if (stonesBusy) return; stonesBusy = true; stonesAt = performance.now();
  try {
    stoneTip = (await net.api.tip()).height;
    const rows = await readAll(net as any, R.TOPIC, stoneTip) as R.Row[], next = R.build(rows);
    const fresh = minster.set(next, mine);
    stoneNext = R.nextFor(next, mine, stoneTip);
    // (yours is on its way while it's still to land in a block; or for a couple of minutes after it was sent, if the network hasn't said so yet)
    if (fresh.some(st => st.by === mine)) layAt = 0;
    layWait = rows.some(r => r.pending && r.author?.toLowerCase() === mine) || (layAt > 0 && performance.now() - layAt < 120_000);
    // a stone set while you're about: dust where it went in, and a word if it's yours
    for (const st of fresh.slice(-6)) {
      const at = minster.where(st);
      if (st.by === mine) { toast("Your stone is laid", "", rockPut(st).replace(/^in /, "In ")); if (playing) audio.made(); }
      if (playing && s && Math.hypot(at.x - youAt().x, at.z - youAt().z) < 26) fx.bits(at, { n: 14, colors: ["#e8dcc4", "#cfc3a8", "#b9ad92"], speed: 0.7, up: 0.9, size: 0.09, life: 1.1, gravity: 1.6, spread: 0.2 });
    }
    drawLay();
  } catch (e) { if (param.has("debug")) console.warn("stones", e); }
  stonesBusy = false;
}
setInterval(() => { if (!document.hidden && playing && performance.now() - stonesAt > (layWait ? 14_000 : 70_000)) loadStones(); }, 5000);
// the lodge: tapped from afar, you walk to it; once there, what there is to do at it opens
const lodgeNear = () => { if (!s) return false; const p = youAt(); return Math.hypot(p.x - minster.lodgeAt.x, p.z - minster.lodgeAt.z) < 2.3; };
function goLodge() {
  if (!s || !playing || dead) return;
  if (lodgeNear()) { openLay(); return; }
  lodgeWanted = true; lodgeTick = s.tick; pending.push({ t: 0, k: "to", x: LODGE.bench[0], y: LODGE.bench[1] + 1 });
}
function drawLay() {
  if ($("lay").hidden) return;
  const p = R.progress(minster.stones), mineN = minster.stones.filter(x => x.by === mine).length, can = !laying && !layWait && !stoneNext;
  const hrs = stoneNext ? Math.max(1, Math.round((stoneNext - stoneTip) * 2 / 60)) : 0;
  setText($("laysaid"), laySaid || (layWait ? "Your stone is on its way up. It's set in place in a minute or two." : laying ? "Lifting it\u2026"
    : stoneNext ? `You've laid today's stone${mineN > 1 ? `, your ${ordinal(mineN)}` : ""}. The next is in about ${hrs} ${hrs === 1 ? "hour" : "hours"}.`
    : `${p.done ? "The cathedral stands, and the square round it is being paved." : p.laid ? `${many(p.laid)} of ${many(TOTAL)} stones are laid.` : `It will take ${many(TOTAL)} stones. None is laid yet.`} One a day from each of us. Where yours goes is the dice's to say, and it's there for good.`));
  $("layfor").hidden = !can; ($("laygo") as HTMLButtonElement).hidden = !can;
  setText($("lay").querySelector("[data-close]"), can ? "Not now" : "Close");
}
function openLay() { if (!s || !playing) return; laySaid = ""; $("island").hidden = true; $("who").hidden = true; $("camp").hidden = true; $("lay").hidden = false; drawLay(); if (performance.now() - stonesAt > 20_000) loadStones(); }
async function layStone() {
  if (laying || layWait || stoneNext) return;
  laying = true; laySaid = ""; drawLay();
  try {
    // (never while a rest is being written: one thing at a time goes out from this key)
    for (let i = 0; i < 80 && (pumping || roam.unsent()); i++) await wait(250);
    await write(R.TOPIC, R.write(($("layfor") as HTMLInputElement).value));
    ($("layfor") as HTMLInputElement).value = ""; layWait = true; layAt = performance.now(); laying = false; drawLay();
    await wait(6000); loadStones();
  } catch {
    // (nothing left to write with: the panel that says so has come up, and this one gets out of its way)
    laying = false; if (write.usedUp) $("lay").hidden = true; else { laySaid = "It couldn't be laid just now, and nothing was spent. Try again in a moment."; drawLay(); }
  }
}
$("laygo").onclick = () => { layStone(); };
$("lay").addEventListener("click", e => { if (e.target === $("lay") || (e.target as HTMLElement).closest("[data-close]")) $("lay").hidden = true; });
$("layfor").addEventListener("keydown", e => { e.stopPropagation(); if ((e as KeyboardEvent).key === "Enter") layStone(); });

// ── creatures: a model each, kept in step with the rules ──
function syncFoes(reset = false) {
  // (a new stretch: new creatures, in new places. Where the last stretch's stood is forgotten with them: each is
  // drawn between where it was a tick ago and where it is, and with the old places left in, the whole of a
  // rest, when no tick comes to put it right, showed every creature part-way between some old one's place and
  // its own: bears on the mountaintops, slimes out at sea)
  if (reset) { for (const f of foes.values()) scene.remove(f.root, f.bar); foes.clear(); prev.clear(); }
  if (reset) mossSeen = false;
  for (const f of s!.foes) {
    if (f.kind === "troll") continue;   // (Old Mossback is drawn by himself: moss.ts)
    let m = foes.get(f.id);
    if (!m) { m = Object.assign(creature((param.get("as") as Creature) ?? f.kind, f.id), { deadAt: 0, hurtAt: -10, attackAt: -10, heading: (f.id * 2.4) % 6.28 }); m.root.userData.foe = f.id; foes.set(f.id, m); scene.add(m.root, m.bar); }
    if (f.dead && !m.deadAt) m.deadAt = clock;
    if (!f.dead && m.deadAt) m.deadAt = 0;
  }
}

// ── what there is to read ──
const RING = 2 * Math.PI * 15;
const SKILL_ICON = [IC.sword, IC.axe, IC.pick, IC.leaf, IC.rod, IC.pot], SKILL_IX = [0, 1, 2, 3, 4, 5] as const;
const BAG = ["logs", "ore", "herbs", "hides", "fish", "meals", "tonics"] as const, BAG_ICON = { logs: IC.log, ore: IC.ore, herbs: IC.herb, hides: IC.hide, fish: IC.fish, meals: IC.meal, tonics: IC.tonic };
$("skills").innerHTML = SKILL_IX.map(i => `<div class="sk" id="sk${i}"><svg viewBox="0 0 36 36"><circle cx="18" cy="18" r="15" class="bg"/><circle cx="18" cy="18" r="15" class="fg" stroke-dasharray="${RING}" stroke-dashoffset="${RING}" transform="rotate(-90 18 18)"/></svg><span class="ic">${SKILL_ICON[i]}</span><b>1</b></div>`).join("");
$("bag").innerHTML = BAG.map(k => `<span class="it" id="it-${k}">${BAG_ICON[k]}<b>0</b></span>`).join("");
const shown: Record<string, string> = {};
const setText = (el: Element | null, v: string) => { if (el && el.textContent !== v) el.textContent = v; };
function hud() {
  if (!s) return;
  const hp = Math.max(0, s.you.hp), max = S.maxHp(s.you);
  ($("hpfill") as HTMLElement).style.width = `${hp / max * 100}%`; setText($("hpn"), String(hp));
  $("hp").classList.toggle("low", hp / max < 0.35);
  for (const i of SKILL_IX) {
    const xp = s.you.xp[i], l = S.levelOf(xp), a = S.xpFor(l), b = S.xpFor(Math.min(99, l + 1)), frac = l >= 99 ? 1 : (xp - a) / (b - a), el = $(`sk${i}`);
    setText(el.querySelector("b"), String(l)); (el.querySelector(".fg") as SVGElement).setAttribute("stroke-dashoffset", String(RING * (1 - frac)));
  }
  for (const k of BAG) setText($(`it-${k}`).querySelector("b"), String(s.you[k]));
  if (tipFor) { if (tipUntil && performance.now() > tipUntil) tip(""); else { const h = tipOf(tipFor), el = $("sktip"); if (el.innerHTML !== h) el.innerHTML = h; } }
  for (const k of ["fish", "meals", "tonics"] as const) $(`it-${k}`).hidden = !s.you[k];
  const camp = playing && !dead ? S.atCamp(s) : -1;
  $("save").hidden = camp < 0 || !log.length; $("campb").hidden = camp < 0;
  // something can be made: the camp button shows it
  $("campb").classList.toggle("ready", camp >= 0 && [0, 1, 2, 3].some(k => S.canPay(s!.you, S.costOf(s!.you, k))));
  if (camp < 0 && !$("camp").hidden && campOpen === wasAt) $("camp").hidden = true;
  if (!$("camp").hidden && tabC !== "notes") drawCamp();
  // walking into a fire's light: its name, for a moment
  wasAt = camp;
}
let tipFor = "", tipUntil = 0;
function tipOf(k: string) {
  if (!s) return "";
  if (k.startsWith("sk")) { const i = +k.slice(2) as 0 | 1 | 2 | 3, xp = s.you.xp[i], l = S.levelOf(xp), nx = nextAt(i, l); return `<b>${S.SKILLS[i]} ${l}</b><small>${l >= 99 ? `${xp.toLocaleString("en")} xp` : `${(S.xpFor(l + 1) - xp).toLocaleString("en")} xp to level ${l + 1}. ${xp.toLocaleString("en")} in all`}</small>${nx ? `<small class="next">${nx[1].replace(/^./, c => c.toUpperCase())} from level ${nx[0]}</small>` : ""}`; }
  const name = { logs: "Logs", ore: "Ore", herbs: "Herbs", hides: "Hides", fish: "Fish", meals: "Meals", tonics: "Tonics" }[k.slice(3)] ?? "", use = { logs: "For tools, a blade, and the fire", ore: "For a blade, tools, and the best armour", herbs: "Two make a tonic", hides: "For armour", fish: "Cook them at a fire", meals: "Eaten by itself as you go, when you're hurt", tonics: "Drunk by itself when a fight goes badly" }[k.slice(3)] ?? "";
  return `<b>${name}</b><small>${use}</small>`;
}
function tip(k: string, hold = 0) { tipFor = k; tipUntil = hold ? performance.now() + hold : 0; const el = $("sktip"); el.hidden = !k; if (k) el.innerHTML = tipOf(k); }
for (const el of [...document.querySelectorAll<HTMLElement>(".sk, #bag .it")]) {
  el.addEventListener("pointerenter", e => { if (e.pointerType === "mouse") tip(el.id); });
  el.addEventListener("pointerleave", e => { if (e.pointerType === "mouse") tip(""); });
  el.addEventListener("click", () => tip(el.id, 3500));
}
const bump = (k: string) => { const el = $(`it-${k}`); el.classList.remove("bump"); void el.offsetWidth; el.classList.add("bump"); };
setInterval(hud, 500);
function toast(text: string, over = "", under = "") {
  const m = over ? null : /^(.*) (\d+)$/.exec(text), el = $("toast");
  el.innerHTML = (m ? `<small>Level up</small><b>${m[1]} <i>${m[2]}</i></b>` : `${over ? `<small>${over}</small>` : ""}<b>${text}</b>`) + (under ? `<small class="under">${under}</small>` : "");
  el.classList.remove("on"); void el.offsetWidth; el.classList.add("on");
}
function place(name: string) { const el = $("place"); el.innerHTML = `<b>${name}</b>`; el.classList.remove("on"); void el.offsetWidth; el.classList.add("on"); }
let wasAt = -2;

// ── who else is here right now (here.ts): said through the doors' live channel, and drawn from it. ──
// Each traveller says where they stand about once a second while they're walking and every few seconds
// while they're not; what's heard from others is handed to the figures (others.ts). It's tried once the
// island is open, and again now and then if no door answers. Nothing here is waited for by anything.
const rested = new Set<string>();   // who's rested on the island before: whoever has a save here
// (one channel to listen with, open to anyone; one to speak with, once there's a key to: your own, or
// through Doorway one made for the visit that Doorway lets speak for yours, if the person says it may)
let hereEar: Live | null = null, hereCh: Live | null = null, hereAt = 0, hereWas = "", hereBegan = 0, hereTold = false;
const arrived: string[] = [], toldHere = new Map<string, number>();
let strangerAt = 0;
async function goLive() {
  if (hereEar) return;
  try {
    // (?live=<address>: a live channel to use besides those the network knows of, for trying things out)
    const doors = await liveDoors(net, { also: param.get("live") ? [param.get("live")!] : [] });
    if (!doors.length || hereEar) { if (!hereEar) setTimeout(goLive, 10 * 60_000); return; }
    // what to speak with. Through Doorway the person's asked first (nothing waits on their answer), it
    // lasts a day, and so it's asked for again before the day is out if the island's still open
    const voice = () => me.speaker(HERE).then(sp => { if (!sp) return; hereCh?.close(); hereCh = live(HERE, { doors, ...sp }); saySince(Date.now(), true); if (sp.grant) setTimeout(voice, Math.max(60_000, sp.grant.until * 1000 - Date.now() - 4 * 3600_000)); }).catch(() => {});
    voice();
    hereEar = live(HERE, { doors });
    hereBegan = performance.now();
    hereEar.listen(said => {
      const now = Date.now();
      for (const m of said) {
        if (m.from === mine) { hearSelf(m.text, now); continue; }
        const h = readHere(m.text);
        if (h) {
          const known = rested.has(m.from);
          // (a line for each who comes; of those the island doesn't know yet, who cost nothing to be, no more than one a minute)
          if (others.hear(m.from, m.at, h, now, known) && now - (toldHere.get(m.from) ?? 0) > 600_000 && (known || !hereTold || now - strangerAt > 60_000)) { toldHere.set(m.from, now); if (!known) strangerAt = now; arrived.push(m.from); }
          continue;
        }
        const a = readAloud(m.text);
        if (a) hearAloud(m.from, m.at, a, now);
      }
    });
  } catch (e) { console.error(e); }
}
// a line when someone comes onto the island: whoever was already here when you came, in one; after that, each as they come
function sayArrived(now: number) {
  if (!arrived.length || now - hereBegan < 5000 || !playing) return;
  if (!hereTold) { hereTold = true; const n = arrived.length; heard.push([n === 1 ? `${pretty(arrived[0])} is on the island right now` : `${n} others are on the island right now`, "people"]); arrived.length = 0; return; }
  heard.push([`${pretty(arrived.shift()!)} has come onto the island`, "people"]); arrived.length = Math.min(arrived.length, 3);
}
// One traveller, one place (here.ts): this island open twice is two pages, and only the one opened last
// says where it stands. This one steps aside while it hears a later one about, and comes back when it
// hasn't for a while (that one was closed, or put away behind this).
const opened = { since: Date.now(), word: Math.random().toString(36).slice(2, 10).padEnd(4, "0") }, saidHere: string[] = [];
let aside = false, selfAt = 0, sinceAt = 0, asideTold = 0;
const saySince = (now: number, first = false) => { if (!hereCh?.speaks || (!first && now - sinceAt < 5000)) return; sinceAt = now; hereCh.say(tellSince(opened.since, opened.word)).catch(() => {}); };
function hearSelf(text: string, now: number) {
  const o = readSince(text);
  if (o) {
    if (o.word === opened.word) return;
    selfAt = now;
    if (!isLater(opened, o)) return saySince(now);   // (an older page of yours: told again when this one was opened, so it hears it and steps aside)
    if (!aside) { aside = true; if (now - asideTold > 300_000) { asideTold = now; heard.push(["You're on the island in another window too. That's the one others see", null]); } }
    return;
  }
  // (where you stand, said by a page that isn't this one: whichever of the two was opened first hasn't heard so yet)
  if (text.startsWith("f1,") && !saidHere.includes(text)) { selfAt = now; if (!aside) saySince(now); }
}
// where you are, for whoever else is here
function sayHere(ss: S.Session, p: THREE.Vector3, moving: boolean, camp: number, now: number) {
  // (by the clock on the wall, as what's heard is timed; `now`, below, is the picture's own clock)
  if (aside && Date.now() - selfAt > 20_000) { aside = false; saySince(Date.now()); }
  if (!hereCh?.speaks || aside || !(playing || saving)) return;
  const st: Stance = dead ? "d" : moving ? "w" : clock - doing.pickAt < 0.6 ? "p" : doing.action === "chop" ? "c" : doing.action === "mine" ? "m" : doing.action === "fish" ? "f" : doing.action === "fight" ? "x" : camp >= 0 && !dressing && !ss.task ? "s" : "i";
  if (now - hereAt < 350 || (st === hereWas && now - hereAt < (st === "w" ? 900 : 3000))) return;
  hereAt = now; hereWas = st;
  const h = Math.atan2(Math.sin(doing.heading), Math.cos(doing.heading));
  const said = tellHere({ x: p.x, z: p.z, h, st, gear: ss.you.gear, hat: ss.you.hat, rare: ss.you.rare ?? 0, mast: mastered(ss.you.xp), look: lookCode() });
  saidHere.push(said); if (saidHere.length > 12) saidHere.shift();
  hereCh.say(said).catch(() => {});
}

// ── talking (here.ts): a line to whoever's near, or a wave ──
// What you say is shown over your own head at once and sent the way your whereabouts are. What someone
// else says is shown over theirs if they're within earshot, the island knows them (they've rested here:
// that's what a voice costs) and you haven't stopped hearing them. A wave needs none of that to be seen.
const muted = new Set<string>(get<string[]>("roam.muted", []));
const wavedBy = new Map<string, number>();
let saidLast = 0, wavedLast = 0, toldFar = 0, toldRest = 0;
const inEarshot = (addr: string) => { const q = others.where(addr); return !!q && !!s && Math.hypot(q.x - youAt().x, q.z - youAt().z) <= EARSHOT; };
// (you can speak whenever there's a way to; the buttons and Enter are there while there's someone to speak to)
const canSpeak = () => playing && !dead && !aside && !!hereCh?.speaks;
const canTalk = () => canSpeak() && others.here > 0;
function hearAloud(from: string, at: number, a: { say: string } | { wave: true }, now: number) {
  const voiced = rested.has(from) && !muted.has(from) && inEarshot(from);
  if ("wave" in a) {
    if (others.wave(from, at, now) && voiced && now - (wavedBy.get(from) ?? 0) > 20_000) { wavedBy.set(from, now); heard.push([`${pretty(from)} waves`, null]); }
    return;
  }
  if (!voiced) return;
  const seen = others.speak(from, at, a.say, now);
  if (seen === null) return;
  audio.said();
  // (someone behind you, or off the edge of what you can see: what they said is put where the news is)
  if (!seen) heard.push([`${pretty(from)}: ${a.say}`, null]);
}
function sayAloud(raw: string): boolean {
  const text = tidySaid(raw), now = Date.now();
  if (!text || !canSpeak() || now - saidLast < 2000) return false;
  saidLast = now; others.mine(text, now); hereCh!.say(tellSaid(text)).catch(() => {});
  const p = youAt();
  if (!others.near(p.x, p.z, EARSHOT) && now - toldFar > 45_000) { toldFar = now; heard.push(["Nobody's near enough to hear you", null]); }
  return true;
}
function waveNow() {
  const now = Date.now();
  if (!canSpeak() || now - wavedLast < 3000) return;
  wavedLast = now; doing.waveAt = clock; hereCh!.say(WAVE).catch(() => {});
}
const sayText = $("saytext") as HTMLInputElement;
function openSay() {
  if (!canTalk()) return;
  // (nobody's shown the words of someone the island doesn't know yet: said plainly, not left to be found out)
  if (firstJourney) { if (Date.now() - toldRest > 20_000) { toldRest = Date.now(); heard.push(["Once you've rested at a fire, those nearby can hear you", null]); } return; }
  $("saybar").hidden = false; sayText.focus();
}
function shutSay() { if ($("saybar").hidden) return; $("saybar").hidden = true; sayText.blur(); }
$("sayb").onclick = openSay; $("wave").onclick = waveNow;
($("saybar") as HTMLFormElement).onsubmit = e => { e.preventDefault(); if (!sayText.value.trim()) return shutSay(); if (sayAloud(sayText.value)) { sayText.value = ""; shutSay(); } };
// (the arrow doesn't take the typing's place as it's pressed, so pressing it isn't leaving)
$("saybar").querySelector("button")!.addEventListener("mousedown", e => e.preventDefault());
sayText.addEventListener("keydown", e => { if (e.key === "Escape") shutSay(); });
sayText.addEventListener("blur", () => setTimeout(() => { if (document.activeElement !== sayText) $("saybar").hidden = true; }, 150));
// (a button pressed with the mouse or a finger doesn't keep hold of the keyboard afterwards: Enter is for talking, not for pressing it again)
$("hud").addEventListener("click", e => { const a = document.activeElement; if (e.detail > 0 && a instanceof HTMLButtonElement && $("hud").contains(a)) a.blur(); });
// Enter: say something, when there's someone to say it to and nothing else is open
addEventListener("keydown", e => {
  if (e.key !== "Enter" || e.repeat || e.ctrlKey || e.metaKey || e.altKey || !canTalk()) return;
  const t = e.target as HTMLElement | null;
  if (t && /^(INPUT|TEXTAREA|BUTTON|SELECT|A)$/.test(t.tagName)) return;
  if (document.querySelector(".veil:not([hidden])") || !$("card").hidden || !$("looks").hidden) return;
  e.preventDefault(); openSay();
});
// the two buttons are there while there's anyone to wave or talk to
// (a line being typed isn't taken away because the last of them has just walked off)
function talkShown() { const on = canTalk() && !dressing; if ($("talk").hidden === on) $("talk").hidden = !on; if (!canSpeak() || dressing) shutSay(); }
// the camp nearest a place, for saying roughly where someone is
function campNear(x: number, z: number) { let best = 0, d = Infinity; S.theWorld().camps.forEach((c, i) => { const q = toWorld(c.x, c.y), far = Math.hypot(q.x - x, q.y - z); if (far < d) { d = far; best = i; } }); return best; }

// ── everyone else: who's rested here, how far they've come, what they've pinned up ──
let isle: Island | null = null, isleWhole = false, isleBusy = false, isleAt = 0, noteNext = "", tab: "people" | "notes" = "people";
// (a page left open since before the island's rules were last added to: it says so, once when it finds out and again after each rest)
const MOVED_ON = "The island has changed a little since you opened it. Open it again to carry on.";
let toldNewer = false;
function takeIsland(next: Island, whole: boolean) {
  if (whole && isle && isleWhole) tell(isle, next);
  isle = next; isleWhole ||= whole;
  if (next.newer && !toldNewer) { toldNewer = true; heard.push([MOVED_ON, null]); }
  // (whoever has a save here, checked through yet or not: writing one is what it costs to be known)
  rested.clear(); for (const t of next.travellers) rested.add(t.addr);
  if (isleWhole) flora.setNamed(flora.keeps.map(k => cutOn(k, next.memory)?.addr ?? null));
  const them = next.travellers.filter(t => t.addr !== mine);
  others.set(them); camps.setNotes(CAMP_NAMES.map((_, i) => next.notes.filter(n => n.camp === i).length)); syncCamps();
  setText($("count"), String(them.length)); $("count").hidden = !them.length;
  if (!$("island").hidden) drawIsland();
  if (!$("camp").hidden) drawCamp();
}
async function loadIsland() {
  if (isleBusy) return; isleBusy = true;
  try {
    // (the island's history comes a few pages at a time, from the newest back: what's there so far is shown, and it's "whole" when the beginning is reached)
    for (let named = false; ;) {
      const so = await roam.island(isleWhole ? undefined : part => takeIsland(part, false));
      takeIsland(so, so.whole);
      if (!named) { named = true; net.api.tip().then((t: any) => loadNames(net.node, Number(t.height))).then(changed => { if (changed) { others.rename(); if (!$("island").hidden) drawIsland(); } }).catch(() => {}); }
      if (so.whole) break;
      await roam.more(4); await wait(150);
    }
  } catch (e) { console.error(e); }
  isleBusy = false; isleAt = performance.now();
}
// someone's save landed while you were here: a line about it, bottom left, for a few seconds
function tell(prev: Island, next: Island) {
  const was = new Map(prev.travellers.map(t => [t.addr, t.last?.tag]));
  for (const t of next.travellers) {
    if (t.addr === mine || !t.last || was.get(t.addr) === t.last.tag) continue;
    const l = t.last, who = pretty(t.addr);
    heard.push([`${who} ${l.note ? "pinned a note at" : "rested at"} ${CAMP_NAMES[t.you.camp]}`, l.note ? "notes" : "people"]);
    // and what they came back with: a skill mastered, a round number passed, something rare
    const more: string[] = [];
    S.SKILLS.forEach((name, i) => { const a = S.levelOf(l.from.xp[i]), b = S.levelOf(l.you.xp[i]); if (b >= 99 && a < 99) more.push(`${who} has mastered ${name.toLowerCase()}`); else if (Math.floor(b / 10) > Math.floor(a / 10)) more.push(`${who} reached ${name} ${b}`); });
    if ((l.you.mossN ?? 0) > (l.from.mossN ?? 0)) more.push(`${who} ${mossDid(l.you.mossN)}`);
    S.RARES.slice(0, S.FOUND).forEach((r, i) => { if ((l.you.rare >> i & 1) && !(l.from.rare >> i & 1)) more.push(`${who} found ${/^[aeiou]/i.test(r.name) ? "an" : "a"} ${r.name.replace(/^./, c => c.toLowerCase())}`); });
    if (l.you.hat && !l.from.hat) more.push(`${who} fished up the winter hat of ${l.you.hat}`);
    for (const line of more.slice(0, 3)) heard.push([line, "people"]);
  }
  // a stone that's just been given its name
  const cut = new Set<string>();
  for (let k = 0; k < CAMP_NAMES.length + 2; k++) { const f = cutOn(k, next.memory); if (f && !cutOn(k, prev.memory)) cut.add(f.addr); }
  for (const a of cut) heard.push([a === mine ? "A standing stone carries your name now" : `A standing stone carries ${pretty(a)}'s name now`, null]);
}
// said once you're back in play (not behind a loading screen), a line at a time
const heard: [string, "people" | "notes" | null][] = [];
let saidAt = 0;
function say(now: number) {
  if (!playing || loadingOn || !heard.length || now - saidAt < 1400) return;
  const [text, to] = heard.shift()!, el = document.createElement("button");
  saidAt = now; el.type = "button"; el.textContent = text; if (to) el.onclick = () => openIsland(to);
  $("news").insertBefore(el, $("saving")); setTimeout(() => el.remove(), 9000);
}
// ── the standing stones: what the island remembers. One for each camp, with the first to rest there; one
// for the first to bring down a bear; one for the first to master a skill. All of it read off the saves ──
const onDay = (sec: number) => new Date(sec * 1000).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" });
const cutOn = (keeps: number, m = isle?.memory) => !m ? null : keeps < CAMP_NAMES.length ? m.camps[keeps] : keeps === CAMP_NAMES.length ? m.bear : m.master;
const did = (keeps: number) => keeps < CAMP_NAMES.length ? `rested at ${CAMP_NAMES[keeps]}` : keeps === CAMP_NAMES.length ? "brought down a bear" : "mastered a skill";
const deed = (keeps: number, m = isle?.memory) => keeps < CAMP_NAMES.length ? `rest at ${CAMP_NAMES[keeps]}` : keeps === CAMP_NAMES.length ? "bring down a bear" : m?.master ? `master a skill, ${S.SKILLS[m.master.skill].toLowerCase()}` : "master a skill";
function stoneSays(keeps: number): string {
  if (!isle || !isleWhole) return "An old standing stone. The lines cut into it haven't come clear yet.";
  const f = cutOn(keeps), me = f?.addr === mine;
  if (!f) return `A name will be cut here: the first traveller to ${deed(keeps)}. Nobody has yet.`;
  const since = keeps < CAMP_NAMES.length ? (f as unknown as { since: number }).since : -1;
  return `${me ? "You were" : `${pretty(f.addr)} was`} the first to ${deed(keeps)}, on ${onDay(f.time)}.${since < 0 ? "" : since === 0 ? ` Nobody else has${me ? "" : " yet"}.` : since === 1 ? " One other has rested there since." : ` ${since} others have rested there since.`}`;
}
// ── a camp: what you can make at its fire, what's been built there and by whom, and its notes ──
const HAS = S.CAMP_HAS, DOES = ["Hits harder, and truer", "Quicker work with the axe and the pick", "Softer blows, and more heart"], MAKE_ICON = [IC.sword, IC.axe, IC.shield, IC.tonic, IC.pot];
let tabC: "make" | "build" | "notes" = "make", campOpen = 0, campDrawn = "";
const built = [-1, -1, -1, -1, -1];
let builtWhole = false;   // the whole of the island's history has been counted once: from then on a higher stage is news
// what each camp's been given, by everyone: the others as their saves say, you as you stand
const givers = (c: number) => { const m = new Map<string, number>(); for (const t of isle?.travellers ?? []) if (t.addr !== mine && t.you.gave[c]) m.set(t.addr, t.you.gave[c]); const me = (s?.you ?? from).gave[c]; if (me) m.set(mine, me); return [...m].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)); };
function syncCamps() {
  CAMP_NAMES.forEach((name, c) => {
    const g = givers(c), stage = S.campStage(g.reduce((n, x) => n + x[1], 0));
    camps.setBuilt(c, stage, g.length ? capeOf(g[0][0]) : null);
    // something new stands here: say so. (Not on the first look, and not while the island's history is still
    // coming in a few pages at a time: each page can lift what a camp's been given, and that's old news
    // arriving late, not something just built. Someone quick to begin was told of lanterns put up long ago.)
    if (builtWhole && stage > built[c] && playing) { place(`${name} has ${HAS[stage]}`); audio.made(); }
    if (isleWhole || stage > built[c]) built[c] = Math.max(built[c], stage);
  });
  builtWhole ||= isleWhole;
}
const cost = (c: S.Cost, p: S.Player) => S.STUFF.filter(k => c[k]).map(k => `<i class="${p[k] >= c[k]! ? "ok" : "no"}">${BAG_ICON[k]}${c[k]}</i>`).join("");
function drawCamp() {
  if ($("camp").hidden || !s) return;
  const c = campOpen, p = s.you, here = playing && S.atCamp(s) === c, el = $("campbody");
  $("lookb").hidden = !here;
  setText($("ct-build"), CAMP_NAMES[c]);
  for (const t of ["make", "build", "notes"] as const) $(`ct-${t}`).classList.toggle("on", tabC === t);
  let html = "";
  if (tabC === "make") {
    html = [0, 1, 2, 3, 4].map(k => {
      const c2 = S.costOf(p, k), name = k === 4 ? "A cooked meal" : k === 3 ? "Tonic" : S.GEAR[k].steps[Math.min(S.TOP, p.gear[k] + (c2 ? 1 : 0))];
      const under = k === 4 ? `You carry ${p.meals}. Eaten by itself as you go, when you're hurt` : k === 3 ? `You carry ${p.tonics} of ${S.TONIC_MOST}. Drunk by itself when a fight goes badly` : c2 ? DOES[k] : "As good as it gets";
      return `<div class="mk"><span class="mkic">${MAKE_ICON[k]}</span><span class="nm"><b>${name}</b><small>${under}</small></span>${c2 ? `<span class="cost">${cost(c2, p)}</span><button type="button" data-make="${k}"${here && S.canPay(p, c2) ? "" : " disabled"}>${k === 4 ? "Cook" : k === 3 ? "Brew" : "Make"}</button>` : ""}</div>`;
    }).join("") + (here ? "" : `<p class="quiet">Things are made at the fire.</p>`);
  } else if (tabC === "build") {
    const g = givers(c), total = g.reduce((n, x) => n + x[1], 0), stage = S.campStage(total), next = S.CAMP_AT[stage + 1];
    html = `<div class="grow"><b>${next ? `Next: ${HAS[stage + 1]}` : "All built"}</b>${next ? `<div class="meter"><i style="width:${Math.min(100, (total - S.CAMP_AT[stage]) / (next - S.CAMP_AT[stage]) * 100)}%"></i></div><small>${total} of ${next} brought</small>` : `<small>${total} brought in all</small>`}</div>`
      + (here ? S.STUFF.map((k, i) => p[k] ? `<div class="gv"><span class="it">${BAG_ICON[k]}<b>${p[k]}</b></span><span class="gvb">${p[k] > 5 ? `<button type="button" data-give="${i}" data-n="5">Add 5</button>` : ""}<button type="button" data-give="${i}" data-n="${p[k]}">Add ${p[k] > 5 ? "all" : p[k]}</button></span></div>` : "").join("") || `<p class="quiet">Nothing in your pack to build with.</p>` : "")
      + (g.length ? `<p class="quiet flying"><i class="cape" style="background:${capeOf(g[0][0]).getStyle()}"></i>Flying ${g[0][0] === mine ? "your" : `${esc(pretty(g[0][0]))}'s`} colours</p>` + g.slice(0, 6).map(([a, n], i) => `<button type="button" class="trav gave${a === mine ? " me" : ""}" data-who="${a}"><i class="rank">${i + 1}</i><i class="cape" style="background:${capeOf(a).getStyle()}"></i><span class="nm"><b>${esc(pretty(a))}${a === mine ? " <em>you</em>" : ""}</b></span><b class="tot">${n}</b></button>`).join("") : `<p class="quiet">Nobody has built here yet. The pennant flies the colour of whoever builds the most.</p>`);
  } else {
    const notes = (isle?.notes ?? []).filter(n => n.camp === c);
    html = `<button type="button" class="leave" id="leave2"${here ? "" : " disabled"}>${IC.pen}${here ? "Leave a note here" : "Leave a note at this fire"}</button>`
      + notes.map(n => `<div class="note${n.pending ? " coming" : ""}"><p>${esc(n.text)}</p><small><button type="button" data-who="${n.by}">${esc(pretty(n.by))}</button>, ${n.pending ? "on its way" : ago(n.time)}</small></div>`).join("") + (notes.length ? "" : `<p class="quiet">No notes here yet.</p>`);
  }
  // (only when it's changed: a button swapped out from under a finger misses the tap)
  if (html !== campDrawn) { campDrawn = html; el.innerHTML = html; }
}
function openCamp(t: typeof tabC, c: number) { if (c < 0) return; tabC = t; campOpen = c; $("island").hidden = true; $("who").hidden = true; $("camp").hidden = false; drawCamp(); }
for (const t of ["make", "build", "notes"] as const) $(`ct-${t}`).onclick = () => { tabC = t; drawCamp(); };
$("campbody").onclick = e => {
  const b = (e.target as HTMLElement).closest("[data-make], [data-give], [data-who], #leave2") as HTMLElement | null; if (!b || (b as HTMLButtonElement).disabled) return;
  if (b.id === "leave2") openNote();
  else if (b.dataset.who) showWho(b.dataset.who);
  else if (!playing || !s) return;
  else if (b.dataset.make) pending.push({ t: 0, k: "make", what: +b.dataset.make });
  else pending.push({ t: 0, k: "give", what: +b.dataset.give!, n: +b.dataset.n! });
};
const hereNear = (addr: string) => { const q = others.where(addr); return q ? `, near ${CAMP_NAMES[campNear(q.x, q.z)]}` : ""; };
const lv = (p: S.Player) => SKILL_IX.map(i => `<span>${SKILL_ICON[i]}${S.levelOf(p.xp[i])}</span>`).join("");
function drawIsland() {
  $("tab-people").classList.toggle("on", tab === "people"); $("tab-notes").classList.toggle("on", tab === "notes");
  const el = $("isle"), here = !!s && playing && S.atCamp(s) >= 0;
  if (!isle) { el.innerHTML = `<p class="quiet">Looking over the island</p>`; return; }
  if (tab === "people") {
    el.innerHTML = isle.travellers.map((t, i) => `<button type="button" class="trav${t.addr === mine ? " me" : ""}" data-who="${t.addr}"><i class="rank">${i + 1}</i><i class="cape" style="background:${capeOf(t.addr).getStyle()}"></i><span class="nm"><b>${esc(pretty(t.addr))}${t.addr === mine ? " <em>you</em>" : others.isHere(t.addr) ? ` <em>here now${hereNear(t.addr)}</em>` : ""}</b><small>${t.days === 1 ? "1 day" : `${t.days} days`}. ${CAMP_NAMES[t.you.camp]}, ${ago(t.time)}</small></span><span class="lv">${lv(t.you)}</span><b class="tot">${totalLevel(t.you)}</b></button>`).join("")
      + (isle.travellers.some(t => t.addr === mine) ? "" : `<p class="quiet">${isle.travellers.length ? "Rest at a fire and you'll be here too." : "Nobody has rested here yet. Rest at a fire and you'll be the first."}</p>`);
  } else {
    el.innerHTML = `<button type="button" class="leave" id="leave"${here ? "" : " disabled"}>${IC.pen}${here ? "Leave a note here" : "Leave a note at any fire"}</button>`
      + isle.notes.map(n => `<div class="note${n.pending ? " coming" : ""}"><p>${esc(n.text)}</p><small><button type="button" data-who="${n.by}">${esc(pretty(n.by))}</button> at ${CAMP_NAMES[n.camp]}, ${n.pending ? "on its way" : ago(n.time)}</small></div>`).join("")
      + (isle.notes.length ? "" : `<p class="quiet">No notes yet.</p>`);
  }
}
function openIsland(t: "people" | "notes") { tab = t; $("who").hidden = true; $("island").hidden = false; drawIsland(); }
function showWho(addr: string, echo = false) {
  const t = isle?.travellers.find(x => x.addr === addr), about = addr !== mine && others.isHere(addr);
  // (someone who's here and hasn't rested anywhere yet: there's nothing known of them but that)
  if (!t) { if (about) heard.push([`${pretty(addr)} has only just come to the island`, null]); return; }
  const note = isle!.notes.find(n => n.by === addr && !n.pending);
  ($("whodot") as HTMLElement).style.background = capeOf(addr).getStyle(); setText($("whoname"), pretty(addr));
  $("wholv").innerHTML = `<b>${totalLevel(t.you)}</b>${lv(t.you)}`;
  setText($("whowhere"), addr === mine ? `You last rested at ${CAMP_NAMES[t.you.camp]}, ${ago(t.time)}.` : about ? `On the island right now. Last rested at ${CAMP_NAMES[t.you.camp]}, ${ago(t.time)}.` : echo ? `This is their last journey, playing over. They rested at ${CAMP_NAMES[t.you.camp]} ${ago(t.time)}.` : `Resting at ${CAMP_NAMES[t.you.camp]}. Came in ${ago(t.time)}.`);
  const kit = [...S.GEAR.map((g, k) => t.you.gear[k] ? g.steps[t.you.gear[k]] : ""), t.you.hat ? `Winter hat of ${t.you.hat}` : "", masteryOf(t.you.xp)?.name ?? "", ...raresOf(t.you.rare ?? 0, t.nth)].filter(Boolean), gave = t.you.gave.reduce((a, b) => a + b, 0);
  setText($("whokit"), [kit.length ? `${kit.join(", ")}.` : "", gave ? `Has brought ${gave} to build the camps.` : ""].filter(Boolean).join(" ")); $("whokit").hidden = !kit.length && !gave;
  const stones = isleWhole ? firstsOf(addr, isle!.memory).length : 0, seen = t.you.mossN ?? 0;
  setText($("whodays"), `${addr === mine ? "You've" : "Has"} rested on the island on ${t.days === 1 ? "one day" : `${t.days} different days`}.${stones ? ` ${addr === mine ? "Your name is" : "Named"} on ${stones === 1 ? "a standing stone" : `${["", "", "two", "three", "four", "five", "six", "seven"][stones]} standing stones`}.` : ""}${seen ? ` ${addr === mine ? "You've" : "Has"} sent Old Mossback back to sleep ${seen === 1 ? "once" : seen === 2 ? "twice" : `${seen} times`}.` : ""}`);
  $("whonote").hidden = !note; if (note) setText($("whonote"), note.text);
  // (someone here now can be stopped being heard, and heard again: kept in this browser, and nobody's told)
  const mb = $("whomute"); mb.hidden = addr === mine || !(about || muted.has(addr)); setText(mb, muted.has(addr) ? "Hear them again" : "Stop hearing them");
  mb.onclick = () => { if (muted.has(addr)) muted.delete(addr); else { muted.add(addr); others.hush(addr); } put("roam.muted", [...muted].slice(-500)); showWho(addr, echo); };
  $("island").hidden = true; $("camp").hidden = true; $("who").hidden = false;
}
function openNote() { if (!s || !playing || S.atCamp(s) < 0) return; $("island").hidden = true; $("camp").hidden = true; ($("notetext") as HTMLTextAreaElement).value = noteNext; $("note").hidden = false; setTimeout(() => $("notetext").focus(), 50); }
$("isleb").onclick = () => openIsland(tab);
$("tab-people").onclick = () => { tab = "people"; drawIsland(); }; $("tab-notes").onclick = () => { tab = "notes"; drawIsland(); };
$("isle").onclick = e => { const b = (e.target as HTMLElement).closest("[data-who], #leave") as HTMLElement | null; if (!b) return; if (b.id === "leave") openNote(); else showWho(b.dataset.who!); };
for (const id of ["island", "who", "note", "camp"]) $(id).addEventListener("click", e => { if (e.target === $(id) || (e.target as HTMLElement).closest("[data-close]")) $(id).hidden = true; });
$("campb").onclick = () => { if (s) openCamp(tabC, S.atCamp(s)); };
$("notepin").onclick = () => { noteNext = tidyNote(($("notetext") as HTMLTextAreaElement).value); $("note").hidden = true; if (noteNext && playing && s && S.atCamp(s) >= 0) pending.push({ t: 0, k: "save" }); };
($("notetext") as HTMLTextAreaElement).maxLength = NOTE_MAX;
$("save").onclick = () => { if (playing && s) pending.push({ t: 0, k: "save" }); };
const drawToggles = () => { $("sound").classList.toggle("off", !audio.on); ($("tsound") as HTMLInputElement).checked = audio.on; ($("tmusic") as HTMLInputElement).checked = audio.music; };
$("sound").onclick = () => { audio.setOn(!audio.on); drawToggles(); };
// ── how you look (look.ts): yours to choose when you first arrive, and again at any fire. The choosing is
// done on you, where you stand: the camera comes round to your face, and whatever's picked is on you at
// once. It's written with your next rest, and from then on it's how everyone sees you ──
const lookSlot = `roam.look.${mine}`, lookedSlot = `roam.looked.${mine}`;
let lookSaid: number | undefined;                                     // as your newest save says (none: as you always were)
let lookNext = get<{ look: number | null } | null>(lookSlot, null);   // chosen since, and not yet in a save
const lookCode = () => lookNext ? lookNext.look ?? undefined : lookSaid;
const wearLook = () => you.look(lookOf(mine, lookCode()));
let dressing = false, dressFace = 0, draft: Look = lookOf(mine);
function drawLooks() {
  const row = (name: string, k: keyof Look, opts: string[], sw = false) => `<div class="lk"><span>${name}</span><div class="opts${sw ? " sw" : ""}">${opts.map((o, i) => `<button type="button" data-k="${k}" data-v="${i}"${draft[k] === i ? ` class="on"` : ""}${sw ? ` style="background:${o}" aria-label="${name} ${i + 1}"` : ""}>${sw ? "" : o}</button>`).join("")}</div></div>`;
  $("lookrows").innerHTML = row("Build", "build", BUILDS) + row("Hair", "hair", HAIRS) + row("Colour", "tone", TONES, true) + row("Beard", "beard", BEARDS) + row("Skin", "skin", SKINS, true);
}
// A way to look at you from, close and low, with nothing standing in between: of the ways round you, the
// one with the most room along it (trees, a shelter, a cabin, a fire, rising ground), leaning toward where
// the camera already is
function clearWay(yaw0: number) {
  // (on a narrow screen the choices take the lower half, so the camera stands further back to fit you in above them)
  const p = youAt(alpha), w = S.theWorld(), far = innerWidth < 760 ? 9.5 : 6.5, things: [number, number, number][] = [];
  // a camp's fire, its pennant, its sign and its board, and whoever's sat round it
  camps.at.forEach((f, c) => { const l = layoutOf(c); things.push([f.x, f.z, 0.9], [f.x + 1.05, f.z - 0.9, 0.7], [f.x + l.sign[0], f.z + l.sign[1], 1], [f.x + l.board[0], f.z + l.board[1], 1.1], ...l.seats.map(q => [f.x + q[0], f.z + q[1], 0.7] as [number, number, number])); });
  for (const t of w.trees) { const x = t.x + 0.5 - S.W / 2, z = t.y + 0.5 - S.H / 2; if ((x - p.x) ** 2 + (z - p.z) ** 2 < 196) things.push([x, z, t.big ? 2.5 : 1.7]); }
  for (let ty = Math.max(0, Math.floor(p.z + S.H / 2) - 10); ty < Math.min(S.H, Math.floor(p.z + S.H / 2) + 11); ty++) for (let tx = Math.max(0, Math.floor(p.x + S.W / 2) - 10); tx < Math.min(S.W, Math.floor(p.x + S.W / 2) + 11); tx++) if (w.plot[ty * S.W + tx]) things.push([tx + 0.5 - S.W / 2, ty + 0.5 - S.H / 2, 1.5]);
  const room = (yaw: number) => {
    const dx = Math.sin(yaw), dz = Math.cos(yaw); let least = 9;
    for (const [x, z, r] of things) { const t = Math.max(0, Math.min(far, (x - p.x) * dx + (z - p.z) * dz)); least = Math.min(least, Math.hypot(p.x + dx * t - x, p.z + dz * t - z) - r); }
    for (let i = 1; i <= 8; i++) { const d = far * i / 8; if (heightAt(p.x + dx * d, p.z + dz * d) + 0.35 > p.y + 0.95 + Math.sin(0.13) * d) least = Math.min(least, -2); }
    return least;
  };
  let best = yaw0, most = -99;
  for (let k = 0; k < 24; k++) { const turn = (k % 2 ? 1 : -1) * Math.ceil(k / 2) * (Math.PI / 12), score = Math.min(1, room(yaw0 + turn)) - Math.abs(turn) * 0.1; if (score > most) { most = score; best = yaw0 + turn; } }
  return best;
}
function openLooks(first = false) {
  if (!s || dressing || dead || !playing) return;
  draft = { ...lookOf(mine, lookCode()) }; dressing = true; cam.yaw = dressFace = clearWay(cam.yaw); pending = [];
  for (const id of ["camp", "island", "who", "note", "card"]) $(id).hidden = true;
  shut();
  setText($("lookh"), first ? "This is you" : "How you look");
  setText($("looksay"), first ? "Change anything you like. You can again at any fire." : "It's kept the next time you rest.");
  setText($("lookdone"), first ? "Set out" : "Done");
  drawLooks(); $("looks").hidden = false; $("hud").classList.add("away");
}
$("lookrows").onclick = e => { const b = (e.target as HTMLElement).closest("[data-k]") as HTMLElement | null; if (!b) return; draft = { ...draft, [b.dataset.k!]: +b.dataset.v! }; you.look(draft); drawLooks(); audio.tap(); };
$("lookdone").onclick = () => {
  const keep = lookToKeep(mine, draft);
  if (keep !== lookCode()) { lookNext = { look: keep ?? null }; put(lookSlot, lookNext); }
  put(lookedSlot, 1); wearLook();
  dressing = false; $("looks").hidden = true; $("hud").classList.remove("away");
};
$("lookb").onclick = () => openLooks();

// ── keeping your traveller: a copy of them saved as a file, and a saved copy brought back. They live in
// this browser and nowhere else, so this is the only way to carry on from another, or after this one's
// been cleared. (Under Doorway there's nothing to keep here: it holds them itself) ──
function drawKeep(o: { said?: string; ask?: { code: string; who: string } } = {}) {
  const el = $("keep"); el.hidden = !!me.doorway; if (me.doorway) return;
  if (o.ask) {
    const { code, who } = o.ask;
    el.innerHTML = `<p><b>${esc(who)}</b> is in that file. Bringing them back puts them in place of the traveller in this browser, so save a copy of this one first if you want to keep it.</p><div class="keepb"><button type="button" class="go" data-k="yes">Bring back ${esc(who)}</button><button type="button" data-k="no">Not now</button></div>`;
    el.querySelector<HTMLElement>("[data-k=yes]")!.onclick = () => { try { me.restore(code); location.reload(); } catch { drawKeep({ said: "That file isn't a saved copy." }); } };
    el.querySelector<HTMLElement>("[data-k=no]")!.onclick = () => drawKeep();
    return;
  }
  el.innerHTML = `<p>${esc(o.said ?? "Your traveller lives in this browser only. Save a copy to keep them safe, or to carry on from somewhere else.")}</p><div class="keepb"><button type="button" data-k="save">Save a copy</button><button type="button" data-k="load">Bring back a saved copy</button></div>`;
  el.querySelector<HTMLElement>("[data-k=save]")!.onclick = () => saveCopy(me, { who: "Your traveller", game: "Fathom", file: "fathom-traveller.txt", where: "tap the question mark" });
  el.querySelector<HTMLElement>("[data-k=load]")!.onclick = () => {
    const input = document.createElement("input"); input.type = "file"; input.accept = ".txt,text/plain";
    input.onchange = async () => {
      const f = input.files?.[0]; if (!f) return;
      try {
        const code = (await f.text()).match(/0x[0-9a-fA-F]{64}|\b[0-9a-fA-F]{64}\b/)?.[0]; if (!code) throw new Error();
        const addr = keyFromPrivate(hexToBytes(code)).addr20.toLowerCase();
        if (addr === mine) drawKeep({ said: "That's the traveller who's already here." }); else drawKeep({ ask: { code, who: pretty(addr) } });
      } catch { drawKeep({ said: "That file isn't a saved copy." }); }
    };
    input.click();
  };
}
drawKeep();
$("help").onclick = () => { $("card").hidden = !$("card").hidden; if (!$("card").hidden) drawKeep(); };
$("card").onclick = e => { if (e.target === $("card") || (e.target as HTMLElement).id === "cardclose") $("card").hidden = true; };
$("tsound").onchange = () => { audio.setOn(($("tsound") as HTMLInputElement).checked); drawToggles(); };
$("tmusic").onchange = () => { audio.setMusic(($("tmusic") as HTMLInputElement).checked); drawToggles(); };
drawToggles();

// ── the loop: the world at 20 ticks a second, drawn as often as the screen allows ──
let last = performance.now(), acc = 0, kept = 0, placed = 0, slow = 0, frames = 0;
const forceTod = param.has("tod") ? +param.get("tod")! : undefined;
const being: Being = { moving: false, speed: 0, heading: 0, attackAt: 0, hurtAt: 0, deadAt: 0, hp: 1, alert: false };
function frame(now: number) {
  const dt = Math.min(0.1, (now - last) / 1000); last = now; clock += dt; G.time.value = clock;
  if (dead) dying();
  if (s && playing && !dead) {
    acc += dt * 1000;
    while (acc >= 1000 / S.TPS) { tick(); acc -= 1000 / S.TPS; if (!playing || dead) break; }
    alpha = acc / (1000 / S.TPS);
    if (now - kept > 2000) { kept = now; keepLive(); }
  }
  for (let i = later.length - 1; i >= 0; i--) if (clock >= later[i].at) { later[i].run(); later.splice(i, 1); }
  const st = sky.update(cam.at, Date.now(), forceTod);
  renderer.toneMappingExposure = st.exposure;
  land.update(st); flora.update(clock, s, st.night); life.update(clock, st, cam.at); snowfall(clock, cam.at); ships.update(Date.now() / 1000 + shipClock, st);
  sights.update(Date.now() / 1000 + sightClock, dt, st, camera.position, cam.at, s && !dead ? youAt(alpha) : null, !playing || loadingOn);
  const fireDist = camps.update(clock, st.night, cam.at);
  // the cathedral: within its walls, what stands between the eye and you isn't drawn; and the lodge, once walked to, opens
  {
    const p = s && !dead ? youAt(alpha) : null, tx = p ? Math.floor(p.x + S.W / 2) : -1, ty = p ? Math.floor(p.z + S.H / 2) : -1;
    minster.update(dt, !!p && cam.wide < 0.5 && insideAt(tx, ty));
    if (p && playing && s) {
      const on = onGround(tx, ty); if (on && !wasOnGround) place("The Cathedral"); wasOnGround = on;
      // (a few ticks after the tap, so the walk has begun; then, when it's over, if it ended at the lodge)
      if (lodgeWanted && (s.tick < lodgeTick || s.tick > lodgeTick + 4) && !s.path.length) { lodgeWanted = false; if (lodgeNear()) openLay(); }
    }
  }
  if (s) {
    syncFoes();
    // (while a save is on its way the world is held still: you're not walking, you've sat down by the fire)
    const ss = s, p = dead ? dead.where.clone() : youAt(alpha), moving = playing && !dead && (ss.x !== ss.px || ss.y !== ss.py), camp = dead ? -1 : S.atCamp(ss);
    you.root.position.copy(p); G.player.value.copy(p); you.wear(ss.you.gear, ss.you.hat, capeShown(ss.you.xp, 7), rareShown(ss.you.rare, 5));
    doing.moving = moving; doing.resting = camp >= 0 && !dressing; doing.settle = saving; doing.action = "idle"; doing.beat = 1;
    if (moving) doing.heading = Math.atan2(ss.x - ss.px, ss.y - ss.py);
    // stopped by a fire with nothing to do: turn to face it
    else if (camp >= 0 && (saving || (!ss.task && !ss.path.length))) { const f = camps.at[camp], dx = f.x - p.x, dz = f.z - p.z; if (dx * dx + dz * dz > 0.2) doing.heading = Math.atan2(dx, dz); }
    let aim: Parameters<typeof fx.target>[0] = null;
    if (ss.task) {
      const [gx, gy, reach] = S.targetOf(ss, ss.task), g = at3(gx, gy), near = (gx - ss.x) ** 2 + (gy - ss.y) ** 2 <= (reach * 1.05) ** 2;
      if (!moving) doing.heading = Math.atan2(g.x - p.x, g.z - p.z);
      if (near && !moving) {
        doing.action = ss.task.kind;
        doing.beat = ss.task.kind === "chop" || ss.task.kind === "mine" ? ((ss.work % S.strokeOf(ss.you)) + alpha) / S.strokeOf(ss.you) : ss.task.kind === "fish" ? ((ss.work % 46) + alpha) / 46 : ss.task.kind === "fight" ? Math.max(0, Math.min(1, 1 - (ss.cool - alpha) / 14)) : 1;
      }
      aim = { at: ss.task.kind === "mine" ? flora.veinAt(ss.task.id) : ss.task.kind === "fish" ? flora.spotAt(ss.task.id) : g, hostile: ss.task.kind === "fight", size: ss.task.kind === "fight" ? (ss.foes[ss.task.id].kind === "troll" ? 3.3 : (foes.get(ss.task.id)?.tall ?? 1) * 1.1) : ss.task.kind === "fish" ? 1.45 : ss.task.kind === "chop" || ss.task.kind === "mine" ? 1.25 : 0.8 };
    }
    fx.target(aim);
    // (choosing how you look: stood facing where the camera was when the choosing began)
    if (dressing && !moving) doing.heading = dressFace;
    // fishing: a float out on the rings, nodding
    const out = ss.task?.kind === "fish" && doing.action === "fish"; bobber.visible = out; if (out) { const q = flora.spotAt(ss.task!.id); bobber.position.set(q.x, 0.06 + Math.sin(clock * 2.3) * 0.025 - (doing.beat > 0.9 ? 0.06 : 0), q.z); }
    sayHere(ss, p, moving, camp, now); sayArrived(now); talkShown();
    you.animate(doing, clock, dt, () => { if (!playing) return; const sand = kindAt(p.x, p.z) === S.T.Sand; audio.step(sand); fx.bits(p.clone().setY(p.y + 0.05), { n: 2, colors: sand ? ["#e2cb93", "#cdb680"] : ["#9db86a", "#8a7a55"], speed: 0.5, up: 0.5, size: 0.1, life: 0.45, gravity: 1.5 }); });
    // them
    const safe = doing.resting; let fighting = 0;
    for (const f of ss.foes) {
      if (f.kind === "troll") continue;
      const m = foes.get(f.id)!, pr = prev.get(f.id) ?? [f.x, f.y], q = toWorld(pr[0] + (f.x - pr[0]) * alpha, pr[1] + (f.y - pr[1]) * alpha);
      const dx = p.x - q.x, dz = p.z - q.y, far = Math.abs(dx) + Math.abs(dz);
      m.root.visible = far < 44 && (!m.deadAt || clock - m.deadAt < 1.6); m.bar.visible = false;
      if (!m.root.visible) continue;
      const y = heightAt(q.x, q.y), mv = pr[0] !== f.x || pr[1] !== f.y, k = S.KINDS[f.kind];
      m.root.position.set(q.x, y, q.y);
      being.alert = !f.dead && !safe && (far < k.sense || (ss.task?.kind === "fight" && ss.task.id === f.id));
      if (mv) m.heading = Math.atan2(f.x - pr[0], f.y - pr[1]); else if (being.alert || far < 2.5) m.heading = Math.atan2(dx, dz);
      being.moving = mv && !f.dead; being.speed = Math.hypot(f.x - pr[0], f.y - pr[1]) / S.U * S.TPS; being.heading = m.heading; being.attackAt = m.attackAt; being.hurtAt = m.hurtAt; being.deadAt = m.deadAt; being.hp = f.hp / k.hp;
      m.animate(being, clock, dt);
      if (m.bar.visible) { m.bar.position.set(q.x, y + m.tall + 0.45, q.y); m.bar.quaternion.copy(camera.quaternion); }
      if (being.alert && far < 4) fighting = 1;
    }
    if (mossNow(ss, p, dt)) fighting = 1;
    // the air around you, a couple of times a second
    if (now - placed > 500) {
      placed = now; const { tx, ty } = { tx: Math.floor(p.x + S.W / 2), ty: Math.floor(p.z + S.H / 2) }, w = S.theWorld();
      let trees = 0; for (let j = -3; j <= 3; j++) for (let i = -3; i <= 3; i++) { const x = tx + i, y = ty + j; if (x >= 0 && y >= 0 && x < S.W && y < S.H && w.treeAt[y * S.W + x] >= 0) trees++; }
      audio.place({ shore: Math.max(0, 1 - waterNear(p.x, p.z) / 9), woods: Math.min(1, trees / 10), fire: Math.max(0, 1 - fireDist / 7), night: st.night, fight: fighting, winter: G.snow.value > 0.5 ? 1 : 0 });
    }
  } else audio.place({ night: st.night, winter: G.snow.value > 0.5 ? 1 : 0 });
  hurtFlash = Math.max(0, hurtFlash - dt * 2.2);
  if (s) $("hurt").style.opacity = String(Math.min(1, hurtFlash * 0.75 + (s.you.hp / S.maxHp(s.you) < 0.35 ? 0.3 + Math.sin(clock * 5) * 0.12 : 0)));
  // size
  const cw = canvas.clientWidth, ch = canvas.clientHeight, pr = renderer.getPixelRatio();
  if (canvas.width !== Math.round(cw * pr) || canvas.height !== Math.round(ch * pr)) { renderer.setSize(cw, ch, false); composer.setPixelRatio(pr); composer.setSize(cw, ch); camera.aspect = cw / ch; camera.fov = cw < ch ? 48 : 40; camera.updateProjectionMatrix(); }
  placeCamera(dt);
  camera.updateMatrixWorld();
  others.update(Date.now(), clock, dt, camera, cam.at, cw, ch, s && playing ? you.root.position : null, doing.resting && !doing.moving && doing.action === "idle");
  if (playing && now - isleAt > 75_000 && isleAt) loadIsland();
  say(now);
  fx.update(dt, clock, camera, ch * pr);
  // the words over people
  for (let i = floats.length - 1; i >= 0; i--) {
    const f = floats[i], age = (clock - f.born) / f.life;
    if (age > 1) { f.el.remove(); floats.splice(i, 1); continue; }
    const v = f.at.clone().setY(f.at.y + age * 0.9).project(camera), pop = age < 0.12 ? 0.5 + age * 5.5 : age < 0.2 ? 1.16 - (age - 0.12) * 2 : 1;
    f.el.style.transform = `translate(${(v.x * 0.5 + 0.5) * cw}px, ${(-v.y * 0.5 + 0.5) * ch}px) translate(-50%, -50%) scale(${pop})`;
    f.el.style.opacity = String(Math.min(1, (1 - age) * 3));
  }
  if (loadingOn) {
    ($("bar").firstElementChild as HTMLElement).style.width = `${Math.min(96, (1 - Math.exp(-(performance.now() - barT0) / barExpect * 1.7)) * 100)}%`;
    if (performance.now() - hintAt > 7500) showHint();
  }
  // treetops between the camera and you open up
  if (s && cam.wide < 0.5) {
    const v = (spy !== null ? cam.at.clone().setY(cam.at.y - 0.8) : you.root.position.clone()), vv = v.setY(v.y + 0.9).clone().project(camera);
    G.seeAt.value.set((vv.x * 0.5 + 0.5) * cw * pr, (vv.y * 0.5 + 0.5) * ch * pr);
    G.seeDepth.value = -v.applyMatrix4(camera.matrixWorldInverse).z; G.seeR.value = Math.min(cw, ch) * pr * 0.17 * (1 - cam.wide * 2);
  } else G.seeR.value = 0;
  if (Q.bloom) composer.render(dt); else renderer.render(scene, camera);
  // can't keep up? draw a little less, a step at a time
  if (!Q.locked && playing && !document.hidden) {
    slow += dt; frames++;
    if (frames >= 150) { if (slow / frames > 0.031) lighten(); slow = 0; frames = 0; }
  }
  requestAnimationFrame(frame);
}
function lighten() {
  const step = Q.steps++;
  if (step === 0 && Q.pr > 1) { Q.pr = Math.max(1, Q.pr - 0.5); renderer.setPixelRatio(Q.pr); }
  else if (step <= 1) flora.setGrass(0.5);
  else if (step === 2) Q.bloom = false;
  else if (step === 3) { sky.sun.castShadow = false; flora.setGrass(0.3); }
  else if (step === 4) { Q.pr = 0.75; renderer.setPixelRatio(Q.pr); }
}
// for looking closely while building it (?debug)
if (param.has("debug") || (globalThis as any).fathomShow?.debug) (window as any).roam = { minster, loadStones, get s() { return s; }, S, cam, camera, THREE, renderer, scene, composer, toWorld, heightAt, canvas, foes, fallen, toast, fx, others, camps, flora, what, news, pick, doing, get isle() { return isle; }, net: roam, toolCursors, passage, shipClock, get wroteIn() { return wroteIn; }, loadIsland, openIsland, showWho, get clock() { return clock; }, watch: (id: number | null) => { spy = id; }, gaze: (v: THREE.Vector3 | null) => { gaze = v; }, push: (e: S.Ev) => pending.push(e), you, openLooks, sights, sightsOf, whaleOf, stagOf, sightClock, get look() { return lookCode(); }, sayAloud, waveNow, openSay, muted, rested, canTalk, get aside() { return aside; }, get playing() { return playing; }, get first() { return firstJourney; }, moss, hud, mossSays };
requestAnimationFrame(frame);
loadStones();
open();
