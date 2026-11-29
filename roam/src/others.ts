// Other travellers, seen on the island. Nobody is here at the same moment as you: what's kept is each
// one's saves, and a save holds everything they did since the one before. So a traveller is shown the
// two ways their saves allow:
//   resting   sat by the fire they last saved at. That's where they are, until they come back
//   an echo   their last journey, played again from its inputs, where and as it happened: a fainter
//             figure out walking, chopping, fighting, round and round with a pause between
// Where in its round an echo is comes from the clock and who they are, so everyone looking at the
// island sees the same figure in the same place. Only the most recent travellers are shown.
import * as THREE from "three";
import * as S from "./sim";
import { person, type Doing } from "./actors";
import { layoutOf } from "./camp";
import { heightAt, toWorld, tileCentre } from "./land";
import type { Traveller } from "./net";
import { capeShown } from "./capes";
import { rareShown } from "./goals";
import { lookOf } from "./look";

const PAUSE = 40;                       // seconds an echo is gone between rounds
const LONGEST = 6 * 60 * S.TPS;         // of a long journey, only its last six minutes are walked again
const SAT = 14, ECHOES = 6, NEAR = 24, FAR = 48;
const CATCH = 400;                      // ticks a frame, between all the echoes, spent catching one up to where it should be
type Fig = { fig: ReturnType<typeof person>; d: Doing; label: HTMLElement; shown: number; at: THREE.Vector3; named: boolean; sx: number; sy: number; sz: number; dim: number };
type Other = {
  t: Traveller; rest: Fig; echo: Fig | null; seat: [number, number, number] | null;
  s: S.Session | null; ev: number; tag: string; first: number; span: number; round: number; off: number;
};
const hashOf = (a: string) => { let h = 7; for (const c of a) h = (h * 31 + c.charCodeAt(0)) >>> 0; return h; };
const still = (): Doing => ({ moving: false, action: "idle", beat: 1, swings: 0, pickAt: -10, hurtAt: -10, cheerAt: -10, resting: false, heading: 0 });

export function makeOthers(scene: THREE.Scene, o: { layer: HTMLElement; name: (addr: string) => string; tap: (addr: string, echo: boolean) => void }) {
  const all = new Map<string, Other>(), w = S.theWorld(), v = new THREE.Vector3(), seen: Fig[] = [], placed: [number, number, number][] = [];
  function figure(addr: string, ghost: boolean): Fig {
    const fig = person(addr, { ghost }), label = document.createElement("button");
    label.className = ghost ? "name echo" : "name"; label.type = "button"; label.hidden = true; label.onclick = () => o.tap(addr, ghost); o.layer.appendChild(label);
    fig.root.userData.other = addr; fig.root.userData.echo = ghost; fig.fade(0); scene.add(fig.root);
    return { fig, label, d: still(), shown: 0, at: new THREE.Vector3(), named: false, sx: 0, sy: 0, sz: 0, dim: 1 };
  }
  const drop = (f: Fig | null) => { if (!f) return; scene.remove(f.fig.root); f.fig.dispose(); f.label.remove(); };
  const journey = (x: Other) => {
    const l = x.t.last; x.tag = l?.tag ?? ""; x.s = null; x.ev = 0;
    x.span = l ? Math.min(l.ticks, LONGEST) : 0; x.first = l ? l.ticks - x.span : 0; x.round = PAUSE + x.span / S.TPS;
  };
  // who's shown: the most recent. Where each sits: by the fire they saved at, first come first sat
  function set(list: Traveller[]) {
    const recent = [...list].sort((a, b) => b.time - a.time), pick = recent.slice(0, SAT), keep = new Set(pick.map(t => t.addr)), walkers = new Set(recent.slice(0, ECHOES).map(t => t.addr));
    for (const [a, x] of all) if (!keep.has(a)) { drop(x.rest); drop(x.echo); all.delete(a); }
    for (const t of pick) {
      let x = all.get(t.addr);
      if (!x) { x = { t, rest: figure(t.addr, false), echo: null, seat: null, s: null, ev: 0, tag: "", first: 0, span: 0, round: PAUSE, off: hashOf(t.addr) % 86400 }; all.set(t.addr, x); journey(x); }
      x.t = t; if ((t.last?.tag ?? "") !== x.tag) journey(x);
      x.rest.fig.wear(t.you.gear, t.you.hat, capeShown(t.you.xp, hashOf(t.addr)), rareShown(t.you.rare ?? 0, hashOf(t.addr)));
      const walks = walkers.has(t.addr) && !!t.last;
      if (walks && !x.echo) x.echo = figure(t.addr, true); else if (!walks && x.echo) { drop(x.echo); x.echo = null; x.s = null; }
      // as they've chosen to look (look.ts), by the fire and out walking
      x.rest.fig.look(lookOf(t.addr, t.look)); x.echo?.fig.look(lookOf(t.addr, t.look));
    }
    const sat = new Map<number, number>();
    for (const x of [...all.values()].sort((a, b) => a.t.time - b.t.time || (a.t.addr < b.t.addr ? -1 : 1))) { const c = Math.min(x.t.you.camp, w.camps.length - 1), k = sat.get(c) ?? 0; x.seat = layoutOf(c).seats[k] ?? null; sat.set(c, k + 1); }
    rename();
  }
  function rename() { for (const x of all.values()) { const n = o.name(x.t.addr); x.rest.label.textContent = n; if (x.echo) x.echo.label.textContent = n; } }

  function update(nowMs: number, clock: number, dt: number, camera: THREE.Camera, focus: THREE.Vector3, cw: number, ch: number) {
    let spare = CATCH; seen.length = 0;
    for (const x of all.values()) {
      // by the fire
      let want = 0;
      if (x.seat) {
        const c = w.camps[Math.min(x.t.you.camp, w.camps.length - 1)], f = tileCentre(c.x, c.y), px = f.x + x.seat[0], pz = f.y + x.seat[1], d = x.rest.d;
        x.rest.at.set(px, heightAt(px, pz) + x.seat[2], pz);
        d.resting = true; d.perch = x.seat[2] > 0 ? 1 : 0; d.heading = Math.atan2(-x.seat[0], -x.seat[1]);
        want = 1;
      }
      show(x.rest, want, true, clock, dt, camera, focus, cw, ch);
      // out walking: the journey, a tick at a time, kept in step with the clock
      const l = x.t.last, e = x.echo;
      if (!e || !l) continue;
      const round = x.round, at = ((nowMs / 1000 + x.off) % round + round) % round, d = e.d;
      want = 0;
      if (at < PAUSE) {
        // gone for a moment. A little before coming back, the journey is run forward to where it's picked up
        if (PAUSE - at < 14) { if (!x.s || x.s.tick > x.first) { x.s = S.start(l.from, l.seed, l.winter, l.rules); x.ev = 0; } spare -= run(x, x.first, spare); }
      } else {
        const t = (at - PAUSE) * S.TPS, tick = x.first + Math.floor(t), a = t % 1;
        if (!x.s || x.s.tick > tick + 1) { x.s = S.start(l.from, l.seed, l.winter, l.rules); x.ev = 0; }
        spare -= run(x, tick + 1, Math.max(spare, 4), tick + 1 - x.s.tick <= 3 ? clock : undefined);
        if (x.s.tick === tick + 1) {
          const es = x.s, p = toWorld(es.px + (es.x - es.px) * a, es.py + (es.y - es.py) * a), moving = es.x !== es.px || es.y !== es.py;
          e.at.set(p.x, heightAt(p.x, p.y), p.y); e.fig.wear(es.you.gear, es.you.hat, capeShown(es.you.xp, hashOf(x.t.addr)), rareShown(es.you.rare ?? 0, hashOf(x.t.addr)));
          d.moving = moving; d.resting = S.atCamp(es) >= 0; d.action = "idle"; d.beat = 1;
          if (moving) d.heading = Math.atan2(es.x - es.px, es.y - es.py);
          if (es.task && !moving) {
            const [gx, gy, reach] = S.targetOf(es, es.task), g = toWorld(gx, gy);
            d.heading = Math.atan2(g.x - p.x, g.y - p.y);
            if ((gx - es.x) ** 2 + (gy - es.y) ** 2 <= (reach * 1.05) ** 2) { d.action = es.task.kind; d.beat = es.task.kind === "chop" || es.task.kind === "mine" ? ((es.work % S.strokeOf(es.you)) + a) / S.strokeOf(es.you) : es.task.kind === "fish" ? ((es.work % 46) + a) / 46 : es.task.kind === "fight" ? Math.max(0, Math.min(1, 1 - (es.cool - a) / 14)) : 1; }
          }
          want = Math.min(1, (at - PAUSE) / 1.5, (round - at) / 1.5) * 0.58;
        }
      }
      // their name goes with them, except close to where they're sat (one of them named is enough)
      show(e, want, !x.seat || e.at.distanceToSquared(x.rest.at) > 120, clock, dt, camera, focus, cw, ch);
    }
    // names, nearest first; one that would sit on another is lifted clear of it
    seen.sort((a, b) => a.sz - b.sz); placed.length = 0;
    for (const f of seen) {
      const half = (f.label.textContent ?? "").length * 4.4 + 12; let y = f.sy;
      for (let k = 0; k < 4 && placed.some(p => Math.abs(p[0] - f.sx) < p[2] + half && Math.abs(p[1] - y) < 22); k++) y -= 22;
      placed.push([f.sx, y, half]);
      f.label.style.transform = `translate(${f.sx.toFixed(1)}px, ${y.toFixed(1)}px) translate(-50%, -100%)`; f.label.style.opacity = f.dim.toFixed(2);
    }
  }
  // someone, where they are: faded in and out, moved, and named when you're near
  function show(f: Fig, want: number, name: boolean, clock: number, dt: number, camera: THREE.Camera, focus: THREE.Vector3, cw: number, ch: number) {
    const far = Math.abs(f.at.x - focus.x) + Math.abs(f.at.z - focus.z);
    if (far > FAR) want = 0;
    f.shown += (want - f.shown) * Math.min(1, dt * (want ? 5 : 10)); if (f.shown < 0.02) f.shown = 0;
    f.fig.fade(f.shown);
    let named = false;
    if (f.shown) {
      f.fig.root.position.copy(f.at); f.fig.animate(f.d, clock, dt);
      if (name && far < NEAR && f.shown > 0.2) {
        v.copy(f.at).setY(f.at.y + (f.d.perch !== undefined ? 1.62 : 2.3)).project(camera);
        if (v.z < 1 && Math.abs(v.x) < 1.1 && Math.abs(v.y) < 1.1) { named = true; f.sx = (v.x * 0.5 + 0.5) * cw; f.sy = (-v.y * 0.5 + 0.5) * ch; f.sz = v.z; f.dim = Math.min(1, f.shown * 2.5) * Math.min(1, (NEAR - far) / 6); seen.push(f); }
      }
    }
    if (f.label.hidden === named) f.label.hidden = !named;
  }
  // play their journey on to a tick. `clock`: it's being watched, so what happens along the way shows
  function run(x: Other, to: number, most: number, clock?: number) {
    const es = x.s!, evs = x.t.last!.evs, d = x.echo!.d;
    let n = 0;
    for (; es.tick < to && n < most; n++) {
      const now: S.Ev[] = [];
      while (x.ev < evs.length && evs[x.ev].t < es.tick) x.ev++;
      while (x.ev < evs.length && evs[x.ev].t === es.tick) now.push(evs[x.ev++]);
      S.step(es, now);
      if (clock !== undefined) for (const f of es.fx) { if (f.kind === "swing") d.swings++; else if (f.kind === "herb") d.pickAt = clock; else if (f.kind === "hurt") d.hurtAt = clock; else if (f.kind === "level") d.cheerAt = clock; }
      es.fx.length = 0; es.saved = false;
    }
    return n > 4 ? n : 0;
  }
  return {
    set, rename, update, all,
    get roots() { const out: THREE.Object3D[] = []; for (const x of all.values()) { if (x.rest.shown > 0.2) out.push(x.rest.fig.root); if (x.echo && x.echo.shown > 0.2) out.push(x.echo.fig.root); } return out; },
  };
}
