// Other travellers, seen on the island. Nobody is here at the same moment as you: what's kept is each
// one's saves, and a save holds everything they did since the one before. So a traveller is shown the
// two ways their saves allow:
//   resting   sat by the fire they last saved at. That's where they are, until they come back
//   an echo   their last journey, played again from its inputs, where and as it happened: a fainter
//             figure out walking, chopping, fighting, round and round with a pause between
// Where in its round an echo is comes from the clock and who they are, so everyone looking at the
// island sees the same figure in the same place. Only the most recent travellers are shown.
//
// And when someone is here at the same moment, they're shown where they say they are (here.ts): a
// solid figure, walking as they walk, a second or so behind. While they are, their resting figure and
// their echo step aside: nobody is in two places. What they say aloud (a line, to whoever's near) is
// shown over their head for a few seconds, and what you say over yours.
import * as THREE from "three";
import * as S from "./sim";
import { person, type Doing } from "./actors";
import { layoutOf } from "./camp";
import { heightAt, toWorld, tileCentre } from "./land";
import type { Traveller } from "./net";
import { capeShown } from "./capes";
import { rareShown } from "./goals";
import { lookOf } from "./look";
import { xpOf, type Here, type Stance } from "./here";

const PAUSE = 40;                       // seconds an echo is gone between rounds
const LONGEST = 6 * 60 * S.TPS;         // of a long journey, only its last six minutes are walked again
const SAT = 14, ECHOES = 6, NEAR = 24, FAR = 48;
const CATCH = 400;                      // ticks a frame, between all the echoes, spent catching one up to where it should be
type Fig = { fig: ReturnType<typeof person>; d: Doing; label: HTMLElement; shown: number; at: THREE.Vector3; named: boolean; sx: number; sy: number; sz: number; dim: number; ly: number };
// a line said aloud, over a head: until when it's shown, and how big it turned out
type Said = { el: HTMLElement; till: number; w: number; h: number };
type Other = {
  t: Traveller; rest: Fig; echo: Fig | null; seat: [number, number, number] | null;
  s: S.Session | null; ev: number; tag: string; first: number; span: number; round: number; off: number;
};
// someone here now: where they've said they were, lately; how far their clock is from this one; when they were last heard
type Sample = { at: number; x: number; z: number; h: number; st: Stance };   // (at: when, by their clock)
type Live = { f: Fig; samples: Sample[]; lead: number; heard: number; known: boolean; was: Stance; turn: number; ox: number; oz: number; said: Said | null; saidAt: number; wave: boolean };
const HOLD = 1200;    // ms: they're drawn where they were this long ago, so there's always a next place to be moving toward
const GONE = 7500;    // ms with nothing heard from them, and they're taken to have left
const STALE = 9000;   // ms: a line or a wave older than this when it gets here isn't shown (a door holds what's said a little while, for whoever comes next)
const hashOf = (a: string) => { let h = 7; for (const c of a) h = (h * 31 + c.charCodeAt(0)) >>> 0; return h; };
const still = (): Doing => ({ moving: false, action: "idle", beat: 1, swings: 0, pickAt: -10, hurtAt: -10, cheerAt: -10, resting: false, heading: 0 });

export function makeOthers(scene: THREE.Scene, o: { layer: HTMLElement; name: (addr: string) => string; tap: (addr: string, echo: boolean) => void }) {
  const all = new Map<string, Other>(), live = new Map<string, Live>(), w = S.theWorld(), v = new THREE.Vector3(), seen: Fig[] = [], placed: [number, number, number][] = [], rects: [number, number, number, number][] = [];
  let own: Said | null = null;
  // a line over a head: a few seconds, and a little longer the longer it is
  const line = (text: string, nowMs: number, was: Said | null): Said => {
    was?.el.remove();
    const el = document.createElement("div"); el.className = "said"; el.textContent = text; el.hidden = true; o.layer.appendChild(el);
    return { el, till: nowMs + 3400 + [...text].length * 75, w: 0, h: 0 };
  };
  function figure(addr: string, ghost: boolean): Fig {
    const fig = person(addr, { ghost }), label = document.createElement("button");
    label.className = ghost ? "name echo" : "name"; label.type = "button"; label.hidden = true; label.onclick = () => o.tap(addr, ghost); o.layer.appendChild(label);
    fig.root.userData.other = addr; fig.root.userData.echo = ghost; fig.fade(0); scene.add(fig.root);
    return { fig, label, d: still(), shown: 0, at: new THREE.Vector3(), named: false, sx: 0, sy: 0, sz: 0, dim: 1, ly: 0 };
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
  function rename() { for (const x of all.values()) { const n = o.name(x.t.addr); x.rest.label.textContent = n; if (x.echo) x.echo.label.textContent = n; } for (const [a, l] of live) l.f.label.textContent = o.name(a); }
  // Someone's said where they are (here.ts). `at`: when, by their clock. `known`: they've rested on the
  // island before (anyone can say they're here; only so many strangers are drawn). True if they've just arrived.
  function hear(addr: string, at: number, h: Here, nowMs: number, known: boolean): boolean {
    let l = live.get(addr), came = false;
    if (!l) {
      if (live.size >= 60 || (!known && [...live.values()].filter(x => !x.known).length >= 12)) return false;
      const f = figure(addr, false); f.fig.root.userData.live = true; f.label.textContent = o.name(addr);
      l = { f, samples: [], lead: nowMs - at, heard: 0, known, was: "i", turn: h.h, ox: 0, oz: 0, said: null, saidAt: 0, wave: false }; live.set(addr, l); came = true;
    } else if (nowMs - l.heard > GONE) { came = true; l.samples.length = 0; l.lead = nowMs - at; }
    // (their clock against this one: the quickest anything of theirs has got here is how far apart the two are)
    l.lead = Math.min(l.lead, nowMs - at);
    const last = l.samples[l.samples.length - 1];
    if (last && at <= last.at) return false;
    l.samples.push({ at, x: h.x, z: h.z, h: h.h, st: h.st }); if (l.samples.length > 12) l.samples.shift();
    l.heard = nowMs; l.known = known;
    l.f.fig.wear(h.gear, h.hat, capeShown(xpOf(h.mast), hashOf(addr)), rareShown(h.rare, hashOf(addr))); l.f.fig.look(lookOf(addr, h.look));
    return came;
  }
  const isHere = (addr: string, nowMs = Date.now()) => { const l = live.get(addr); return !!l && nowMs - l.heard < GONE; };
  const fresh = (l: Live | undefined, at: number, nowMs: number): l is Live => !!l && l.samples.length > 0 && nowMs - l.heard < GONE && nowMs - at - l.lead < STALE;
  // Someone who's here has said a line: it's put over their head. True if they're in view just now, false
  // if they're not (behind you, say); null if it isn't shown at all (nobody's there, it's old, or it comes too fast).
  function speak(addr: string, at: number, text: string, nowMs: number): boolean | null {
    const l = live.get(addr);
    if (!fresh(l, at, nowMs) || nowMs - l.saidAt < 1200) return null;
    l.saidAt = nowMs; l.said = line(text, nowMs, l.said);
    return !l.f.label.hidden;
  }
  // ... or waved. True if there was someone there to do it
  function wave(addr: string, at: number, nowMs: number): boolean { const l = live.get(addr); if (!fresh(l, at, nowMs)) return false; l.wave = true; return true; }
  // where someone here last said they were
  const where = (addr: string, nowMs = Date.now()) => { const l = live.get(addr), p = l?.samples[l.samples.length - 1]; return l && p && nowMs - l.heard < GONE ? { x: p.x, z: p.z } : null; };
  // how many of them are within reach of a place
  const near = (x: number, z: number, r: number, nowMs = Date.now()) => { let n = 0; for (const l of live.values()) { const p = l.samples[l.samples.length - 1]; if (p && nowMs - l.heard < GONE && Math.hypot(p.x - x, p.z - z) <= r) n++; } return n; };
  const hush = (addr: string) => { const l = live.get(addr); if (l?.said) { l.said.el.remove(); l.said = null; } };
  // what you've said yourself, over your own head
  const mine = (text: string, nowMs: number) => { own = line(text, nowMs, own); };

  function update(nowMs: number, clock: number, dt: number, camera: THREE.Camera, focus: THREE.Vector3, cw: number, ch: number, me: THREE.Vector3 | null = null, sat = false) {
    let spare = CATCH; seen.length = 0;
    for (const x of all.values()) {
      // by the fire (unless they're up and about this very moment)
      let want = 0;
      const about = isHere(x.t.addr, nowMs);
      if (x.seat && !about) {
        const c = w.camps[Math.min(x.t.you.camp, w.camps.length - 1)], f = tileCentre(c.x, c.y), px = f.x + x.seat[0], pz = f.y + x.seat[1], d = x.rest.d;
        x.rest.at.set(px, heightAt(px, pz) + x.seat[2], pz);
        d.resting = true; d.perch = x.seat[2] > 0 ? 1 : 0; d.heading = Math.atan2(-x.seat[0], -x.seat[1]);
        want = 1;
      }
      show(x.rest, want, true, clock, dt, camera, focus, cw, ch);
      // out walking: the journey, a tick at a time, kept in step with the clock
      const l = x.t.last, e = x.echo;
      if (!e || !l) continue;
      if (about) { show(e, 0, false, clock, dt, camera, focus, cw, ch); continue; }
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
    // whoever's here now: where they were a moment ago, between the two places they've said either side of it
    // (`stood`: where you are, and where each of them has been put, so nobody stands inside anybody else:
    // everyone who walks up to a fire stops on the same spot, and they're drawn round it instead)
    const stood: [number, number][] = [[focus.x, focus.z]];
    for (const [a, l] of [...live].sort((x, y) => x[0] < y[0] ? -1 : 1)) {
      const T = nowMs - HOLD - l.lead, s = l.samples, d = l.f.d;   // (that moment, by their clock)
      if (s.length) {
        let i = s.length - 1; while (i > 0 && s[i].at > T) i--;
        const from = s[i], to = s[Math.min(s.length - 1, i + 1)], span = to.at - from.at, u = span > 0 ? Math.max(0, Math.min(1, (T - from.at) / span)) : 1;
        const far = Math.hypot(to.x - from.x, to.z - from.z), leap = far > 9, moving = !leap && far > 0.06 && u < 1;
        const x = leap ? to.x : from.x + (to.x - from.x) * u, z = leap ? to.z : from.z + (to.z - from.z) * u, st: Stance = moving ? "w" : u >= 1 ? to.st : from.st;
        let ox = 0, oz = 0;
        if (!moving && nowMs - l.heard < GONE) for (let k = 0; k < 7 && stood.some(q => Math.hypot(q[0] - x - ox, q[1] - z - oz) < 0.6); k++) { const b = (hashOf(a) % 628) / 100 + k * 1.05; ox = Math.sin(b) * 0.78; oz = Math.cos(b) * 0.78; }
        l.ox += (ox - l.ox) * Math.min(1, dt * 4); l.oz += (oz - l.oz) * Math.min(1, dt * 4);
        l.f.at.set(x + l.ox, heightAt(x + l.ox, z + l.oz), z + l.oz);
        if (nowMs - l.heard < GONE) stood.push([x + ox, z + oz]);
        // (turned toward where they say they face, the short way round)
        const want = moving ? Math.atan2(to.x - from.x, to.z - from.z) : to.h; let turn = want - l.turn; while (turn > Math.PI) turn -= Math.PI * 2; while (turn < -Math.PI) turn += Math.PI * 2;
        l.turn += turn * Math.min(1, dt * 10); d.heading = l.turn;
        d.moving = moving; d.resting = st === "s"; d.settle = st === "s";
        d.action = st === "c" ? "chop" : st === "m" ? "mine" : st === "f" ? "fish" : st === "x" ? "fight" : "idle";
        // (what they're at is shown at its own pace here: a stroke about every second, a cast every couple)
        const pace = st === "x" ? 0.7 : st === "f" ? 2.3 : 1.1, beat = (clock / pace) % 1;
        if (d.action !== "idle") { if (beat < d.beat && st === "x") d.swings++; d.beat = beat; } else d.beat = 1;
        if (st === "p" && l.was !== "p") d.pickAt = clock;
        if (st === "d" && l.was !== "d") { d.downAt = clock; d.upAt = undefined; } else if (st !== "d" && l.was === "d") { d.downAt = undefined; d.upAt = clock; }
        l.was = st;
      }
      if (l.wave) { l.wave = false; d.waveAt = clock; }
      show(l.f, s.length && nowMs - l.heard < GONE ? 1 : 0, true, clock, dt, camera, focus, cw, ch);
      if (!l.f.shown && nowMs - l.heard > 20_000) { drop(l.f); l.said?.el.remove(); live.delete(a); }
    }
    // names, nearest first; one that would sit on another is lifted clear of it
    seen.sort((a, b) => a.sz - b.sz); placed.length = 0;
    for (const f of seen) {
      const half = (f.label.textContent ?? "").length * 4.4 + 12; let y = f.sy;
      for (let k = 0; k < 4 && placed.some(p => Math.abs(p[0] - f.sx) < p[2] + half && Math.abs(p[1] - y) < 22); k++) y -= 22;
      placed.push([f.sx, y, half]); f.ly = y;
      f.label.style.transform = `translate(${f.sx.toFixed(1)}px, ${y.toFixed(1)}px) translate(-50%, -100%)`; f.label.style.opacity = f.dim.toFixed(2);
    }
    // what's being said: yours over you, theirs right over their names, so it's plain whose it is (a line may
    // lie across somebody else's name for its few seconds; two lines that would lie across each other don't:
    // the further one is lifted clear)
    rects.length = 0;
    const put = (b: Said, x: number, y: number, dim: number) => {
      if (b.el.hidden) b.el.hidden = false;
      if (!b.w) { b.w = b.el.offsetWidth; b.h = b.el.offsetHeight; }
      const half = b.w / 2; let top = y - b.h; x = Math.max(half + 6, Math.min(cw - half - 6, x));
      for (let k = 0; k < 9 && rects.some(r => Math.abs(r[0] - x) < r[3] + half + 4 && top < r[2] && top + b.h > r[1]); k++) top -= 20;
      rects.push([x, top, top + b.h, half]);
      b.el.style.transform = `translate(${x.toFixed(1)}px, ${Math.max(b.h + 4, top + b.h).toFixed(1)}px) translate(-50%, -100%)`; b.el.style.opacity = (dim * Math.min(1, (b.till - nowMs) / 450)).toFixed(2);
    };
    if (own && nowMs >= own.till) { own.el.remove(); own = null; }
    if (own && me) { v.copy(me).setY(me.y + (sat ? 1.85 : 2.2)).project(camera); if (v.z < 1 && Math.abs(v.x) < 1.2 && Math.abs(v.y) < 1.2) put(own, (v.x * 0.5 + 0.5) * cw, (-v.y * 0.5 + 0.5) * ch, 1); else own.el.hidden = true; }
    for (const l of live.values()) if (l.said && nowMs >= l.said.till) { l.said.el.remove(); l.said = null; }
    for (const f of seen) { if (!f.fig.root.userData.live) continue; const b = live.get(f.fig.root.userData.other)?.said; if (b) put(b, f.sx, f.ly - 27, Math.max(0.35, f.dim)); }
    for (const l of live.values()) if (l.said && l.f.label.hidden && !l.said.el.hidden) l.said.el.hidden = true;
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
        v.copy(f.at).setY(f.at.y + (f.d.perch !== undefined ? 1.62 : f.d.settle && !f.d.moving ? 1.95 : 2.3)).project(camera);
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
    set, rename, update, all, hear, isHere, speak, wave, where, near, hush, mine,
    // how many are here now
    get here() { const now = Date.now(); let n = 0; for (const l of live.values()) if (now - l.heard < GONE) n++; return n; },
    get roots() { const out: THREE.Object3D[] = []; for (const x of all.values()) { if (x.rest.shown > 0.2) out.push(x.rest.fig.root); if (x.echo && x.echo.shown > 0.2) out.push(x.echo.fig.root); } for (const l of live.values()) if (l.f.shown > 0.2) out.push(l.f.fig.root); return out; },
  };
}
