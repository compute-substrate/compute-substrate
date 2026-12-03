// A program, running in a card: its picture, its plain face, what it asks to send, and (where there's
// room for it) how it stands. The front shows programs this way, and so does the page that puts one
// program on somebody else's site (embed.ts). Where a program is shown on its own it can be played
// there too, with the six buttons (`play`).
import { net } from "./session.ts";
import { M } from "./engine.ts";
import type { Machine } from "./rule.ts";
import { bootCart, uses, type Cart } from "./net.ts";
import { runShared, sharedText, askText, settled, type Live } from "./live.ts";
import { sealMark } from "./seal.ts";
import { makeFace, type Hand, type Face } from "./face.ts";
import { wake, beep } from "./sound.ts";
const { PALETTE, W, H } = M;

// ---- a program, running in a card: its picture, its plain face, and what it asks to send ----
const RGB = PALETTE.map(h => [parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16)]);
const off = document.createElement("canvas"); off.width = W; off.height = H; const octx = off.getContext("2d")!, im = octx.createImageData(W, H);
function paint(cv: HTMLCanvasElement, screen: Uint8Array) {
  const d = im.data; for (let i = 0; i < W * H; i++) { const p = RGB[screen[i]]; d[i * 4] = p[0]; d[i * 4 + 1] = p[1]; d[i * 4 + 2] = p[2]; d[i * 4 + 3] = 255; }
  octx.putImageData(im, 0, 0);
  const k = Math.max(1, Math.min(6, Math.round((cv.clientWidth || 256) * (devicePixelRatio || 1) / W))); if (cv.width !== W * k) { cv.width = W * k; cv.height = H * k; }
  const x = cv.getContext("2d")!; x.imageSmoothingEnabled = false; x.drawImage(off, 0, 0, cv.width, cv.height);
}
// ---- the six buttons, for the one program that's in your hands ----
// The keys are a program's only while it's in your hands. A press anywhere else, Escape, or the window
// going to the back lets go of it, so a page it sits in keeps its own arrow keys.
const KEYS: Record<string, number> = { ArrowLeft: 0, ArrowRight: 1, ArrowUp: 2, ArrowDown: 3, KeyZ: 4, KeyC: 4, KeyN: 4, KeyX: 5, KeyV: 5, KeyM: 5 };
type Grip = { pad: number; latch: number; card: HTMLElement; drop: () => void };   // latch: pressed since the last frame, so a quick tap is never missed
let hot: Grip | null = null;
const typing = () => { const a = document.activeElement as HTMLElement | null; return !!a && (a.tagName === "TEXTAREA" || a.tagName === "INPUT"); };
const outside = (e: Event) => { if (hot && !(e.target instanceof Node && hot.card.contains(e.target))) hot.drop(); };
addEventListener("keydown", e => {
  if (!hot || typing() || e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === "Escape") { hot.drop(); return; }
  if (e.code in KEYS) { const bit = 1 << KEYS[e.code]; hot.pad |= bit; hot.latch |= bit; e.preventDefault(); }
});
addEventListener("keyup", e => { if (hot && e.code in KEYS) hot.pad &= ~(1 << KEYS[e.code]); });
addEventListener("blur", () => hot?.drop());
addEventListener("pointerdown", outside, true);
addEventListener("focusin", outside);
// does a program ask about the buttons, itself or through anything it's built from?
function takes(code: string, from: unknown, seen = new Set<unknown>()): boolean {
  if (/\bbtnp?\s*\(/.test(code)) return true;
  for (const u of code.matchAll(/(?:^|[\s;}])use\s+\w+\s*=\s*"([^"]*)"/g)) {
    const d = uses(u[1], from); if (!d || seen.has(d.key)) continue;
    seen.add(d.key); if (takes(d.code, d.key, seen)) return true;
  }
  return false;
}
const PAD = `<div><button type="button" data-b="0" aria-label="Left">\u25C0\uFE0E</button><button type="button" data-b="2" aria-label="Up">\u25B2\uFE0E</button><button type="button" data-b="3" aria-label="Down">\u25BC\uFE0E</button><button type="button" data-b="1" aria-label="Right">\u25B6\uFE0E</button></div><div><button type="button" data-b="5" aria-label="B">B</button><button type="button" data-b="4" aria-label="A">A</button></div>`;

export type Stage = { run: (c: Cart | null) => void; frame: () => void; stop: () => void };
// `standing`: where to say how it stands (its seal, and the line that goes with it); `onKind`: whenever
// its face changes kind; `play`: a picture that takes the buttons can be played here. Until someone
// presses Play a game plays itself, as it does in a list.
export function makeStage(card: HTMLElement, standing: HTMLElement | null, o: { onKind?: (k: { drawn: boolean; spoke: boolean }) => void; full?: boolean; play?: boolean } = {}): Stage {
  card.innerHTML = `<div class="scr" hidden tabindex="-1"><canvas width="${W}" height="${H}"></canvas></div>
    <div class="playrow" hidden><button class="btn small playgo" type="button">Play</button><span class="keys" hidden>Arrows move, Z is A, X is B.</span><div class="pad" hidden>${PAD}</div></div>
    <div class="facebox" hidden></div>
    <div class="sendbar" hidden><div class="what"></div><div class="acts"><button class="go" type="button">Send</button><button class="no" type="button">Not now</button></div><div class="cost"></div></div><p class="status"></p>`;
  const q = <T extends HTMLElement = HTMLElement>(s: string) => card.querySelector(s) as T;
  const hand: Hand = { fields: {}, press: "" }, face: Face = makeFace(q(".facebox"), hand), scr = q(".scr"), cv = q<HTMLCanvasElement>(".scr canvas"), status = q(".status"), go = q<HTMLButtonElement>(".playgo");
  const say = (s: string, done?: boolean) => { status.textContent = s; status.className = "status" + (done ? " ok" : ""); };
  let cart: Cart | null = null, live: Live | null = null, game: Machine | null = null, rest = 0, kind = "", sealShown = "?", said = "";
  // `can`: it can be played here; `yours`: the game on the screen is one you started, not one playing
  // itself; `waiting`: it's holding still for your first press; `endedAt`: when your game was over
  let can = false, yours = false, waiting = false, endedAt = 0;
  if (standing) standing.innerHTML = `<canvas width="5" height="5" hidden></canvas><span></span>`;
  q(".go").addEventListener("click", async () => { const l = live; if (l && await l.send(say) && live === l) face.clear(); });
  q(".no").addEventListener("click", () => live?.drop());

  // ---- in your hands ----
  const grip: Grip = { pad: 0, latch: 0, card, drop() { if (hot === grip) hot = null; grip.pad = grip.latch = 0; row(); } };
  const mine = () => hot === grip, over = () => yours && (!game || game.ended || !!game.fault);
  function row() {
    q(".playrow").hidden = !can;
    go.hidden = mine() && !over();
    go.textContent = over() ? "Play again" : yours && !live ? "Carry on" : "Play";
    q(".keys").hidden = q(".pad").hidden = !mine();
    scr.classList.toggle("hot", mine()); scr.classList.toggle("can", can && !mine());
  }
  // a game of your own, from its first frame. It holds still until you press something
  function begin() {
    const c = cart!; yours = true; waiting = true; endedAt = 0; say("");
    try { game = bootCart(c, `play|${Date.now().toString(36)}|${Math.random().toString(36).slice(2)}`); game.step(0); } catch (e) { game = null; say((e as Error).message); }
  }
  go.addEventListener("click", () => {
    if (!cart || !can) return;
    if (!live) { if (over() || !yours) begin(); else waiting = true; }
    hot?.drop(); hot = grip; wake(); row();
    try { scr.focus({ preventScroll: true }); } catch {}
  });
  scr.addEventListener("click", () => { if (can && !mine()) go.click(); });      // (the picture itself is a way in, too)
  for (const b of Array.from(card.querySelectorAll<HTMLButtonElement>(".pad [data-b]"))) {
    const bit = 1 << Number(b.dataset.b), up = () => { grip.pad &= ~bit; b.classList.remove("on"); };
    b.addEventListener("pointerdown", e => { e.preventDefault(); if (!mine()) return; grip.pad |= bit; grip.latch |= bit; b.classList.add("on"); try { b.setPointerCapture(e.pointerId); } catch {} });
    b.addEventListener("pointerup", up); b.addEventListener("pointercancel", up); b.addEventListener("contextmenu", e => e.preventDefault());
  }
  const sound = (m: Machine) => { if (mine()) for (const s of m.sounds) beep(s.note, s.len, s.wave); };

  function stop() { grip.drop(); live?.stop(); live = null; game = null; cart = null; }
  return {
    stop,
    run(c) {
      stop(); cart = c; rest = 0; kind = ""; sealShown = "?"; said = ""; say(""); face.clear(); hand.press = ""; face.draw(null);
      can = yours = waiting = false; endedAt = 0; row();
      q(".scr").hidden = q(".facebox").hidden = q(".sendbar").hidden = true;
      if (standing) { standing.querySelector("canvas")!.hidden = true; standing.querySelector("span")!.textContent = ""; }
      if (!c || c.broken) return;
      if (c.shared || c.seeing) { try { live = runShared(c, net, { hand }); if (live.fault) say(live.fault); } catch (e) { say((e as Error).message); } }
    },
    frame() {
      const c = cart; if (!c) return;
      let m: Machine | null = null;
      const b = mine() ? grip.pad | grip.latch : 0; grip.latch = 0;
      if (live) { live.frame(b, 6); m = live.view; if (m) sound(m); if (live.fault && !status.textContent) say(live.fault); }
      else if (yours) {
        // your own game: it runs while it's in your hands, and stops where it is when it isn't
        if (game && !game.ended && !game.fault) {
          if (mine() && (!waiting || b & 63 || hand.press)) { waiting = false; game.at.fields = hand.fields; game.at.press = hand.press; hand.press = ""; game.step(b); sound(game); }
        } else if (!endedAt) { endedAt = performance.now(); if (game) say(game.fault ?? (game.score ? `Game over, with a score of ${game.score}.` : "Game over.")); row(); }
        else if (game && mine() && performance.now() - endedAt > 600 && b & 16) { grip.pad &= ~16; begin(); row(); }   // A plays it again
        m = game;
      }
      else if (!c.shared && !c.seeing) {
        if (!game || game.ended || game.fault) { if (rest-- > 0) m = game; else { try { game = bootCart(c, "front"); rest = 40; } catch (e) { game = null; rest = 1e9; say((e as Error).message); } } }
        if (game && !game.ended && !game.fault) {
          // one with a face of words is in your hands; one that's all picture plays itself until it's played
          const f = game.frame; game.at.fields = hand.fields; game.at.press = hand.press; hand.press = "";
          game.step(game.spoke ? 0 : (f % 47 < 6 ? 16 : 0) | (f % 90 < 30 ? 1 : f % 90 < 60 ? 2 : 0) | (f % 70 < 8 ? 4 : 0));
        }
        m = game;
      }
      if (!m) return;
      const k = `${m.drawn}|${m.spoke}`;
      if (k !== kind) {
        kind = k; q(".scr").hidden = !m.drawn; q(".facebox").hidden = !m.spoke; o.onKind?.({ drawn: m.drawn, spoke: m.spoke });
        const was = can; can = !!o.play && m.drawn && takes(c.code, c.id); if (can !== was) row();
      }
      if (m.drawn) paint(cv, m.screen);
      if (m.spoke) face.draw(m);
      if (live) {
        q(".sendbar").hidden = !live.ask;
        if (live.ask) { const a = askText(live); q(".what").textContent = a.what; q(".go").textContent = a.go; q(".cost").textContent = a.cost; q<HTMLButtonElement>(".go").disabled = live.askBad || live.sending; }
        if (standing) {
          // (one that only reads others says so in what it stands on, just above: nothing more to say while it's still)
          const st = live.status, t = live.viewer && settled(live) ? "" : sharedText(live, o.full), seal = t ? st.seal : "";
          if (t !== said) { said = t; standing.querySelector("span")!.textContent = t; }
          if (seal !== sealShown) { sealShown = seal; const sc = standing.querySelector("canvas")!, x = sc.getContext("2d")!, mk = sealMark(st.seal); sc.hidden = !seal; x.clearRect(0, 0, 5, 5); x.fillStyle = PALETTE[mk.colour]; mk.cells.forEach((on, i) => { if (on) x.fillRect(i % 5, Math.floor(i / 5), 1, 1); }); sc.title = st.seal ? `Its seal, ${mk.word}: the same on every machine that has worked it out this far` : ""; }
        }
      }
    },
  };
}

