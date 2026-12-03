// A program, running in a card: its picture, its plain face, what it asks to send, and (where there's
// room for it) how it stands. The front shows programs this way, and so does the page that puts one
// program on somebody else's site (embed.ts).
import { net } from "./session.ts";
import { M } from "./engine.ts";
import type { Machine } from "./rule.ts";
import { bootCart, type Cart } from "./net.ts";
import { runShared, sharedText, askText, settled, type Live } from "./live.ts";
import { sealMark } from "./seal.ts";
import { makeFace, type Hand, type Face } from "./face.ts";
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
export type Stage = { run: (c: Cart | null) => void; frame: () => void; stop: () => void };
// `standing`: where to say how it stands (its seal, and the line that goes with it); `onState`: whenever its face changes kind
export function makeStage(card: HTMLElement, standing: HTMLElement | null, o: { onKind?: (k: { drawn: boolean; spoke: boolean }) => void; full?: boolean } = {}): Stage {
  card.innerHTML = `<div class="scr" hidden><canvas width="${W}" height="${H}"></canvas></div><div class="facebox" hidden></div>
    <div class="sendbar" hidden><div class="what"></div><div class="acts"><button class="go" type="button">Send</button><button class="no" type="button">Not now</button></div><div class="cost"></div></div><p class="status"></p>`;
  const q = <T extends HTMLElement = HTMLElement>(s: string) => card.querySelector(s) as T;
  const hand: Hand = { fields: {}, press: "" }, face: Face = makeFace(q(".facebox"), hand), cv = q<HTMLCanvasElement>(".scr canvas"), status = q(".status");
  const say = (s: string, done?: boolean) => { status.textContent = s; status.className = "status" + (done ? " ok" : ""); };
  let cart: Cart | null = null, live: Live | null = null, game: Machine | null = null, rest = 0, kind = "", sealShown = "?", said = "";
  if (standing) standing.innerHTML = `<canvas width="5" height="5" hidden></canvas><span></span>`;
  q(".go").addEventListener("click", async () => { const l = live; if (l && await l.send(say) && live === l) face.clear(); });
  q(".no").addEventListener("click", () => live?.drop());
  function stop() { live?.stop(); live = null; game = null; cart = null; }
  return {
    stop,
    run(c) {
      stop(); cart = c; rest = 0; kind = ""; sealShown = "?"; said = ""; say(""); face.clear(); hand.press = ""; face.draw(null);
      q(".scr").hidden = q(".facebox").hidden = q(".sendbar").hidden = true;
      if (standing) { standing.querySelector("canvas")!.hidden = true; standing.querySelector("span")!.textContent = ""; }
      if (!c || c.broken) return;
      if (c.shared || c.seeing) { try { live = runShared(c, net, { hand }); if (live.fault) say(live.fault); } catch (e) { say((e as Error).message); } }
    },
    frame() {
      const c = cart; if (!c) return;
      let m: Machine | null = null;
      if (live) { live.frame(0, 6); m = live.view; if (live.fault && !status.textContent) say(live.fault); }
      else if (!c.shared && !c.seeing) {
        if (!game || game.ended || game.fault) { if (rest-- > 0) m = game; else { try { game = bootCart(c, "front"); rest = 40; } catch (e) { game = null; rest = 1e9; say((e as Error).message); } } }
        if (game && !game.ended && !game.fault) {
          // one with a face of words is in your hands; one that's all picture plays itself here (512 is where it's played)
          const f = game.frame; game.at.fields = hand.fields; game.at.press = hand.press; hand.press = "";
          game.step(game.spoke ? 0 : (f % 47 < 6 ? 16 : 0) | (f % 90 < 30 ? 1 : f % 90 < 60 ? 2 : 0) | (f % 70 < 8 ? 4 : 0));
        }
        m = game;
      }
      if (!m) return;
      const k = `${m.drawn}|${m.spoke}`; if (k !== kind) { kind = k; q(".scr").hidden = !m.drawn; q(".facebox").hidden = !m.spoke; o.onKind?.({ drawn: m.drawn, spoke: m.spoke }); }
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

