// One program, on somebody else's page. This is the whole of what's shown there: the program's face
// (a picture that takes the buttons can be played there), what it asks to send, how it stands, and one
// line saying where it lives. It's worked out on the
// visitor's machine like anywhere else, so the site it sits in hosts nothing and can break nothing:
// the program is the same there as it was when its writer posted it.
// The address says which: embed.html#<the start of its id>.
import { net } from "./session.ts";
import { M } from "./engine.ts";
import { makeStage } from "./stage.ts";
const box = document.getElementById("box")!, foot = document.getElementById("foot")!;
const short = (id: string) => id.startsWith("0x") ? id.slice(2, 14) : id;
const esc = (s: string) => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const ref = decodeURIComponent(location.hash.slice(1)).replace(/^0x/, "").toLowerCase();
let cart = null as Awaited<ReturnType<typeof net.carts>>[number] | null;
try { cart = ref.length >= 8 ? (await net.carts()).find(c => !c.broken && (short(c.id) === ref || c.id.replace(/^0x/, "").startsWith(ref))) ?? null : null; } catch {}
if (!cart) box.innerHTML = `<p class="note">${ref.length < 8 ? "No program was named." : net.online() || net.pretend ? "There's no program with that id." : "The network can't be reached just now."}</p>`;
else {
  document.title = `${cart.title}, on Laft`;
  box.innerHTML = `<div class="card"></div><p class="standing"></p>`;
  foot.innerHTML = `<a href="index.html#${esc(short(cart.id))}" target="_blank" rel="noopener">${esc(cart.title)}, on Laft</a>`;
  const stage = makeStage(box.querySelector<HTMLElement>(".card")!, box.querySelector<HTMLElement>(".standing"), { play: true });
  stage.run(cart);
  let last = performance.now(), acc = 0;
  const loop = (now: number) => { acc += Math.min(0.2, (now - last) / 1000); last = now; while (acc >= 1 / M.FPS) { acc -= 1 / M.FPS; stage.frame(); } requestAnimationFrame(loop); };
  requestAnimationFrame(loop);
}
// (the page it sits in can ask how tall it is, to give it that much room)
const tell = () => { try { parent.postMessage({ laft: "size", height: Math.ceil(document.documentElement.getBoundingClientRect().height) }, "*"); } catch {} };
if (parent !== window) { new ResizeObserver(tell).observe(document.body); tell(); }
addEventListener("hashchange", () => location.reload());
