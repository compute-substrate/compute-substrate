// One program, and nothing around it. This is the whole of what's shown: the program's face (a picture
// that takes the buttons can be played), what it asks to send, how it stands, and one line saying what
// it is. It's worked out on the visitor's machine like anywhere else, so the page it sits in hosts
// nothing and can break nothing: the program is the same there as it was when its writer posted it.
//
// The address says which program: #<its address>, as laft:82bce85f85b7 or the bare start of its id.
//
// It's built two ways. As embed.html, beside the rest of this site. And as the player
// (laft-player.html): the same page as ONE file, with the machine inside it and no program, that
// anyone keeps beside a page of their own, or in a folder on their computer. It reads the program
// from the network each time and checks it, so a program is never tied to a site that shows it.
import { net } from "./session.ts";
import { M } from "./engine.ts";
import { makeStage } from "./stage.ts";
import { addressOf, refOf } from "./versions.ts";
const box = document.getElementById("box")!, foot = document.getElementById("foot")!;
const short = (id: string) => id.startsWith("0x") ? id.slice(2, 14) : id;
const esc = (s: string) => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
if (parent === window) document.documentElement.classList.add("top");
const player = !!document.getElementById("laft-machine");          // (the one-file player: nothing of this site is beside it)
const ref = refOf(decodeURIComponent(location.hash.slice(1)));
let cart = null as Awaited<ReturnType<typeof net.carts>>[number] | null;
// (it reads this one program and what it's built from, not every program there is)
try { cart = ref.length >= 8 ? await net.cartAt(ref) : null; if (cart?.broken) cart = null; } catch {}
if (!cart && ref.length < 8 && player && parent === window) {
  // the player, opened on its own with no program named: it asks which
  box.innerHTML = `<form class="card which"><label for="which">Which program?</label><div class="in"><input id="which" placeholder="laft:82bce85f85b7" autocomplete="off" autocapitalize="off" spellcheck="false"><button class="btn solid" type="submit">Open</button></div><p class="note">Its address, as its page gives it.</p></form>`;
  box.querySelector("form")!.addEventListener("submit", e => { e.preventDefault(); const v = refOf(box.querySelector("input")!.value); if (v) location.hash = "#" + v; });
}
else if (!cart) box.innerHTML = `<p class="note">${ref.length < 8 ? "No program was named." : net.online() || net.pretend ? "There's no program with that address." : "The network can't be reached just now."}</p>`;
else {
  document.title = player ? cart.title : `${cart.title}, on Laft`;
  box.innerHTML = `<div class="card"></div><p class="standing"></p>`;
  // what it is: beside the rest of the site, a door to its page there; in the player, its name and its address
  foot.innerHTML = player ? `<span>${esc(cart.title)}${cart.builtin ? "" : ` by ${esc(cart.who)}`}</span><code>${esc(addressOf(cart.id))}</code>`
    : `<a href="index.html#${esc(short(cart.id))}" target="_blank" rel="noopener">${esc(cart.title)}, on Laft</a>`;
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
