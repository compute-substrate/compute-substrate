// For a game played on the open web, where the player's key lives in this browser only: a quiet line
// under the game saying so, with a way to keep it (open it in Doorway, or save a copy as a file) and a
// way to bring a saved copy back. Shown once there's something to lose. Under Doorway, nothing.
import type { BrowserKey } from "../kit/src/index";

export function keepSafe(el: HTMLElement, me: BrowserKey, o: { who: string; game: string; file: string; show: boolean }) {
  if (me.doorway || !o.show) { el.hidden = true; return; }
  el.hidden = false;
  el.innerHTML = `${o.who === "You" ? "Everything you've done here lives" : `${o.who} lives`} in this browser only. <a href="https://doorway.place" target="_blank" rel="noopener">Open ${o.game} in Doorway</a> to keep it on every device, or <button type="button" data-k="save">save a copy</button>. <button type="button" data-k="load">Bring back a saved copy</button>`;
  el.querySelector<HTMLButtonElement>("[data-k=save]")!.onclick = () => saveCopy(me, o);
  el.querySelector<HTMLButtonElement>("[data-k=load]")!.onclick = () => {
    const input = document.createElement("input");
    input.type = "file"; input.accept = ".txt,text/plain";
    input.onchange = async () => {
      const f = input.files?.[0]; if (!f) return;
      const code = (await f.text()).match(/0x[0-9a-fA-F]{64}|\b[0-9a-fA-F]{64}\b/)?.[0];
      try { if (!code) throw new Error(); me.restore(code); location.reload(); }
      catch { el.insertAdjacentHTML("beforeend", ` <span>That file isn't a saved copy.</span>`); }
    };
    input.click();
  };
}

// a copy of the key as a small text file, to keep, or to bring into Doorway
// (`where`: how to get to "Bring back a saved copy" in this game, if it isn't on the page in plain sight)
export function saveCopy(me: BrowserKey, o: { who?: string; game: string; file: string; where?: string }) {
  const who = o.who ?? "You";
  const text = `${o.game}\n\nThis file is ${who === "You" ? "you, in both games" : who.toLowerCase()}. Anyone who has it can play as you, so keep it somewhere private.\nTo bring it back: open ${o.game}, ${o.where ? `${o.where}, ` : ""}choose "Bring back a saved copy", and pick this file. Or, in Doorway, paste the line below where it says "Paste a key to use it here instead".\n\n${me.backup()}\n`;
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  a.download = o.file; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
