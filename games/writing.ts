// Writing for the games, so a first-timer never sees "try again": if the key has nothing to write
// with yet, it takes a free start from the open invites (once) and waits for it to arrive, then
// writes by itself. Whoever is playing sees one calm line meanwhile. Under Doorway, running out
// means topping up there.
import { welcome, openInvites, claimInvite, doorwayAdd, type BrowserKey } from "../kit/src/index";

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));
export const HANDLED = Object.assign(new Error("shown already"), { handled: true });

export function makeWriter(net: any, me: BrowserKey, show: (html: string) => void, invites = "csd.welcome") {
  let starting: Promise<void> | null = null;
  const funded = async () => { try { return (await net.api.utxos(me.address)).length > 0; } catch { return false; } };
  // a free start: once per browser, and once more if the first never arrives
  const freeStart = async (again: boolean) => {
    if (!again) { await welcome(net, me, invites).catch(() => null); return; }
    const open = await openInvites(net, invites).catch(() => []);
    for (const o of open.sort(() => Math.random() - 0.5)) { try { await claimInvite(net, o.code, me.address); return; } catch {} }
  };
  return async function write(topic: string, text: string): Promise<void> {
    for (let i = 0; ; i++) {
      try { await net.write(me.signer(net), topic, text); if (i) show(""); return; }
      catch (e: any) {
        const m = String(e?.message ?? e);
        if (/Declined/.test(m)) { show(""); throw HANDLED; }
        if (!/Not enough CSD/.test(m)) throw e;
        if (me.doorway) {
          show(`You've run out for now. <button type="button" id="topUp">Top up in Doorway</button>, then try again.`);
          document.getElementById("topUp")?.addEventListener("click", () => doorwayAdd());
          throw HANDLED;
        }
        if (i > 45) { show(`Nobody has left a free start just now. Open this in <a href="https://doorway.place" target="_blank" rel="noopener">Doorway</a> to get going.`); throw HANDLED; }
        if (i === 0 || i === 25) {
          show(`<span class="working">Getting your free start ready. The first time takes a minute or two</span>`);
          starting ??= freeStart(i === 25).finally(() => { starting = null; });
          await starting;
        }
        // wait for it to arrive, then try again by itself
        for (let k = 0; k < 2 && !(await funded()); k++) await sleep(5000);
      }
    }
  };
}
