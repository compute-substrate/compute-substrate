// Writing for the games, so nobody ever sees an error meant for a programmer. Every move is a
// record, and a record costs a little to write. When a write can't go through, this works out why
// and handles it, saying it in plain words:
//
//   - the last move is still settling (what's left comes back once it's in, a minute or two):
//     wait, then write by itself
//   - a first-timer with nothing yet: take a free start (once, and once more if it never comes),
//     wait for it, then write by itself
//   - used up for real: a panel that says what that means. Under Doorway, a button to add more;
//     once it arrives the move goes through by itself
//   - the network didn't answer: say so, and that nothing was spent
//
// It throws HANDLED when it has already said everything; the page only says "" or nothing.
import { welcome, openInvites, claimInvite, doorwayAdd, type BrowserKey } from "../kit/src/index";
import { notice, type Look } from "./welcome";
import { saveCopy } from "./keepsafe";

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));
export const HANDLED = Object.assign(new Error("shown already"), { handled: true });
const NEED = 25_000_000n; // one record
const working = (s: string) => `<span class="working">${s}</span>`;

// what an error from writing means, whoever's wallet it came from
export const outOf = (m: string) => /not.enough|NOT_ENOUGH/i.test(m);
const offline = (m: string) => /fetch|network|load failed|timed? ?out|NODE_5\d\d|Doorway answered 5/i.test(m);
const busy = (m: string) => /already spent|in mempool|conflict|missing utxo|prevout/i.test(m);

// While a move is on its way, the page shows one loading bar for the whole of it (a free start,
// waiting for coins to arrive or settle, and the move itself landing), not a line per step: `quiet`
// is told when the writer is working on something behind it, so the page can keep that bar up.
export function makeWriter(net: any, me: BrowserKey, show: (html: string) => void, look: Look, invites = "csd.welcome", quiet?: (on: boolean) => void) {
  let starting: Promise<boolean> | null = null;
  const sum = (us: { value: bigint | number | string }[]) => us.reduce((s, u) => s + BigInt(u.value), 0n);
  // what can be spent now, and what's tied up in moves still on their way
  const wallet = async () => {
    try {
      const [now, all] = await Promise.all([net.api.utxos(me.address), net.api.utxos(me.address, true)]);
      return { now: sum(now), settling: sum(all) > sum(now) };
    } catch { return null; }
  };
  // true when a free start was actually taken for this key
  const freeStart = async (again: boolean) => {
    if (!again && await welcome(net, me, invites).catch(() => null)) return true;
    const open = await openInvites(net, invites).catch(() => []);
    for (const o of open.sort(() => Math.random() - 0.5)) { try { await claimInvite(net, o.code, me.address); return true; } catch {} }
    return false;
  };
  // wait until there's enough for a record (or give up after `ms`), saying `line` meanwhile
  const waitFor = async (line: string, ms: number) => {
    if (quiet) quiet(true); else show(working(line));
    for (const end = Date.now() + ms; Date.now() < end; await sleep(6000)) { const w = await wallet(); if (w && w.now >= NEED) return true; }
    return false;
  };
  // the panel for having used it all up. `none`: this key never got its free start, because none
  // were open just then (so coming back later really can help)
  const usedUp = (none: boolean) => new Promise<boolean>(resolve => notice({
    look, kicker: "Before your next move", title: none ? "No free starts right now" : "You've used up what you had",
    lead: none
      ? "Everything you do here is written down for good, so everyone sees the same world and nobody can take it back. Writing something down costs a little. Newcomers get a free start, but none are left just now."
      : "Everything you do here is written down for good, so everyone sees the same world and nobody can take it back. Writing something down costs a little, and you've used what you had.",
    points: none ? [
      ["Come back a little later", "People leave free starts for newcomers now and then."],
      ["Or start in Doorway", `Open Fathom in <a href="https://doorway.place" target="_blank" rel="noopener">Doorway</a>, where you can add what you need yourself.`],
    ] : [
      ["Nothing is lost", "Your level, your catches and your finds are all still yours. Only the next move is waiting."],
      me.doorway
        ? ["Add more in Doorway", "It takes a minute. Your move goes through by itself once it's there."]
        : ["Carry on in Doorway", `The free start is once per person. Save a copy of yourself, open Fathom in <a href="https://doorway.place" target="_blank" rel="noopener">Doorway</a> and bring the copy in. There you can add more.`],
    ],
    button: me.doorway ? "Add more" : none ? "Okay" : "Save a copy", secondary: none ? undefined : "Not now",
    onClose: resolve,
  }));

  return async function write(topic: string, text: string): Promise<void> {
    // a free start is for a newcomer: twice at most for a key, ever (the second if the first never came)
    const tried = `games.freestart.${me.address}`;
    let freeTries = 0; try { freeTries = +(localStorage.getItem(tried) ?? 0); } catch {}
    for (let i = 0; ; i++) {
      try { await net.write(me.signer(net), topic, text); show(""); return; }
      catch (e: any) {
        const m = String(e?.message ?? e);
        if (/Declined/.test(m)) { show(""); throw HANDLED; }
        if (offline(m)) { show("Couldn't reach the network just now. Nothing was spent. Try again in a moment."); throw HANDLED; }
        if (i > 60) { show("That didn't go through. Nothing was spent. Try again in a minute."); throw HANDLED; }
        if (!outOf(m) && !busy(m)) { console.error(e); show("That didn't go through. Nothing was spent. Try again in a minute."); throw HANDLED; }
        const w = await wallet();
        // the last move is still on its way: what's left comes back with it
        if (busy(m) || w?.settling) {
          if (await waitFor("Your last move is still settling. This one goes through right after", 6 * 60_000)) continue;
          show("Your last move is taking a while to settle. Try again in a few minutes."); throw HANDLED;
        }
        // Doorway's own add window already opened (from its approval window): wait for it
        if (me.doorway && /Topping up in Doorway/.test(m)) {
          if (await waitFor("Waiting for what you added. Your move goes through by itself", 15 * 60_000)) continue;
          show(""); throw HANDLED;
        }
        // a first-timer here on the web: a free start, then by itself. Only a start actually taken
        // counts towards the two; when none were open, say so, and the next move tries again
        let none = false;
        if (!me.doorway && freeTries < 2) {
          if (quiet) quiet(true); else show(working("Getting your free start ready. The first time takes a minute or two"));
          starting ??= freeStart(freeTries === 1).finally(() => { starting = null; });
          if (await starting) {
            freeTries++; try { localStorage.setItem(tried, String(freeTries)); } catch {}
            if (await waitFor("Getting your free start ready. The first time takes a minute or two", 3 * 60_000)) continue;
            if (freeTries < 2) continue;
          } else none = freeTries === 0;
        }
        // used up, for real
        show("");
        const add = await usedUp(none);
        if (!me.doorway && !none && add) saveCopy(me, { game: "Fathom", file: "fathom-key.txt" });
        if (me.doorway && add) {
          doorwayAdd();
          if (await waitFor("Waiting for what you added. Your move goes through by itself", 15 * 60_000)) continue;
          show("");
        }
        throw HANDLED;
      }
    }
  };
}
