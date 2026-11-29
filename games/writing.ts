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
import { openInvites, claimInvite, doorwayAdd, type BrowserKey } from "../kit/src/index";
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
// Where free starts come from, in order: Fathom's own (bigger, left for Fathom's newcomers), then the
// pool every app shares
export const FREE_STARTS = ["fathom.welcome", "csd.welcome"];
// A free start is once per key, kept count of in this browser: one, and a second only if the first
// never arrived (someone took the same invite a moment before, say). `arrived` is set by any move
// that goes through.
const get = (k: string) => { try { return localStorage.getItem(k); } catch { return null; } };
const set = (k: string, v: string) => { try { localStorage.setItem(k, v); } catch {} };
export function freeStarts(me: BrowserKey) {
  let taken = +(get(`games.freestart.${me.address}`) ?? 0);
  if (!taken && get(`${me.slot}.welcomed`) === me.address) taken = 1; // from before this was counted here
  return { taken, arrived: get(`games.freestart.arrived.${me.address}`) === "1" };
}
const arrived = (me: BrowserKey) => set(`games.freestart.arrived.${me.address}`, "1");
// take one from the first pool with one open; true when it was taken
export async function takeFreeStart(net: any, me: BrowserKey, pools: string[] = FREE_STARTS): Promise<boolean> {
  if (me.doorway) return false;
  for (const pool of pools) {
    const open = await openInvites(net, pool).catch(() => []);
    for (const o of open.sort(() => Math.random() - 0.5)) {
      try { await claimInvite(net, o.code, me.address); set(`games.freestart.${me.address}`, String(freeStarts(me).taken + 1)); return true; } catch {}
    }
  }
  return false;
}
// on opening a game: a key that's never had anything gets its free start right away
export async function welcomeNew(net: any, me: BrowserKey) {
  if (me.doorway || !me.kept || freeStarts(me).taken) return;
  if ((await net.api.utxos(me.address, true).catch(() => [1])).length) return;
  await takeFreeStart(net, me);
}

// `words`: the used-up panel in a game's own words (what's written, and what becomes of what you've
// done meanwhile); without them, Stillwater's and Lamplight's
export type Words = { kicker: string; lead: string; leadNone: string; kept: [string, string]; keptToo?: boolean };
export function makeWriter(net: any, me: BrowserKey, show: (html: string) => void, look: Look, invites: string[] = FREE_STARTS, quiet?: (on: boolean) => void, words: Partial<Words> = {}) {
  const W: Words = { kicker: "Before your next move",
    lead: "Everything you do here is written down for good, so everyone sees the same world and nobody can take it back. Writing something down costs a little, and you've used what you had.",
    leadNone: "Everything you do here is written down for good, so everyone sees the same world and nobody can take it back. Writing something down costs a little. Newcomers get a free start, but none are left just now.",
    kept: ["Nothing is lost", "Your level, your catches and your finds are all still yours. Only the next move is waiting."], ...words };
  let starting: Promise<boolean> | null = null;
  const sum = (us: { value: bigint | number | string }[]) => us.reduce((s, u) => s + BigInt(u.value), 0n);
  // what can be spent now, and what's tied up in moves still on their way
  const wallet = async () => {
    try {
      const [now, all] = await Promise.all([net.api.utxos(me.address), net.api.utxos(me.address, true)]);
      return { now: sum(now), settling: sum(all) > sum(now) };
    } catch { return null; }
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
    look, kicker: W.kicker, title: none ? "No free starts right now" : "You've used up what you had",
    lead: none ? W.leadNone : W.lead,
    points: none ? [
      ...(W.keptToo ? [W.kept] : []),
      ["Come back a little later", "People leave free starts for newcomers now and then."],
      ["Or start in Doorway", `Open Fathom in <a href="https://doorway.place" target="_blank" rel="noopener">Doorway</a>, where you can add what you need yourself.`],
    ] : [
      W.kept,
      me.doorway
        ? ["Add more in Doorway", "It takes a minute. Your move goes through by itself once it's there."]
        : ["Carry on in Doorway", `The free start is once per person. Save a copy of yourself, open Fathom in <a href="https://doorway.place" target="_blank" rel="noopener">Doorway</a> and bring the copy in. There you can add more.`],
    ],
    button: me.doorway ? "Add more" : none ? "Okay" : "Save a copy", secondary: none ? undefined : "Not now",
    onClose: resolve,
  }));

  // (`usedUp`: the last write stopped at the used-up panel, so whoever writes behind the scenes knows not
  // to keep trying, and showing it, until there's a reason to)
  const write = Object.assign(async function (topic: string, text: string): Promise<void> {
    let again = false;
    for (let i = 0; ; i++) {
      try { await net.write(me.signer(net), topic, text); arrived(me); write.usedUp = false; show(""); return; }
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
        // a newcomer here on the web: their free start (or a second, if the first never came), then
        // by itself. If none are open just now, say so: the next move tries again
        const f = freeStarts(me);
        let none = false;
        if (!me.doorway && !again && (f.taken === 0 || (f.taken === 1 && !f.arrived))) {
          again = true;
          if (quiet) quiet(true); else show(working("Getting your free start ready. The first time takes a minute or two"));
          // one taken a moment ago (as the page opened) and still on its way: wait for that first
          if (f.taken === 1 && await waitFor("Getting your free start ready. The first time takes a minute or two", 3 * 60_000)) continue;
          starting ??= takeFreeStart(net, me, invites).finally(() => { starting = null; });
          if (await starting) {
            if (await waitFor("Getting your free start ready. The first time takes a minute or two", 3 * 60_000)) continue;
            show("Your free start is still on its way. Try again in a minute."); throw HANDLED;
          } else none = f.taken === 0;
        }
        // used up, for real
        show(""); write.usedUp = true;
        const add = await usedUp(none);
        if (!me.doorway && !none && add) saveCopy(me, { game: "Fathom", file: "fathom-key.txt", where: "tap the question mark" });
        if (me.doorway && add) {
          doorwayAdd();
          if (await waitFor("Waiting for what you added. Your move goes through by itself", 15 * 60_000)) continue;
          show("");
        }
        throw HANDLED;
      }
    }
  }, { usedUp: false });
  return write;
}
