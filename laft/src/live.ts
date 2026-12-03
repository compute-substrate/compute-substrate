// A shared program, running. The world is worked out on this machine from the cartridge and every
// message it was sent (the machine's openWorld); the copy you look at runs f() and is handed the
// world's variables each time the world moves on. What f() asks to send is only held up for you to
// send or not.
//
// A cartridge that isn't on the network (the launch library's, or a draft) is tried out the same way,
// against nothing: "blocks" pass every two seconds, and what's sent stays here.
//
// A cartridge that sees other shared programs has those worked out too, from their own messages. One
// with no m() or b() of its own is only a way of looking: there's nothing of its own to work out.
import { M } from "./engine.ts";
import type { Machine, Msg, World } from "./rule.ts";
import { uses, type Cart, type Net } from "./net.ts";
import type { Hand } from "./face.ts";
const { boot, openWorld, whoNum, msgValues } = M;

const TRY_BLOCK = 2000;                     // a block, when trying one out (ms)
const KEEP_EVERY = 40;                      // blocks between putting away where a world has got to
export type Live = ReturnType<typeof runShared>;
type Say = (s: string, done?: boolean) => void;

// (`hand`: what the person looking has typed into its plain face and pressed there, face.ts; f() asks about it each frame)
export function runShared(c: Cart, net: Net, o: { quiet?: boolean; onChange?: () => void; hand?: Hand } = {}) {
  const hand: Hand = o.hand ?? { fields: {}, press: "" };
  const off = !!c.builtin || c.id === "draft" || c.pending;            // not on the network (yet)
  const viewer = !c.shared, trying = off && !viewer;                    // tried out here, on a clock of its own
  const birth = trying ? 0 : off ? 0 : c.height, started = Date.now();
  let world: World | null = null, view: Machine | null = null, fault: string | null = null;
  const box = new Map<string, Msg[]>(), msgsOf = (id: string) => box.get(id) ?? [];
  let landing = 0, tip = birth, netTip = 0, from = -1, seal = "", stamp = -1, keptAt = -1, stopped = false, loaded = false, done = false;
  let ask: (number | string)[] | null = null, askTo: string | null = null, askBad = false, me = "you", sending = false, typed = "", quiet = !!o.quiet;
  const mineTry: Msg[] = [];
  const titles = new Map(c.built.filter(b => b.see).map(b => [b.id, b.title]));
  // the names of the people a face might speak of: whoever wrote it, whoever is looking, and everyone who has sent it (or what it sees) a message
  const naming = () => { if (!view) return; const names: Record<string, string> = {}, add = (by: string) => { names[String(whoNum(by))] = net.who(by); }; add(trying ? "you" : c.by); add(me); for (const ms of box.values()) for (const x of ms) add(x.by); view.at.names = names; };
  try {
    world = openWorld({ code: c.code, id: c.id, by: trying ? "you" : c.by, birth, use: uses, apart: trying, viewer });
    view = boot(c.code, `world|${c.id}`, { at: { blk: birth, who: whoNum(trying ? "you" : c.by) }, use: uses, from: c.id, hold: true });
    world.show(view); view.start(); view.at.who = 0; view.at.me = whoNum("you");
    fault = view.fault;
  } catch (e) { fault = (e as Error).message; }
  const real = !trying;                                                 // it goes by the network's own blocks
  const seesReal = () => (world?.sees.length ?? 0) > 0;

  // ---- the network's side: the newest block, and every message so far (its own, and those of what it sees) ----
  async function load() {
    if (stopped || !world) return;
    try {
      if (trying) box.set(c.id, mineTry);
      if (real || seesReal()) {
        me = await net.mine(); if (view) view.at.me = whoNum(me);
        const t = await net.tip(); let most = t, mine = 0;
        if (real && !viewer) { const got = await net.messages(c); box.set(c.id, got.msgs); mine = got.landing; if (got.msgs.length) most = Math.max(most, got.msgs[got.msgs.length - 1].height); }
        await Promise.all(world.sees.map(async x => { const got = await net.messages({ id: x.id, height: x.birth }); box.set(x.id, got.msgs); mine += got.landing; if (got.msgs.length) most = Math.max(most, got.msgs[got.msgs.length - 1].height); }));
        landing = mine; netTip = most; if (real) tip = most; naming();
        const first = !loaded; loaded = true;
        // (a message has moved, or turned up in a block already passed: back to what was kept, if that still stands, or to the beginning)
        if ((first || !world.holds(msgsOf)) && keepable) { const k = await net.kept.get(c.id); if (stopped) return; if (world.resume(k, msgsOf)) { keptAt = world.at; stamp = -1; } else if (!first) { world.restart(); stamp = -1; } }       // (taken up from what was kept, or begun again: what's shown has to be drawn afresh, whatever the count of changes says)
        if (from < 0) from = world.at;
      } else { loaded = true; if (from < 0) from = 0; naming(); }
    } catch {}
  }
  const keepable = !off;
  let timer: ReturnType<typeof setTimeout> | null = null;
  const again = () => { if (stopped) return; timer = setTimeout(async () => { await load(); again(); }, real || seesReal() ? (net.online() ? (quiet ? 45000 : 12000) : 1500) : 4000); };
  load().then(again);

  function sync() {
    if (!world || !view) return;
    world.show(view); seal = world.read().seal; stamp = world.stamp; o.onChange?.();
  }
  // how far there is to go: the programs on the network, by its blocks; one tried out here, by its own clock
  const left = () => { if (!world || !loaded || world.dead) return 0; const w = real || seesReal() ? Math.max(0, netTip - world.at) : 0; return w + (trying ? Math.max(0, tip - world.height) : 0); };
  return {
    cart: c, trying, viewer, hand,
    get view() { return view; }, get fault() { return fault ?? view?.fault ?? null; },
    // thirty times a second: work on toward the newest block for a few milliseconds, then draw a frame
    frame(buttons: number, budget = 9) {
      if (!world || !view || stopped) return;
      if (trying) tip = Math.floor((Date.now() - started) / TRY_BLOCK);
      if (loaded) done = world.advance(msgsOf, tip, performance.now() + budget, netTip);
      if (loaded && world.stamp !== stamp) {
        sync();
        if (keepable && done && world.at - keptAt >= KEEP_EVERY) { keptAt = world.at; net.kept.set(c.id, world.keep()); }
      }
      view.at.typed = typed; view.at.fields = hand.fields; view.at.press = hand.press; hand.press = "";
      view.step(buttons);
      const out = view.take();
      if (out && !sending) {
        const v = msgValues(out.vals as (number | string)[]); ask = v ?? (out.vals as (number | string)[]); askTo = out.to; askBad = !v; o.onChange?.();
        if (!(trying && out.to === null)) net.welcome();     // something to send to the network: a newcomer's free start is looked for now
      }
    },
    // where it has got to
    get status() {
      const w = world, net0 = !!w && (real || (seesReal() && netTip > w.at && !w.dead));      // counting by the network's blocks (or, tried out here, by its own)
      const at = !w ? 0 : net0 ? w.at : w.height, to = net0 ? netTip : tip;
      return { loaded, height: at, tip: to, behind: left(), from, span: Math.max(1, to - Math.max(0, from)), birth: w && net0 ? w.since() : 0, messages: viewer ? 0 : msgsOf(c.id).length, landing, seal, dead: w?.dead ?? null, fault: w?.fault ?? null, faults: w?.faults ?? 0, me };
    },
    get ask() { return ask; }, get askBad() { return askBad; }, get sending() { return sending; },
    // (when what's asked for is a message to another program it sees: that program's name)
    get askTo() { return askTo === null ? null : titles.get(askTo) ?? "another program"; },
    // the programs it sees, by name
    seeing: [...titles.values()],
    drop() { ask = null; askTo = null; o.onChange?.(); },
    set typed(s: string) { typed = s.slice(0, 120); },
    // looked at less closely (an icon, a shelf), it asks the network less often
    set quiet(q: boolean) { if (quiet && !q) load(); quiet = q; },
    // send what the cartridge asked to: one record, which every machine will run through m()
    async send(say: Say): Promise<boolean> {
      if (!ask || askBad || sending) return false;
      const vals = ask, to = askTo;
      // one tried out here keeps what's sent to itself; a message to a program it sees is a real one
      if (trying && to === null) { mineTry.push({ id: `try-${String(mineTry.length).padStart(6, "0")}`, height: Math.floor((Date.now() - started) / TRY_BLOCK) + 1, time: Math.floor(Date.now() / 1000), by: "you", args: vals }); ask = null; naming(); say("Sent, here only: this copy isn't on the network.", true); o.onChange?.(); return true; }
      if (to === null && viewer) { ask = null; say("There's nothing here to send to: this cartridge has no m() of its own."); o.onChange?.(); return false; }
      sending = true; o.onChange?.();
      const id = await net.sendMsg(to ?? c.id, vals, say).catch(() => null);
      sending = false; if (id) { ask = null; askTo = null; landing++; }
      o.onChange?.(); load();
      return !!id;
    },
    look: load,                                 // ask the network again now, without waiting for the next time round
    stop() { stopped = true; if (timer) clearTimeout(timer); },
  };
}
// ---- the words that go with it ----
const num = (n: number) => n.toLocaleString("en");
// How a running program stands, in a few words. It's shown under every program there is, so it stays short;
// `full` is for the one place a page says what's going on (the home's first program).
export function sharedText(live: Live, full = false): string {
  const st = live.status, c = live.cart, n = st.messages;
  const togo = () => `Working it out: ${num(st.behind)} ${st.behind === 1 ? "block" : "blocks"} to go.`, landing = st.landing ? `${st.landing === 1 ? "One of yours is" : `${st.landing} of yours are`} on the way.` : "";
  if (live.fault) return "It doesn't run.";
  // one that only looks: it has nothing of its own, and shows other programs as they stand
  if (live.viewer) { const names = live.seeing.length > 1 ? live.seeing.slice(0, -1).join(", ") + " and " + live.seeing[live.seeing.length - 1] : live.seeing[0] ?? "another program";
    return !st.loaded ? "Reading…" : st.behind > 0 ? togo() : `Reads ${names}.${landing ? " " + landing : ""}`; }
  if (live.trying) return c.pending ? "Landing. Until then it's tried out here." : `Tried out here. Nothing is sent.${st.fault ? ` (${st.fault})` : ""}`;
  if (!st.loaded) return "Reading…";
  if (st.dead) return `It ${st.dead}, and stays as it was.`;
  if (st.behind > 0) return togo();
  const msgs = n === 1 ? "one message" : `${num(n)} messages`;
  return (full ? `The same for everyone. ${n === 0 ? "Nobody has sent it anything yet." : `Your machine worked it out from ${msgs}.`}` : n === 0 ? "No messages yet." : `Worked out from ${msgs}.`) + (landing ? " " + landing : "");
}
// is it standing still: read, worked out, nothing of yours on the way
export const settled = (live: Live) => { const st = live.status; return !live.fault && !live.trying && st.loaded && !st.dead && st.behind <= 0 && !st.landing; };
export function askText(live: Live): { what: string; go: string; cost: string } {
  const vals = (live.ask ?? []).map(v => typeof v === "string" ? `"${v}"` : String(v)).join(", "), t = live.cart.title, to = live.askTo, here = live.trying && !to;
  return {
    what: live.askBad ? `${t} asked to send something that can't be sent.` : live.sending ? "Sending…" : vals ? `${t} asks to send${to ? ` to ${to}` : ""}: ${vals}` : `${t} asks to send ${to ? `${to} ` : ""}a message.`,
    go: here ? "Send (here only)" : "Send",
    cost: here || live.askBad ? "" : "One post, for good.",
  };
}
// (a seal as a picture and four letters: seal.ts)
export { sealMark } from "./seal.ts";
import { sealMark } from "./seal.ts";
