// One world, Fathom: Stillwater and Lamplight read each other's records. Lamplight needs everyone's fishing
// logs and cooked fish (a descent brings torches and food), and both show the same world messages: firsts,
// records, masteries and the deepest anyone has been.
import * as Coast from "../coast/src/rules";
import * as Deep from "../deep/src/rules";
import { relicName, copiesOf, isBottom, ordinalWord } from "../deep/src/dungeon";
import { lookOf, type Look } from "./look";
import { readAll } from "./history";
import { rarity } from "../coast/src/fish";
import { eventOf, hourStart, HOUR, type WorldEvent } from "./events";

type Rec = Coast.Rec;
type Block = Coast.Block;
type Net = { node: string; read: (topic: string, o: any) => Promise<any[]>; check: (id: any) => Promise<any>; api: { tip: () => Promise<{ height: number }> } };


// a world message: "@0x…" where a person's name goes
export type Message = { height: number; text: string; game: "stillwater" | "lamplight"; big?: boolean };
export type World = {
  tip: number; sits: Rec[]; keeps: Rec[]; says: Rec[]; chops: Rec[]; gos: Rec[]; ends: Rec[];
  coast: Coast.Coast; deep: Deep.History; fishing: (who: string, at?: number) => number; woodcutting: (who: string, at?: number) => number;
  // torches someone would bring if they went down now (what their logs make, less what they've taken)
  torchesNow: (who: string) => number;
  // the cooked fish someone would bring if they went down now
  foodNow: (who: string) => number[];
  cooking: (who: string, at?: number) => number;
  // how someone looks, in both games: their colours, what they've brought up and wear, their capes
  look: (who: string) => Look;
  messages: Message[]; eventNow: WorldEvent; eventOf: (h: number) => Promise<WorldEvent>;
};
export const MASTERY = [50, 75, 90, 99];

export async function loadWorld(net: Net, block: (h: number) => Promise<Block>, only?: "stillwater" | "lamplight"): Promise<World> {
  const tip = (await net.api.tip()).height;
  (block as { setTip?: (t: number) => void }).setTip?.(tip);
  const [sits0, keeps, says, gos0, ups, falls, downs, chops0] = await Promise.all([
    // every record each topic has ever had (talk: just the newest), kept in this browser once settled
    readAll(net, Coast.SIT, tip), readAll(net, Coast.KEEP, tip), only === "lamplight" ? [] : readAll(net, Coast.SAY, tip, 60),
    readAll(net, Deep.GO, tip), readAll(net, Deep.UP, tip), readAll(net, Deep.FELL, tip), readAll(net, Deep.DOWN, tip), readAll(net, Coast.CHOP, tip),
  ]);
  // a keep that carries on is a sitting too, and an ending that goes again is a going-down too
  const more = Coast.unfold(keeps), sits = [...sits0, ...more.sits], chops = [...chops0, ...more.chops];
  const coast = await Coast.coast(sits, keeps, block, tip, chops);
  const fishing = (who: string, at = tip) => Coast.levelFor(coast.xpOf(who.toLowerCase(), at));
  const woodcutting = (who: string, at = tip) => Coast.levelFor(coast.wcXpOf(who.toLowerCase(), at));
  const logs = (who: string, at: number) => coast.logsOf(who.toLowerCase(), at);
  const ends = [...ups, ...falls, ...downs], gos = Deep.withGos(gos0, ends);
  const cooking = (who: string, at = tip) => Coast.levelFor(coast.cookXpOf(who.toLowerCase(), at));
  const food = (who: string, at: number) => coast.foodOf(who.toLowerCase(), at).map(c => ({ sit: c.sit, height: c.height, heal: c.heal }));
  const deep = await Deep.history(gos, ends, block, logs, food, tip);
  const foodNow = (who: string) => Deep.foodFor([...gos.filter(g => !g.pending), { id: "0x" + "f".repeat(64), text: "go", height: Math.max(tip + 1, 0), time: 0, author: who }], food).get("0x" + "f".repeat(64)) ?? [];
  const torchesNow = (who: string) => Deep.torchesFor([...gos.filter(g => !g.pending), { id: "0x" + "f".repeat(64), text: "go", height: tip + 1, time: 0, author: who }], logs).get("0x" + "f".repeat(64)) ?? 0;
  const evAt = async (h: number) => { const b = await block(hourStart(h)).catch(() => null); return b ? eventOf(b.hash) : null; };
  const messages: Message[] = [];
  // Stillwater: firsts, records, specimens
  const best = new Map<string, number>();
  for (const k of coast.kept) {
    const n = k.catch.species.name, r = rarity(k.catch.species), had = best.get(n);
    if (k.catch.species.hat) { if (k.nth === 1) messages.push({ height: k.landed, game: "stillwater", big: true, text: `@${k.by} fished up the first ${n}.` }); continue; }
    if (k.nth === 1) messages.push({ height: k.landed, game: "stillwater", text: `@${k.by} caught the first ${n} ever.`, big: r === "rare" || r === "legendary" });
    else if (had !== undefined && k.catch.cm > had && (r === "scarce" || r === "rare" || r === "legendary")) messages.push({ height: k.landed, game: "stillwater", text: `@${k.by} caught the biggest ${n} ever, ${k.catch.cm >= 100 ? `${(k.catch.cm / 100).toFixed(2)} m` : `${k.catch.cm.toFixed(1)} cm`}.` });
    if (k.catch.specimen) messages.push({ height: k.landed, game: "stillwater", text: `@${k.by} caught a specimen ${n}.`, big: true });
    best.set(n, Math.max(had ?? 0, k.catch.cm));
  }
  // masteries: the block each fisher (and woodcutter) crossed 50, 75, 90 and 99
  for (const [skill, who, level] of [["fishing", coast.fishers, fishing], ["woodcutting", coast.choppers, woodcutting], ["cooking", coast.cooks, cooking]] as const) for (const f of who) {
    const lvl = level(f);
    for (const m of MASTERY) {
      if (lvl < m) break;
      let lo = 0, hi = tip;
      while (lo < hi) { const mid = (lo + hi) >> 1; if (level(f, mid) >= m) hi = mid; else lo = mid + 1; }
      messages.push({ height: lo, game: "stillwater", big: m === 99, text: m === 99 ? `@${f} has mastered ${skill}: level 99.` : `@${f} reached ${skill} level ${m}.` });
    }
  }
  // all three at 99: the Fathom cape
  const at99 = new Map<string, number[]>();
  for (const m of messages) { const x = /^@(0x[0-9a-f]{40}) has mastered/.exec(m.text); if (x) at99.set(x[1], [...(at99.get(x[1]) ?? []), m.height]); }
  for (const [f, hs] of at99) if (hs.length >= 3) messages.push({ height: Math.max(...hs), game: "stillwater", big: true, text: `@${f} has mastered every skill. They wear the Fathom cape.` });
  // Lamplight: deeper than anyone, and the relics there are only one of
  for (const [d, x] of deep.firstTo) if (d > 1) {
    const r = [...deep.returns, ...deep.falls].find(e => e.by === x.by && e.at === x.at);
    messages.push({ height: r?.height ?? 0, game: "lamplight", text: `@${x.by} reached floor ${d}, deeper than anyone.`, big: d >= 15 });
  }
  for (const [id, x] of deep.home) if (copiesOf(relicName(id)) === 1)
    messages.push({ height: x.height, game: "lamplight", big: true, text: isBottom(id) ? `@${x.by} brought up the ${relicName(id)}. There is only one, and it is theirs.` : `@${x.by} brought up the ${relicName(id)}, the only one.` });
  // a deep falling in (or sinking), and the next one opening
  for (const a of deep.ages.slice(1)) messages.push({ height: a.from, game: "lamplight", big: true, text: deep.ages[a.n - 2].ended?.by ? `The ${ordinalWord(a.n - 1)} deep fell in. The ${ordinalWord(a.n)} deep is open.` : `The ${ordinalWord(a.n - 1)} deep sank. The ${ordinalWord(a.n)} deep is open.` });
  // (the hours when something's on, a shoal or a sleeping deep, show in the games themselves, not here)
  messages.sort((a, b) => b.height - a.height);
  const looks = new Map<string, Look>();
  const look = (who: string) => {
    const w = who.toLowerCase(), had = looks.get(w); if (had) return had;
    const owned = [...deep.home].filter(([, x]) => x.by === w).map(([id, x]) => [id, x.height] as [string, number]);
    const hats = coast.kept.filter(k => k.by === w && k.catch.species.hat).map(k => ({ id: `hat:${k.sit}:${k.height}`, name: k.catch.species.name, at: k.landed }));
    const l = lookOf(w, owned, { fishing: fishing(w), woodcutting: woodcutting(w), cooking: cooking(w) }, hats);
    looks.set(w, l); return l;
  };
  return { tip, sits, keeps, says, chops, gos, ends, coast, deep, fishing, woodcutting, torchesNow, foodNow, cooking, look, messages, eventNow: await evAt(tip), eventOf: evAt };
}

// The banner over a game: the newest world message, standing still. A new one slides in once.
export function banner(el: HTMLElement, messages: Message[], tip: number, name: (a: string) => string) {
  const esc = (s: string) => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
  const m = messages.find(m => m.height > tip - 3 * 24 * HOUR);
  if (!m) { el.hidden = true; return; }
  const ago = (h: number) => { const n = Math.max(0, tip - h) * 2; return n < 2 ? "just now" : n < 60 ? `${n} minutes ago` : n < 120 ? "an hour ago" : n < 48 * 60 ? `${Math.floor(n / 60)} hours ago` : `${Math.floor(n / 1440)} days ago`; };
  const st = el as HTMLElement & { _was?: string };
  const key = `${m.height}|${m.text}`, fresh = st._was !== undefined && st._was !== key;
  el.hidden = false;
  el.className = `news${m.big && fresh ? " big" : ""}`;
  el.innerHTML = `<span class="src ${m.game}">${m.game === "stillwater" ? "Stillwater" : "Lamplight"}</span><span class="what">${esc(m.text).replace(/@(0x[0-9a-fA-F]{40})/g, (_, a) => `<b>${esc(name(a))}</b>`)}</span><span class="when">${ago(m.height)}</span>`;
  if (fresh) el.animate?.([{ opacity: 0, transform: "translateY(4px)" }, { opacity: 1, transform: "none" }], { duration: 250, easing: "steps(3)" });
  st._was = key;
}
