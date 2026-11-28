// One world: Stillwater and Lamplight read each other's records. Lamplight needs everyone's fishing
// level (a descent brings a draught for every ten), and both show the same world messages: firsts,
// records, masteries, the deepest anyone has been, and the hours when something happened.
import * as Coast from "../coast/src/rules";
import * as Deep from "../deep/src/rules";
import { relicName, copiesOf, BOTTOM, BOTTOM_NAME } from "../deep/src/dungeon";
import { rarity } from "../coast/src/fish";
import { eventOf, hourStart, HOUR, type WorldEvent } from "./events";

type Rec = Coast.Rec;
type Block = Coast.Block;
type Net = { read: (topic: string, o: any) => Promise<any[]>; check: (id: any) => Promise<any>; api: { tip: () => Promise<{ height: number }> } };

// records whose authors are proven (or our own, still pending)
const proven = new Map<string, string>();
export async function readChecked(net: Net, topic: string, limit: number): Promise<Rec[]> {
  const rows = await net.read(topic, { limit, check: false });
  const todo = rows.filter(r => !r.pending && !proven.has(r.id));
  for (let i = 0; i < todo.length; i += 6) {
    const got = await Promise.all(todo.slice(i, i + 6).map(async r => ({ r, c: await net.check(r.id) })));
    for (const { r, c } of got) if (c.ok) proven.set(r.id, c.author);
  }
  return rows.filter(r => r.pending || proven.has(r.id)).map(r => ({ ...r, author: r.author ?? proven.get(r.id) }));
}

// a world message: "@0x…" where a person's name goes
export type Message = { height: number; text: string; game: "stillwater" | "lamplight"; big?: boolean };
export type World = {
  tip: number; sits: Rec[]; keeps: Rec[]; says: Rec[]; gos: Rec[]; ends: Rec[];
  coast: Coast.Coast; deep: Deep.History; fishing: (who: string, at?: number) => number;
  messages: Message[]; eventNow: WorldEvent; eventOf: (h: number) => Promise<WorldEvent>;
};
export const MASTERY = [50, 75, 90, 99];

export async function loadWorld(net: Net, block: (h: number) => Promise<Block>, only?: "stillwater" | "lamplight"): Promise<World> {
  const tip = (await net.api.tip()).height;
  const [sits, keeps, says, gos, ups, falls, downs] = await Promise.all([
    readChecked(net, Coast.SIT, 800), readChecked(net, Coast.KEEP, 1500), only === "lamplight" ? [] : readChecked(net, Coast.SAY, 60),
    readChecked(net, Deep.GO, 500), readChecked(net, Deep.UP, 800), readChecked(net, Deep.FELL, 800), readChecked(net, Deep.DOWN, 3000),
  ]);
  const coast = await Coast.coast(sits, keeps, block, tip);
  const fishing = (who: string, at = tip) => Coast.levelFor(coast.xpOf(who.toLowerCase(), at));
  const ends = [...ups, ...falls, ...downs];
  const deep = await Deep.history(gos, ends, block, fishing);
  const evAt = async (h: number) => { const b = await block(hourStart(h)).catch(() => null); return b ? eventOf(b.hash) : null; };
  const messages: Message[] = [];
  // Stillwater: firsts, records, specimens
  const best = new Map<string, number>();
  for (const k of coast.kept) {
    const n = k.catch.species.name, r = rarity(k.catch.species), had = best.get(n);
    if (k.nth === 1) messages.push({ height: k.landed, game: "stillwater", text: `@${k.by} caught the first ${n} ever.`, big: r === "rare" || r === "legendary" });
    else if (had !== undefined && k.catch.cm > had && (r === "scarce" || r === "rare" || r === "legendary")) messages.push({ height: k.landed, game: "stillwater", text: `@${k.by} caught the biggest ${n} ever, ${k.catch.cm >= 100 ? `${(k.catch.cm / 100).toFixed(2)} m` : `${k.catch.cm.toFixed(1)} cm`}.` });
    if (k.catch.specimen) messages.push({ height: k.landed, game: "stillwater", text: `@${k.by} caught a specimen ${n}.`, big: true });
    best.set(n, Math.max(had ?? 0, k.catch.cm));
  }
  // fishing masteries: the block each fisher crossed 50, 75, 90 and 99
  for (const f of coast.fishers) {
    const lvl = fishing(f);
    for (const m of MASTERY) {
      if (lvl < m) break;
      let lo = 0, hi = tip;
      while (lo < hi) { const mid = (lo + hi) >> 1; if (fishing(f, mid) >= m) hi = mid; else lo = mid + 1; }
      messages.push({ height: lo, game: "stillwater", big: m === 99, text: m === 99 ? `@${f} has mastered fishing: level 99.` : `@${f} reached fishing level ${m}.` });
    }
  }
  // Lamplight: deeper than anyone, and the relics there are only one of
  for (const [d, x] of deep.firstTo) if (d > 1) {
    const r = [...deep.returns, ...deep.falls].find(e => e.by === x.by && e.at === x.at);
    messages.push({ height: r?.height ?? 0, game: "lamplight", text: `@${x.by} reached floor ${d}, deeper than anyone.`, big: d >= 15 });
  }
  for (const [id, x] of deep.home) if (copiesOf(relicName(id)) === 1)
    messages.push({ height: x.height, game: "lamplight", big: true, text: id === BOTTOM ? `@${x.by} brought up the ${BOTTOM_NAME}. There is only one, and it is theirs.` : `@${x.by} brought up the ${relicName(id)}, the only one.` });
  // the hours something happened, over the last three days
  for (let h = hourStart(Math.max(0, tip - 72 * HOUR)); h <= tip; h += HOUR) {
    const e = await evAt(h);
    if (e === "shoal") messages.push({ height: h, game: "stillwater", text: "A shoal came in at Stillwater. Rare fish are biting, for the hour." });
    if (e === "sleep") messages.push({ height: h, game: "lamplight", text: "The deep is sleeping. Its monsters won't stir until you're beside them, for the hour." });
  }
  messages.sort((a, b) => b.height - a.height);
  return { tip, sits, keeps, says, gos, ends, coast, deep, fishing, messages, eventNow: await evAt(tip), eventOf: evAt };
}

// The banner over a game: the newest world messages in turn, a big one marked
export function banner(el: HTMLElement, messages: Message[], tip: number, name: (a: string) => string) {
  const esc = (s: string) => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
  const recent = messages.filter(m => m.height > tip - 3 * 24 * HOUR).slice(0, 8);
  const ago = (h: number) => { const m = Math.max(0, tip - h) * 2; return m < 2 ? "just now" : m < 60 ? `${m} minutes ago` : m < 120 ? "an hour ago" : m < 48 * 60 ? `${Math.floor(m / 60)} hours ago` : `${Math.floor(m / 1440)} days ago`; };
  const line = (m: Message) => `<span class="src ${m.game}">${m.game === "stillwater" ? "Stillwater" : "Lamplight"}</span><span class="what">${esc(m.text).replace(/@(0x[0-9a-fA-F]{40})/g, (_, a) => `<b>${esc(name(a))}</b>`)}</span><span class="when">${ago(m.height)}</span>`;
  const st = el as HTMLElement & { _i?: number; _t?: number; _list?: Message[] };
  clearInterval(st._t);
  if (!recent.length) { el.hidden = true; return; }
  el.hidden = false;
  st._list = recent; st._i = 0;
  const show = () => { const m = st._list![st._i! % st._list!.length]; el.className = `news${m.big ? " big" : ""}`; el.innerHTML = line(m); el.firstElementChild?.parentElement?.animate?.([{ opacity: 0, transform: "translateY(4px)" }, { opacity: 1, transform: "none" }], { duration: 250, easing: "steps(3)" }); st._i!++; };
  show();
  if (recent.length > 1) st._t = setInterval(show, 7000) as any;
}
