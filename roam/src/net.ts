// Roam on the network. A save is one or more records under the topic "roam.save", each
// "roam <save> <i>/<n> <part>"; the parts together are where you ended up, then your inputs since
// the save before. Nothing else is kept anywhere.
//
// Your saves, in the order they landed, make a chain. Each stretch of play is drawn from a seed:
//   the first: from your address alone
//   after a save: from the block that save landed in (its last record's block), which nobody could
//   know while they played the stretch before it
// A save counts only if playing its inputs again, from where the save before left you and with its
// seed, ends exactly where it says. One that doesn't is passed over: you carry on from the last one
// that did (and the next seed still comes from the block it landed in).
import * as S from "./sim";
import { fromRecords, toRecords, saveText } from "./log";
import { readAll, type Row } from "../../games/history";
import { blockReader } from "../../games/blocks";

export const TOPIC = "roam.save";
const sha = async (t: string) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t)))].map(b => b.toString(16).padStart(2, "0")).join("");
export const firstSeed = (addr: string) => sha(`roam|first|${addr.toLowerCase()}`);
export const seedAfter = (blockHash: string, tag: string) => sha(`roam|${blockHash.toLowerCase().replace(/^0x/, "")}|${tag}`);

export type Saved = { tag: string; height: number; you: S.Player; evs: S.Ev[]; records: number; chars: number; good: boolean; pending: boolean };
export type Chain = { you: S.Player; seed: string; saves: Saved[]; checkedMs: number; ticks: number; waiting: Saved | null };

// your saves, grouped from their records, oldest first
export function savesOf(rows: Row[], addr: string) {
  const mine = rows.filter(r => r.author?.toLowerCase() === addr.toLowerCase() && r.text.startsWith("roam "));
  const by = new Map<string, Row[]>();
  for (const r of mine) { const tag = r.text.split(" ")[1]; by.set(tag, [...(by.get(tag) ?? []), r]); }
  const out: { tag: string; rows: Row[]; height: number; pending: boolean }[] = [];
  for (const [tag, rs] of by) out.push({ tag, rows: rs, height: Math.max(...rs.map(r => r.height || 0)), pending: rs.some(r => r.pending) });
  return out.sort((a, b) => a.height - b.height || (a.tag < b.tag ? -1 : 1));
}

export function makeNet(net: any, addr: string) {
  const block = blockReader(net.node);
  // everything you've saved, checked by playing it again
  async function chain(onProgress?: (done: number, of: number) => void): Promise<Chain> {
    const tip = (await net.api.tip()).height; (block as any).setTip?.(tip);
    const rows = await readAll(net, TOPIC, tip);
    const groups = savesOf(rows, addr);
    let you = S.NEW_PLAYER, seed = await firstSeed(addr), ticks = 0, ms = 0, waiting: Saved | null = null;
    const saves: Saved[] = [];
    for (let i = 0; i < groups.length; i++) {
      const g = groups[i], r = fromRecords(g.rows.map(x => x.text));
      // still on its way (or not all of it yet): nothing after it can be played until it lands
      if (g.pending || !r || g.height > tip) {
        if (r) waiting = { tag: g.tag, height: g.height, you: r.you, evs: r.evs, records: g.rows.length, chars: g.rows.reduce((n, x) => n + x.text.length, 0), good: false, pending: true };
        break;
      }
      const t0 = performance.now(), again = S.replay(you, seed, r.evs);
      ms += performance.now() - t0;
      const good = JSON.stringify(again.you) === JSON.stringify(r.you);
      if (good) { you = r.you; ticks += again.tick; }
      saves.push({ tag: g.tag, height: g.height, you: r.you, evs: r.evs, records: g.rows.length, chars: g.rows.reduce((n, x) => n + x.text.length, 0), good, pending: false });
      seed = await seedAfter((await block(g.height)).hash, g.tag);
      onProgress?.(i + 1, groups.length);
    }
    return { you, seed, saves, checkedMs: ms, ticks, waiting };
  }
  // a save, written: its records, one after another
  async function save(write: (topic: string, text: string) => Promise<void>, you: S.Player, evs: S.Ev[], seed: string, said?: (i: number, n: number) => void) {
    const text = saveText(you, evs), tag = (await sha(`${seed}|${text}`)).slice(0, 12), records = toRecords(tag, text);
    for (let i = 0; i < records.length; i++) { said?.(i + 1, records.length); await write(TOPIC, records[i]); }
    return { tag, records: records.length, chars: text.length };
  }
  // wait until that save has landed, all of it: then the next stretch's seed exists
  async function landed(tag: string, every = 8000): Promise<{ seed: string; height: number }> {
    for (;;) {
      try {
        const tip = (await net.api.tip()).height; (block as any).setTip?.(tip);
        const g = savesOf(await readAll(net, TOPIC, tip), addr).find(x => x.tag === tag);
        if (g && !g.pending && g.height <= tip) return { seed: await seedAfter((await block(g.height)).hash, tag), height: g.height };
      } catch {}
      await new Promise(r => setTimeout(r, every));
    }
  }
  return { chain, save, landed };
}
