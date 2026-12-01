// Chosen names. Someone who has a name on the network (got in Doorway) is shown by it everywhere in
// Fathom, instead of the two words their key makes. Read the same way as everything else here: the
// network's own name records, from the node, replayed by the names' own rules (Cairn's), each address
// shown by the one name those rules make its own. Nothing to set up in Fathom: get a name, and it
// shows; choose one in Doorway ("Show me as this"), and that's the one. A name that reads like
// someone's two words ("amber-heron") is left out, so nobody can take another player's.
import { resolve, primaryRankBefore, ACTIVATION_HEIGHT } from "@inversealtruism/cairnx-core";
import { eventOf, parseTx, hex } from "../app/resolver/src/main";
import { friendlyName } from "../kit/src/index";
import { chosenNames } from "./chosen";

const DOMAIN = "cairnx:v1", SPAN = 2000, SETTLED = 30;
let named = new Map<string, string>();
const KEY = (node: string) => `fathom.names.${node}`;
try { named = new Map(Object.entries(JSON.parse(localStorage.getItem("fathom.names.shown") ?? "{}"))); } catch {}

// someone's name: their chosen one if they have one, else their two words
export const nameOf = (a: string) => named.get(a.toLowerCase()) ?? friendlyName(a);
export const chose = (a: string) => named.has(a.toLowerCase());

// every name record, kept (those settled) so later visits only read what's new
const memo = new Map<string, Promise<boolean>>();
export function loadNames(node: string, tip: number): Promise<boolean> {
  const k = `${node}|${tip}`;
  if (!memo.has(k)) memo.set(k, load(node, tip).catch(() => false));
  return memo.get(k)!;
}
async function load(node: string, tip: number): Promise<boolean> {
  let kept: { to: number; events: any[] } = { to: ACTIVATION_HEIGHT - 1, events: [] };
  try { const j = JSON.parse(localStorage.getItem(KEY(node)) ?? "null"); if (j && Array.isArray(j.events)) kept = j; } catch {}
  const froms: number[] = [];
  for (let from = kept.to + 1; from <= tip; from += SPAN) froms.push(from);
  const fresh: any[] = [];
  for (let i = 0; i < froms.length; i += 6) {
    const parts = await Promise.all(froms.slice(i, i + 6).map(async from => {
      const r = await fetch(`${node}/events/${encodeURIComponent(DOMAIN)}/${from}/${SPAN}`, { signal: AbortSignal.timeout(60_000) });
      const j = r.ok ? await r.json() : null;
      if (!j?.ok) throw new Error("no names");
      return (j.events as any[]).map(e => { try { return eventOf(e.txid, parseTx(hex(e.tx_raw)), e.height, e.pos); } catch { return null; } }).filter(Boolean);
    }));
    for (const p of parts) fresh.push(...p);
  }
  const all = [...kept.events, ...fresh];
  const settled = tip - SETTLED;
  try { localStorage.setItem(KEY(node), JSON.stringify({ to: Math.max(kept.to, settled), events: all.filter(e => e.height <= settled) })); } catch {}
  // (the name each address is shown by, as every app reads it: one it has pointed at itself, which is
  // the names' own "this one is me", else one it simply holds, since getting a name points it nowhere)
  const next = chosenNames(Object.values(resolve(all, tip).names) as any[], primaryRankBefore);
  const changed = next.size !== named.size || [...next].some(([a, n]) => named.get(a) !== n);
  named = next;
  try { localStorage.setItem("fathom.names.shown", JSON.stringify(Object.fromEntries(next))); } catch {}
  return changed;
}
