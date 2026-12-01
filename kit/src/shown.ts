// Which name an address is shown by, the same in every app that reads the network's names.
//
//   1. A name it has pointed at itself. That is the names' own way of saying "this one is me"
//      (Cairn's primary name: held by the address, set to resolve to that same address, not lapsed
//      and not locked in a sale); the first by the names' own order if it has several.
//   2. Else a name it simply holds: not pointed at some other address, and not lapsed, locked or
//      still being claimed; again the first by the names' order. Getting a name points it nowhere,
//      so without this nobody would be shown by the name they'd just got.
//
// Never a name that reads like someone's two words ("amber-heron"): those are how people with no
// name are told apart, and a name made to look like one could pass for somebody else.
//
// In both, holding the name is what counts. Only its holder can point it, so nobody can put a name
// on someone else. `before` is the names' own order (cairnx-core's primaryRankBefore).
import { looksFriendly } from "./friendly";

export type HeldName = { name: string; owner?: string; addr?: string; pending?: boolean; expired?: boolean; locked?: boolean };

// could this name be the one its holder is shown by: null if not, else whether it's pointed at them
export function canShow(n: HeldName): { owner: string; own: boolean } | null {
  const owner = String(n?.owner ?? "").toLowerCase();
  if (!owner || n.pending || n.expired === true || n.locked || looksFriendly(n.name)) return null;
  const to = n.addr ? String(n.addr).toLowerCase() : "";
  // pointed somewhere else: it's that address's business, not this one's name
  if (to && to !== owner) return null;
  return { owner, own: !!to };
}

export function shownNames<N extends HeldName>(names: Iterable<N>, before: (a: N, b: N) => boolean): Map<string, string> {
  const own = new Map<string, N>(), held = new Map<string, N>();
  for (const n of names) {
    const c = canShow(n);
    if (!c) continue;
    const into = c.own ? own : held, had = into.get(c.owner);
    if (!had || before(n, had)) into.set(c.owner, n);
  }
  const out = new Map<string, string>();
  for (const [a, n] of held) out.set(a, String(n.name));
  for (const [a, n] of own) out.set(a, String(n.name));
  return out;
}
