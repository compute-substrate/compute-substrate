// Which name an address is shown by: one it owns, that hasn't been pointed at some other address, isn't
// lapsed, locked or still being claimed, and doesn't read like someone's two words ("amber-heron").
// Owning it is what counts: a name can't be put on an address by anyone but that address. If it has
// several, the one the network's own order puts first (`before`: the names' rule for that).
import { looksFriendly } from "../kit/src/friendly";

export function chosenNames(names: any[], before: (a: any, b: any) => boolean): Map<string, string> {
  const best = new Map<string, any>();
  for (const n of names) {
    const a = String(n?.owner ?? "").toLowerCase();
    if (!a || n.pending || n.expired === true || n.locked || looksFriendly(n.name)) continue;
    // pointed somewhere else: it's that address's business, not this one's name
    if (n.addr && String(n.addr).toLowerCase() !== a) continue;
    const had = best.get(a);
    if (!had || before(n, had)) best.set(a, n);
  }
  return new Map([...best].map(([a, n]) => [a, String(n.name)]));
}
