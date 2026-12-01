// Who this key is shown as: the names it holds that it could be shown by, and the one it is shown
// by now, read from the network's own name records (replayed through cairnx-core like any name) by
// the rule every app shares (kit/src/shown.ts): a name the key has pointed at itself, else the
// first one it simply holds.
import { resolve, primaryRankBefore } from "@inversealtruism/cairnx-core";
import { allEvents, getJson } from "./main";
import { canShow, shownNames } from "../../../kit/src/shown";

// `names`: first by the names' own order; `own`: pointed at this key, the names' "this one is me"
export type Mine = { shown: string | null; names: { name: string; own: boolean }[] };

// from a replay of the names' records
export function heldBy(state: Record<string, any>, address: string): Mine {
  const a = address.toLowerCase();
  const mine = Object.values(state).filter(n => canShow(n)?.owner === a);
  mine.sort((x, y) => (primaryRankBefore(x, y) ? -1 : primaryRankBefore(y, x) ? 1 : 0));
  return { shown: shownNames(Object.values(state), primaryRankBefore).get(a) ?? null, names: mine.map(n => ({ name: String(n.name), own: !!canShow(n)?.own })) };
}

// read through `node` (this computer's own node, or a door)
export async function namesOf(node: string, address: string): Promise<Mine & { tip: number }> {
  const base = node.replace(/\/$/, "");
  const tip = Number((await getJson(`${base}/tip`))?.height);
  if (!Number.isSafeInteger(tip)) throw new Error("The node didn't say how far the network is.");
  return { tip, ...heldBy(resolve(await allEvents(tip, base), tip).names as Record<string, any>, address) };
}
