// Blocks by height: each one's fingerprint (hash) and time, which is what casts, fights and the
// hours' events are worked out from. A block well under the tip doesn't change, so the ones a page
// has needed are kept in this browser and not fetched again (the most recent several thousand).
export type Block = { hash: string; time: number };
const KEEP = 8000, SETTLED = 30;
export function blockReader(node: string) {
  const slot = `fathom.blocks.${node}`, mem = new Map<number, Promise<Block>>();
  let kept: Record<string, [string, number]> = {};
  try { kept = JSON.parse(localStorage.getItem(slot) ?? "{}") ?? {}; } catch {}
  let tip = 0, dirty = false;
  const flush = () => {
    if (!dirty) return; dirty = false;
    const hs = Object.keys(kept).map(Number).sort((a, b) => b - a);
    for (const h of hs.slice(KEEP)) delete kept[h];
    try { localStorage.setItem(slot, JSON.stringify(kept)); } catch {}
  };
  setInterval(flush, 5000);
  addEventListener("pagehide", flush);
  const block = (h: number): Promise<Block> => {
    const had = mem.get(h); if (had) return had;
    const k = kept[h];
    if (k) { const b = Promise.resolve({ hash: k[0], time: k[1] }); mem.set(h, b); return b; }
    const b = fetch(`${node}/block/height/${h}`).then(r => r.json()).then(j => {
      if (!j.hash) throw new Error("no block");
      const out = { hash: String(j.hash), time: Number(j.header.time) };
      if (tip && h <= tip - SETTLED) { kept[h] = [out.hash, out.time]; dirty = true; }
      return out;
    });
    b.catch(() => mem.delete(h)); mem.set(h, b);
    return b;
  };
  return Object.assign(block, { setTip: (t: number) => { tip = t; } });
}
