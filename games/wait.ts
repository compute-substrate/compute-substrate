// Waiting for the network, shown as a bar that fills: quickly at first, then slower, never quite full
// until the thing it's waiting for is in. No seconds and no countdown, because blocks don't keep to
// the clock; just a sense that it's on its way. Each wait remembers when it started (per browser),
// so leaving and coming back doesn't start it over.
const started = (key: string) => {
  try {
    const k = `games.wait.${key}`, had = +(localStorage.getItem(k) ?? 0);
    if (had) return had;
    const now = Date.now(); localStorage.setItem(k, String(now)); return now;
  } catch { return Date.now(); }
};
const fill = (start: number, expect: number) => Math.min(0.97, 1 - Math.exp(-((Date.now() - start) / expect) * 1.7));
// the bar, as HTML for the place it goes
export const waitBar = (key: string, expect = 120_000) => {
  const s = started(key);
  return `<span class="waitbar" data-start="${s}" data-expect="${expect}" role="progressbar" aria-label="On its way"><i style="width:${(fill(s, expect) * 100).toFixed(1)}%"></i></span>`;
};
setInterval(() => document.querySelectorAll<HTMLElement>(".waitbar").forEach(el => { (el.firstElementChild as HTMLElement).style.width = `${(fill(+el.dataset.start!, +el.dataset.expect!) * 100).toFixed(1)}%`; }), 500);
// forget when a wait started, once it's over (so the next one starts empty)
export const clearWait = (key: string) => { try { localStorage.removeItem(`games.wait.${key}`); } catch {} };
