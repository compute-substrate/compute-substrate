// 512: a program's plain face, as plain text: for a terminal, or anything else with no screen to lay
// it out on. (face.ts lays the same page out on a web page.) A heading is a line on its own, a row is
// columns, a field is [its label: what's in it], a button is (its label), and the buttons that come
// straight after a row or a field are on its line.
import type { Said } from "./rule.ts";

export function pageText(page: Said[], fields: Record<string, string> = {}): string {
  const out: string[] = []; let rows: { c: string[]; after: string }[] = [];
  const flush = () => {
    if (!rows.length) return;
    const wide: number[] = []; for (const r of rows) r.c.forEach((c, i) => { wide[i] = Math.max(wide[i] ?? 0, c.length); });
    for (const r of rows) out.push(("  " + r.c.map((c, i) => i === r.c.length - 1 && !r.after ? c : c.padEnd(wide[i])).join("  ") + (r.after ? "  " + r.after : "")).trimEnd());
    rows = [];
  };
  for (let i = 0; i < page.length; i++) {
    const x = page[i];
    const after = () => { const bs: string[] = []; while (page[i + 1]?.k === "button") bs.push(`(${(page[++i] as { label: string }).label})`); return bs.join(" "); };
    if (x.k === "row") { rows.push({ c: x.c, after: after() }); continue; }
    flush();
    if (x.k === "head") out.push(...(out.length ? [""] : []), x.s);
    else if (x.k === "say") out.push("  " + x.s);
    else if (x.k === "field") { const v = fields[x.label], a = after(); out.push(`  [${x.label}${v ? `: ${v}` : ""}]${a ? "  " + a : ""}`); }
    else out.push("  " + [`(${x.label})`, after()].filter(Boolean).join(" "));
  }
  flush();
  return out.join("\n");
}
