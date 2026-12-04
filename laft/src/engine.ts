// The machine this page runs on, found and checked before a line of it runs.
//
// What a cartridge means is decided by the machine (rule.ts, built into one file), and a machine is
// named by its fingerprint: the SHA-256 of that file. This page is built for one machine
// (machine.gen.ts has its fingerprint) and reads cartridges from the topic named after it,
// "laft.programs.<fingerprint>". It takes the machine's file from wherever it can be had:
//
//   - the copy the page carries (machine.js, beside it; for the command line, beside its script; in
//     the player, which is one file, inside the page itself),
//   - a copy kept in this browser from an earlier visit,
//   - or the network's memory: records under "laft.machines", put back together.
//
// Wherever it comes from, it runs only if its fingerprint is the one expected. So this page can't
// drift from its machine, by accident or by a quiet change to what it's served with, and anyone can
// make another page, under any name, that runs the very same machine and arrives at the very same
// seals. (A page is still a program you choose to trust: one built not to check could run anything.
// It would come out with different seals from every page that does.)
//
//   the machine's first record:   5k1|<fingerprint, 64 hex>|<pages>|<the file's first piece>
//   the rest, by the same writer: 5k1+|<the fingerprint's first 12 hex>|<page>|<…the next piece>
//
// Anyone may write a machine's records (they're checked against the fingerprint, not the writer).
import type * as Rule from "./rule.ts";
import { MACHINE } from "./machine.gen.ts";
import { sha256hex } from "./sha256.ts";
import { connect } from "../vendor/kit/index.ts";
import { book, keptValue } from "./history.ts";

export type Engine = typeof Rule;
export { MACHINE };
export const CARTS = `laft.programs.${MACHINE.hash}`, MACHINES = "laft.machines";
const ROOM = 512;

// the machine's file as records' texts, first page first (the file is plain ASCII: a letter is a byte)
export function machinePages(src: string, hash: string): string[] {
  if (/[^\x00-\x7f]/.test(src)) throw new Error("a machine's file has to be plain ASCII");
  for (let n = 1; n < 1000; n++) {
    const out: string[] = []; let at = 0;
    for (let i = 0; at < src.length || i === 0; i++) { const head = i === 0 ? `5k1|${hash}|${n}|` : `5k1+|${hash.slice(0, 12)}|${i}|`; out.push(head + src.slice(at, at + ROOM - head.length)); at += ROOM - head.length; }
    if (out.length === n) return out;
  }
  throw new Error("the machine is too big to write down");
}
// a machine's file, put back together from a topic's records and checked against its fingerprint
// (each writer's copy is tried on its own, oldest first, so a wrong page from someone else spoils nothing)
type Rec = { id: string; text: string; by: string; height: number };
export function machineFrom(rows: Rec[], hash: string): string | null {
  const rs = rows.slice().sort((a, b) => a.height - b.height || (a.id < b.id ? -1 : 1)), headRe = new RegExp(`^5k1\\|${hash}\\|(\\d{1,3})\\|`), more = `5k1+|${hash.slice(0, 12)}|`;
  const tried = new Set<string>();
  for (const h of rs) {
    const m = headRe.exec(h.text); if (!m || tried.has(h.by + m[1])) continue;
    tried.add(h.by + m[1]); if (tried.size > 40) break;
    let text = h.text.slice(m[0].length), whole = true;
    for (let i = 1; i < Number(m[1]) && whole; i++) { const lead = `${more}${i}|`, p = rs.find(r => r.by === h.by && r.text.startsWith(lead)); if (p) text += p.text.slice(lead.length); else whole = false; }
    if (whole && sha256hex(text) === hash) return text;
  }
  return null;
}
// which of its pages a writer has already written (for carrying on where a long write stopped)
export function pagesBy(rows: Rec[], hash: string, by: string): Set<number> {
  const have = new Set<number>(), headRe = new RegExp(`^5k1\\|${hash}\\|\\d{1,3}\\|`), moreRe = new RegExp(`^5k1\\+\\|${hash.slice(0, 12)}\\|(\\d{1,3})\\|`);
  for (const r of rows) { if (r.by !== by) continue; if (headRe.test(r.text)) have.add(0); const m = moreRe.exec(r.text); if (m) have.add(Number(m[1])); }
  return have;
}

const good = (s: unknown): s is string => typeof s === "string" && s.length === MACHINE.size && sha256hex(s) === MACHINE.hash;
const KEPT = `laft.machine|${MACHINE.hash}`;
export type Where = "page" | "kept" | "network";
async function find(): Promise<{ src: string; from: Where }> {
  // run from a command line (cli.ts), there's no page: the copy beside the script
  try { if (typeof document === "undefined" && (globalThis as any).process?.versions?.node) { const fs = await import(/* @vite-ignore */ ["node", "fs"].join(":")), s = fs.readFileSync(new URL("machine.js", import.meta.url), "utf8"); if (good(s)) return { src: s, from: "page" }; } } catch {}
  // the copy this page carries: inside itself (the player, which is one file), or beside it
  try { const s = typeof document !== "undefined" ? document.getElementById("laft-machine")?.textContent : null; if (good(s)) return { src: s, from: "page" }; } catch {}
  try { const r = await fetch(typeof document !== "undefined" ? new URL("machine.js", document.baseURI).href : "machine.js"); if (r.ok) { const s = await r.text(); if (good(s)) return { src: s, from: "page" }; } } catch {}
  // one kept from an earlier visit
  try { const s = await keptValue.get(KEPT); if (good(s)) return { src: s, from: "kept" }; } catch {}
  // the network's memory
  try {
    const kit = connect({ node: (typeof location !== "undefined" ? new URLSearchParams(location.search).get("node") : null) ?? undefined });
    const tip = (await kit.api.tip()).height, b = book(kit as any, MACHINES); await b.top(tip); if (!b.complete()) await b.back(0);
    const s = machineFrom(b.rows().filter(r => !r.pending).map(r => ({ id: r.id, text: r.text, by: String(r.author ?? ""), height: r.height })), MACHINE.hash);
    if (good(s)) { keptValue.set(KEPT, s).catch(() => {}); return { src: s, from: "network" }; }
  } catch {}
  throw new Error("Laft couldn't find the machine it runs on: neither with this page, nor kept in this browser, nor in the network's memory.");
}
// the file is one statement, `var M = …`. It's run from the very text that was checked.
async function run(src: string, from: Where): Promise<Engine> {
  try { return new Function(src + "\nreturn M;")(); } catch {}
  try { const url = URL.createObjectURL(new Blob([src + "\nexport default M;"], { type: "text/javascript" })); try { return (await import(/* @vite-ignore */ url)).default; } finally { URL.revokeObjectURL(url); } } catch {}
  // (somewhere that lets a page run only its own files: the page's copy, as a file of its own. It's the same file that was just checked)
  if (from === "page") {
    const url = new URL("machine.mjs", document.baseURI).href, twin = await (await fetch(url)).text();
    if (twin === src + "\nexport default M;\n") return (await import(/* @vite-ignore */ url)).default;
  }
  throw new Error("This browser won't let Laft run the machine it found.");
}
let found: { src: string; from: Where };
try { found = await find(); }
catch (e) { if (typeof document !== "undefined") document.body.insertAdjacentHTML("afterbegin", `<p style="margin:24px;font:15px/1.5 monospace;color:#f3efe4">${String((e as Error).message)}</p>`); throw e; }
export const SOURCE = found.src, FROM: Where = found.from;
export const M: Engine = await run(found.src, found.from);
