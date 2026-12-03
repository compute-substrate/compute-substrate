// A program's code, laid out for reading: a line for each of its lines, and every name in it leading
// where it leads. A name that belongs to another program is a door (data-go: that program; data-n:
// which of its names), and one of the program's own can be followed (data-n). And the line that says
// whose a followed name is, and who else uses it. Shared by All code (all.ts) and the front (front.ts);
// each gives the doors their own look.
import { uses, type Outline } from "./read.ts";

export const esc = (s: string) => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
export const times = (n: number) => n === 1 ? "once" : n === 2 ? "twice" : `${n} times`;
export const and = (l: string[]) => l.length < 2 ? l.join("") : `${l.slice(0, -1).join(", ")} and ${l[l.length - 1]}`;
// what the machine itself does with three of a program's names
const CALLED: Record<string, (whose: string) => string> = { f: () => "The machine runs it thirty times a second, to make the program's face.", m: w => `The machine runs it once for every message anyone sends ${w}.`, b: () => "The machine runs it once for every block." };

// `known`: is that program here to be gone to?
export function codeHtml(o: Outline, known: (id: string) => boolean): string {
  return `<div class="ln">${o.pieces.map((p, i) => {
    const m = o.marks[i], t = esc(p.s);
    if (p.k === "gap") return p.s.split("\n").join(`</div><div class="ln">`);                         // (a line of its own for each of the code's lines)
    if (m?.w === "door") return known(m.cart) ? `<a class="door" role="link" tabindex="0" data-go="${esc(m.cart)}"${m.name ? ` data-n="${esc(m.name)}"` : ""}>${t}</a>` : t;
    if (m?.w === "own") return `<span class="own" data-n="${esc(m.name)}">${t}</span>`;
    if (p.k === "note" || p.k === "str") return `<span class="${p.k}">${t}</span>`;
    if (p.k === "op") return ",;)}".includes(p.s) ? t + "<wbr>" : t;                                      // (where a long line may turn)
    return m ? `<span class="${m.w}">${t}</span>` : t;
  }).join("")}</div>`;
}
// The name being followed, in words: whose it is, how often the program being read uses it, and which others do.
// (`door`: a link to a program, as the page that's asking makes them.)
export function nameLine<C extends { id: string; title: string }>(focus: { cart: string; name: string }, cur: C, owner: C, list: C[], read: (c: C) => Outline, door: (c: C) => string): string {
  const mine = focus.cart === cur.id, here = uses(read(cur), cur.id, focus.cart, focus.name);
  const others = list.filter(u => u.id !== cur.id && u.id !== focus.cart).map(u => ({ u, n: uses(read(u), u.id, focus.cart, focus.name) })).filter(x => x.n);
  const called = read(owner).fns.some(f => f.name === focus.name) ? CALLED[focus.name]?.(mine ? "this program" : esc(owner.title)) : undefined;
  return `<b>${esc(focus.name)}</b> ${mine ? "is this program's own" : `belongs to ${door(owner)}`}.${called ? ` ${called}` : ""}${here ? ` Used here ${times(here)}.` : ""}`
    + (others.length ? ` ${here ? "Also used" : "Used"} in ${and(others.map(x => `${door(x.u)} (${times(x.n)})`))}.` : mine && !called ? ` Nothing else uses it yet.` : "");
}
