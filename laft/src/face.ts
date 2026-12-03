// 512: a program's plain face, laid out. What f() said in words on its last frame (the machine's
// `page`: headings, lines, rows, fields and buttons) becomes real text here, in the page's own
// lettering, with real things to type in and press. This file decides only how it looks: what's on a
// face is the program's say, and what a press or a typed line leads to is the program's too.
// (facetext.ts lays the same page out as plain text, for where there's no screen.)
import type { Machine, Said } from "./rule.ts";

// what the person at the page has done, for the program to ask about on its next frame
export type Hand = { fields: Record<string, string>; press: string };

// a face in `box`. `still`: only for looking at (nothing in it can be pressed or typed in)
export function makeFace(box: HTMLElement, hand: Hand, o: { still?: boolean } = {}) {
  let shown = "";
  const inputs = new Map<string, HTMLInputElement>();
  box.classList.add("face");
  box.addEventListener("click", e => { const b = (e.target as HTMLElement).closest<HTMLButtonElement>("button[data-press]"); if (b && !o.still) hand.press = b.dataset.press!; });
  box.addEventListener("input", e => { const i = e.target as HTMLInputElement; if (i.dataset.field !== undefined) hand.fields[i.dataset.field] = i.value; });
  // Enter in a field presses the button beside it
  box.addEventListener("keydown", e => { const i = e.target as HTMLInputElement; if (e.key !== "Enter" || i.dataset?.field === undefined) return; const b = i.parentElement?.querySelector<HTMLButtonElement>("button[data-press]"); if (b && !o.still) { e.preventDefault(); hand.press = b.dataset.press!; } });
  const el = <K extends keyof HTMLElementTagNameMap>(tag: K, text?: string, cls?: string) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; };
  const button = (label: string) => { const b = el("button", label); b.type = "button"; b.dataset.press = label; b.disabled = !!o.still; return b; };
  function build(page: Said[]) {
    const out: HTMLElement[] = [], seen = new Set<string>(); let table: HTMLTableElement | null = null, n = 0;
    for (let i = 0; i < page.length; i++) {
      const x = page[i];
      // the buttons that come straight after a row or a field belong with it
      const after = () => { const bs: HTMLButtonElement[] = []; while (page[i + 1]?.k === "button") bs.push(button((page[++i] as { label: string }).label)); return bs; };
      if (x.k !== "row") table = null;
      if (x.k === "head") out.push(el("h4", x.s));
      else if (x.k === "say") out.push(el("p", x.s));
      else if (x.k === "row") {
        if (!table) { table = el("table"); out.push(table); }
        const tr = table.insertRow(); for (const c of x.c) tr.insertCell().textContent = c;
        const bs = after(); if (bs.length) { const td = tr.insertCell(); td.className = "act"; td.append(...bs); }
      } else if (x.k === "field") {
        const id = `fld-${++n}-${Math.random().toString(36).slice(2, 7)}`, wrap = el("div", undefined, "fld"), lab = el("label", x.label), row = el("div", undefined, "in");
        let inp = inputs.get(x.label);
        if (!inp || seen.has(x.label)) { inp = el("input"); inp.type = "text"; inp.maxLength = 120; inp.autocomplete = "off"; inp.spellcheck = false; inp.dataset.field = x.label; inp.value = hand.fields[x.label] ?? ""; inp.disabled = !!o.still; if (!seen.has(x.label)) inputs.set(x.label, inp); }
        seen.add(x.label); inp.id = id; lab.htmlFor = id;
        row.append(inp, ...after()); wrap.append(lab, row); out.push(wrap);
      } else { const row = el("div", undefined, "btns"); row.append(button(x.label), ...after()); out.push(row); }
    }
    for (const k of [...inputs.keys()]) if (!seen.has(k)) inputs.delete(k);
    return out;
  }
  return {
    // lay out what the program said, if it's not what's already there. True if anything changed.
    draw(m: Machine | null): boolean {
      const page = m?.page ?? [], key = JSON.stringify(page); if (key === shown) return false; shown = key;
      // (whoever is typing goes on typing, in the same place)
      const act = document.activeElement as HTMLInputElement | null, at = act && box.contains(act) ? act.dataset.field : undefined, sel = at !== undefined ? [act!.selectionStart, act!.selectionEnd] : null;
      box.replaceChildren(...build(page));
      if (at !== undefined) { const i = inputs.get(at); if (i) { i.focus(); try { i.setSelectionRange(sel![0], sel![1]); } catch {} } }
      return true;
    },
    // after something was sent: the fields are empty again
    clear() { for (const k of Object.keys(hand.fields)) delete hand.fields[k]; for (const i of inputs.values()) i.value = ""; },
  };
}
export type Face = ReturnType<typeof makeFace>;
