// Learning Laft, on the front: a guide of a few steps, every word of the language, and how it works.
// Every piece of code on these pages is a real program in a box: change it and it runs beside you,
// with nothing sent. The words come from learn.data.ts, and the numbers from the machine itself.
import { GUIDE, WORDS, YOURS, OTHERS, BASICS, SEEN, type Word } from "./learn.data.ts";
import { esc } from "./codeview.ts";
import { stoodWords } from "./stoodon.ts";

export type Running = { run: (c: any) => void; frame: () => void; stop: () => void };
export type LearnHost = {
  stage: (card: HTMLElement) => Running;                      // a place where a program runs
  draft: (code: string) => unknown;                           // a program made of this code, to try
  broken: (code: string) => string | null;                    // why it doesn't run, if it doesn't
  write: (code: string) => void;                              // take it to where programs are written
  seen: { id: string; title: string } | null;                 // a shared program on the network to stand on (the vote), if there is one
  // what's stood on most: the program, how many stand on it, the line that brings it in and what the line gives
  library: { href: string; title: string; who: string; writers: number; programs: number; old: boolean; line: string; gives: string[] }[];
  limits: { record: number; records: number; values: number; letters: number; perMessage: number; perBlock: number; hold: number; lines: number; lineLetters: number; rowCells: number; uses: number; deep: number; sees: number };
};
export type Page = "guide" | "language" | "library" | "how";
const TABS: [Page, string][] = [["guide", "Guide"], ["language", "The language"], ["library", "The library"], ["how", "How it works"]];
const num = (n: number) => n.toLocaleString("en");

// a program in a box: its code to change, and what it makes beside it
function example(el: HTMLElement, code: string, host: LearnHost, running: Running[]) {
  el.innerHTML = `<div class="pair eg"><div><textarea class="own" spellcheck="false" autocomplete="off" autocapitalize="off" aria-label="A program: change it and it runs beside you"></textarea><p class="err"></p>
    <div class="acts"><button class="btn small take" type="button">Take it to New program</button></div></div><div><div class="card"></div></div></div>`;
  const ta = el.querySelector("textarea")!, err = el.querySelector<HTMLElement>(".err")!, st = host.stage(el.querySelector<HTMLElement>(".card")!);
  let soon: ReturnType<typeof setTimeout> | null = null;
  const fit = () => { ta.rows = Math.max(2, ta.value.split("\n").length); };
  const go = () => { const why = ta.value.trim() ? host.broken(ta.value) : "there's nothing in it"; err.textContent = why ? `It doesn't run yet: ${why}` : ""; if (!why) st.run(host.draft(ta.value)); };
  ta.value = code; fit(); go(); running.push(st);
  ta.addEventListener("input", () => { fit(); if (soon) clearTimeout(soon); soon = setTimeout(go, 400); });
  ta.addEventListener("keydown", e => { if (e.key === "Tab") { e.preventDefault(); ta.setRangeText("  ", ta.selectionStart, ta.selectionEnd, "end"); } });
  el.querySelector(".take")!.addEventListener("click", () => host.write(ta.value));
}
const words = (ws: Word[]) => `<dl class="words">${ws.map(w => `<dt><code>${esc(w.sig)}</code></dt><dd>${esc(w.says)}</dd>`).join("")}</dl>`;

export function showLearn(page: Page, main: HTMLElement, host: LearnHost): Running[] {
  const running: Running[] = [], L = host.limits;
  const tabs = `<nav class="tabs" aria-label="Learning Laft">${TABS.map(([k, t]) => `<a href="#${k}"${k === page ? ` aria-current="page"` : ""}>${t}</a>`).join("")}</nav>`;
  if (page === "guide") {
    main.innerHTML = `${tabs}<div class="doc"><h1 class="sr">A guide</h1><p class="lede">Eight steps, from one line to a program everyone shares. Every box is a real program: change it and it runs beside you. Nothing is sent.</p>
      ${GUIDE.map((s, i) => `<section class="step" id="step-${s.id}"><h2><span>${i + 1}</span>${esc(s.title)}</h2><p>${esc(s.says)}</p><div class="box"></div></section>`).join("")}</div>`;
    GUIDE.forEach(s => {
      const box = main.querySelector<HTMLElement>(`#step-${s.id} .box`)!;
      if (!s.code) { box.innerHTML = `<div class="acts"><a class="btn solid" href="#new">New program</a></div>`; return; }
      if (s.needs === "seen" && !host.seen) { box.innerHTML = `<pre class="code">${esc(s.code.replace(SEEN, "the start of its id"))}</pre><p class="note">This one runs once there's a shared program on the network to build on.</p>`; return; }
      example(box, s.code.replace(SEEN, host.seen?.id ?? ""), host, running);
    });
  } else if (page === "language") {
    main.innerHTML = `${tabs}<div class="doc"><h1 class="sr">The language</h1><p class="lede">Every word of it. It's small on purpose, and it can't change.</p>
      <section class="step"><h2>How it reads</h2><p>${esc(BASICS)}</p>${words(YOURS)}</section>
      ${WORDS.map(g => `<section class="step" id="lang-${g.id}"><h2>${esc(g.title)}</h2>${g.says ? `<p>${esc(g.says)}</p>` : ""}${words(g.words)}${g.code ? `<div class="box"></div>` : ""}</section>`).join("")}
      <section class="step"><h2>Building on other programs</h2><p>A program can bring in up to ${L.uses} others, ${L.deep} deep, and see up to ${L.sees}. Every program's page gives its line.</p>${words(OTHERS)}</section></div>`;
    WORDS.forEach(g => { if (g.code) example(main.querySelector<HTMLElement>(`#lang-${g.id} .box`)!, g.code, host, running); });
  } else if (page === "library") {
    const lib = host.library;
    main.innerHTML = `${tabs}<div class="doc"><h1 class="sr">The library</h1><p class="lede">Nobody keeps it. It's whatever gets built on: these are the programs most built on, by how many different writers build on them.</p>
      ${lib.length ? `<div class="lib">${lib.map(x => `<section><div class="cap"><b><a class="door" href="#${esc(x.href)}">${esc(x.title)}</a></b><span>${esc(stoodWords(x.writers, x.programs))}</span></div>
        <p class="by">by ${esc(x.who)}${x.old ? ", an older version" : ""}</p><p><code class="useline">${esc(x.line)}</code></p>${x.gives.length ? `<p class="gives">${x.gives.map(g => `<code>${esc(g)}</code>`).join(" ")}</p>` : ""}</section>`).join("")}</div>`
        : `<p>Nothing has been built on yet. The first program anyone builds on will be here.</p>`}
      <section class="step"><p>To add to it, post a program. A function in a small program of its own can be built on by anything, and it can never change or go away under what builds on it.</p><div class="acts"><a class="btn solid" href="#new">New program</a></div></section></div>`;
  } else {
    const kb = L.record * L.records / 1024;
    main.innerHTML = `${tabs}<div class="doc"><h1 class="sr">How it works</h1>
      <section class="step"><h2>A program is its source</h2><p>It's kept on the network as text, in records of ${L.record} bytes: ${L.records} at most, so ${kb} KB. Nothing compiled is kept. What you read is what runs.</p></section>
      <section class="step"><h2>Your machine runs it</h2><p>The network runs nothing. It only remembers. This page carries one small file, the machine, which says what the language means, and checks that file's fingerprint before running a line. The file is kept on the network too, and nobody can change it.</p></section>
      <section class="step"><h2>One program for everyone</h2><p>A shared program is sent messages, and the network keeps every one. Each machine plays them back in order and arrives at the same thing, so there's nothing to host and nobody to trust. A block comes about every two minutes, and a message counts from the block it lands in.</p></section>
      <section class="step"><h2>Programs build on each other</h2><p>One line brings in another program's code, or a shared program as it stands. Programs are small, so anything bigger is made of several: up to ${L.uses} in one, ${L.deep} deep. However many of them share a helper, there's one copy of it, so any program can serve as a piece of everyone's library.</p></section>
      <section class="step"><h2>For good</h2><p>A program can't be changed or taken away, by anyone. A fix is a newer version: the old one stays as it is and points to it, and whatever was built on the old one still works.</p></section>
      <section class="step"><h2>No site holds it</h2><p>A program's address is the start of its id, like <code>laft:82bce85f85b7</code>, and nothing in it names a site. This site is one way to open it. <a href="laft-player.html" download="laft-player.html">The player</a> is another: one file with no program in it, which anyone can keep beside a page of their own or in a folder, and which reads a program from the network by its address. Doorway and the command line open one too.</p></section>
      <section class="step"><h2>What it takes</h2><p>Reading and running take nothing. Writing takes one post for each record of a program, and one for each message.</p></section>
      <section class="step"><h2>The limits</h2><dl class="words limits">
        <dt>A program</dt><dd>${num(L.record * L.records)} bytes</dd>
        <dt>What it can bring in</dt><dd>${L.uses} programs, ${L.deep} deep</dd>
        <dt>What it can see</dt><dd>${L.sees} programs</dd>
        <dt>A message</dt><dd>${L.values} values, and text of ${L.letters} letters</dd>
        <dt>The work for one message</dt><dd>${num(L.perMessage)} steps</dd>
        <dt>The work for one block</dt><dd>${num(L.perBlock)} steps</dd>
        <dt>What a shared program holds</dt><dd>${num(L.hold)} values</dd>
        <dt>A page of words</dt><dd>${L.lines} lines of ${L.lineLetters} letters, ${L.rowCells} to a row</dd>
      </dl></section></div>`;
  }
  return running;
}
