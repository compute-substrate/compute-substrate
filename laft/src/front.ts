// Laft: the front. Every program there is, in a plain list, and one of them open: its face, to use;
// its code, to read, with every name leading where it leads; what it stands on and what stands on it;
// and the line that brings it into a program of your own. And a place to write one, tried out as it's
// written. 512, the console, is a door from here (desk.ts, page.ts).
// Nothing is decided here: what a program means is the machine's say (engine.ts), and this page reads
// the same records, by way of the same net.ts, as the console does.
import { net } from "./session.ts";
import { M } from "./engine.ts";
import type { Machine } from "./rule.ts";
import { probe, brokenOf, bootCart, type Cart } from "./net.ts";
import { runShared, sharedText, askText, settled, type Live } from "./live.ts";
import { sealMark } from "./seal.ts";
import { makeFace, type Hand, type Face } from "./face.ts";
import { outline, families, type Outline, type Link } from "./read.ts";
import { codeHtml, nameLine, esc, and } from "./codeview.ts";
import { LIBRARY } from "./library.gen.ts";
import { LANGUAGE } from "./language.ts";
import { versions, copies, addressOf, refOf, byAddress } from "./versions.ts";
import { showLearn, type Page, type LearnHost } from "./learn.ts";
import { makeStage, type Stage } from "./stage.ts";
import { mostStoodOn } from "./stoodon.ts";
const { PALETTE, W, H, FPS, byteLen, cartPages, MAX_PAGES } = M;

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const main = $("main"), listEl = $("list"), find = $<HTMLInputElement>("find");
const short = (id: string) => id.startsWith("0x") ? id.slice(2, 14) : id;
const posts = (n: number) => n === 1 ? "one post" : `${n} posts`;
const letter = (title: string) => [...title.toLowerCase()].find(ch => /[a-z]/.test(ch) && !"fmbt".includes(ch)) ?? "a";

// ---- what there is: on the network, and whatever of the launch library isn't there yet ----
const libCart = (l: { title: string; code: string }): Cart => ({ id: "lib-" + l.title.toLowerCase().replace(/\W+/g, "-"), title: l.title, parent: null, code: l.code, by: "512", who: "the launch library", height: 0, pending: false, you: false, bytes: byteLen(l.code), pages: 1 + cartPages({ title: l.title, parent: null, code: l.code }).rest.length, ...probe(l.code, "lib"), builtin: true });
const library = LIBRARY.map(libCart);
let onNet: Cart[] = [], list: Cart[] = [], ver = versions<Cart>([]);       // (ver: which programs their writers have posted newer versions of)
let dup = copies<Cart>([]);                                                // (dup: which are copies of one posted before: the same title and code)
// a list has one of each: what's built on a copy is counted under the one that's shown
const oneOfEach = () => list.filter(c => !dup.of(c)).map(c => c.built.some(b => dup.shown(b.id) !== b.id) ? { ...c, built: c.built.map(b => ({ ...b, id: dup.shown(b.id) })) } : c);
const outlines = new Map<string, Outline>();
// (what an address says: a program's own, laft:82bce85f85b7, or the bare start of its id; and the ids of what isn't on the network)
const byRef = (h: string | null) => h ? list.find(c => short(c.id) === h || c.id === h) ?? byAddress(list, h) : null;
const byId = (id: string | null) => list.find(c => c.id === id) ?? null;
const read = (c: Cart) => outlines.get(c.id + c.code.length) ?? outlines.set(c.id + c.code.length, outline(c.code, c.built, id => byId(id)?.built ?? null)).get(c.id + c.code.length)!;
const door = (c: Cart) => `<a class="door" href="#${esc(short(c.id))}">${esc(c.title)}</a>`;
async function refresh() {
  try { onNet = (await net.carts()).filter(c => !c.broken).sort((a, b) => b.height - a.height); } catch {}
  list = [...onNet, ...library.filter(l => !onNet.some(n => n.code === l.code))]; ver = versions(list); dup = copies(list.filter(c => !c.builtin && !c.shared && !ver.old(c)));
  const where = net.online() ? "" : net.pretend ? "A stand-in: nothing here is on the network, and the other people are pretend." : "Away from the network: what's posted here stays in this browser.";
  $("where").textContent = where; $("where").parentElement!.hidden = !where;
}

// ---- the list ----
function drawList() {
  const want = find.value.trim().toLowerCase(), addr = /^(laft:|0x)?[0-9a-f]{8,64}$/.test(want) ? refOf(want) : "", has = (c: Cart) => !want || c.title.toLowerCase().includes(want) || c.who.toLowerCase().includes(want) || c.code.toLowerCase().includes(want) || (!!addr && c.id.replace(/^0x/, "").startsWith(addr));
  const one = list.filter(c => !dup.of(c)), here = one.filter(c => !c.builtin && !ver.old(c)), lib = list.filter(c => c.builtin), people = new Set(here.map(c => c.by)).size, found = one.filter(c => has(c) && (want || !ver.old(c)));
  const marked = view.kind === "program" ? dup.shown(view.id) : "";    // (a copy that's open: the one shown for it is the one marked)
  // one line about it: whose it is, and what it came from or stands on
  const about = (c: Cart) => {
    const on = c.built.map(b => b.title), parent = byId(c.parent), few = (l: string[]) => l.length > 3 ? `${l.slice(0, 2).join(", ")} and ${l.length - 2} more` : and(l);
    return [c.builtin ? "" : `by ${c.who}`, c.pending ? "landing" : "", ver.old(c) ? "an older version" : ver.older(c) ? "" : parent ? `a remix of ${parent.title}` : "", on.length ? `builds on ${few(on)}` : ""].filter(Boolean).join(", ");
  };
  const row = (c: Cart) => `<a href="#${esc(short(c.id))}"${marked === c.id ? ` aria-current="page"` : ""}><b>${esc(c.title)}</b><span>${esc(about(c))}</span></a>`;
  const net1 = found.filter(c => !c.builtin), lib1 = found.filter(c => c.builtin);
  listEl.innerHTML = `<div class="hd">${want ? `${found.length} of ${one.length} with "${esc(want)}"` : here.length ? `${here.length} ${here.length === 1 ? "program" : "programs"} by ${people} ${people === 1 ? "person" : "people"}` : "Nothing is on the network yet"}</div>`
    + net1.map(row).join("") + (lib1.length ? `<div class="hd">Not on the network yet</div>` + lib1.map(row).join("") : "");
}
// (searching from the home, or from one program on a phone, goes to the list, where what's found is)
find.addEventListener("input", () => { drawList(); if (find.value && (view.kind === "home" || view.kind === "learn" || (innerWidth <= 720 && view.kind !== "all"))) location.hash = "#all"; });

// ---- what's open: nothing, a program, or the place to write one ----
type View = { kind: "home" } | { kind: "all" } | { kind: "program"; id: string } | { kind: "write" } | { kind: "learn"; page: Page };
let others: Stage[] = [];       // (the home runs several programs at once)
let view: View = { kind: "home" }, stage: Stage | null = null, focus: { cart: string; name: string } | null = null, carry = false;   // (carry: the name being followed goes along to the next program)
let draft: { title: string; code: string; parent: string | null } | null = null, trying: ReturnType<typeof setTimeout> | null = null;
const STARTER = `// a list everyone adds to\nl=[]\nm(s){if(len(s))l[len(l)]=s}\nf(i,s){head("A list")\nfor(i=0;i<len(l);i++)say(l[i])\ns=field("Add a line")\nif(button("Add")&&len(s))send(s)}\n`;

const draftOf = (title: string, code: string, parent: string | null): Cart => ({ id: "draft", title, parent, code, by: "you", who: "you", height: 0, pending: false, you: true, bytes: byteLen(code), pages: 1 + cartPages({ title, parent, code }).rest.length, ...probe(code, "draft") });

// ---- all of it, as one picture: each program to the right of what it stands on, a line between the two ----
function wholeHtml() {
  const here = list.filter(c => !c.builtin && !c.pending && !dup.of(c)), links: Link[] = [];
  for (const c of here) { for (const b of c.built) links.push({ a: dup.shown(b.id), b: c.id, k: b.see ? "see" : "use" }); if (c.parent) links.push({ a: dup.shown(c.parent), b: c.id, k: "from" }); }
  const f = families(here.map(c => ({ id: c.id, age: c.height })), links);
  const log = (c: Cart) => `<a class="log${ver.old(c) ? " old" : ""}" href="#${esc(short(c.id))}" data-id="${esc(c.id)}" title="${esc(c.title)}, ${esc(c.builtin ? "not on the network yet" : `by ${c.who}`)}${ver.old(c) ? ", an older version" : ""}"><i></i><span>${esc(c.title)}</span></a>`;
  // a family is a stack of logs: on the ground, the ones that build on nothing; each layer up, the ones that build on something below.
  // (Which sits on which exactly is shown when one is pointed at: the ones it builds on, and the ones built on it, light up.)
  const fams = f.families.map(fam => {
    const layers: string[][] = Array.from({ length: fam.cols }, () => []);
    for (const [id, p] of fam.at) layers[p.col].push(id);
    layers.forEach(l => l.sort((a, b) => fam.at.get(a)!.row - fam.at.get(b)!.row));
    return `<div class="stack" data-links="${esc(JSON.stringify(fam.links.map(l => [l.a, l.b])))}">${layers.map((l, i) => `<div class="layer${i % 2 ? " odd" : ""}">${l.map(id => log(byId(id)!)).join("")}</div>`).join("")}</div>`;
  }).join("");
  const alone = [...f.alone.map(id => byId(id)!), ...list.filter(c => c.builtin)];
  return `${fams ? `<div class="wall">${fams}</div>` : ""}<div class="loose">${alone.map(c => log(c)).join("")}<a class="log yours" href="#new"><i></i><span>Yours</span></a></div>`;
}
// pointing at a log shows what it sits on and what sits on it
function wireWall() {
  const wall = main.querySelector<HTMLElement>(".wall"); if (!wall) return;
  const clear = () => { wall.classList.remove("pick"); wall.querySelectorAll(".me, .rel").forEach(e => e.classList.remove("me", "rel")); };
  const pick = (e: Event) => {
    const a = (e.target as HTMLElement).closest<HTMLElement>(".log[data-id]"), st = a?.closest<HTMLElement>(".stack"); clear(); if (!a || !st) return;
    const id = a.dataset.id!, near = new Set<string>(); for (const [x, y] of JSON.parse(st.dataset.links ?? "[]") as [string, string][]) { if (x === id) near.add(y); if (y === id) near.add(x); }
    wall.classList.add("pick"); a.classList.add("me"); st.querySelectorAll<HTMLElement>(".log[data-id]").forEach(l => { if (near.has(l.dataset.id!)) l.classList.add("rel"); });
  };
  wall.addEventListener("pointerover", pick); wall.addEventListener("focusin", pick); wall.addEventListener("pointerleave", clear); wall.addEventListener("focusout", clear);
}
// ---- the home: one program shown as its code and as what it makes; another standing on it; what's in use; all of it ----
const LEAD = "Show of hands";       // the program the home shows first: the launch library's, as its first copy on the network
function showHome() {
  const lib = library.find(l => l.title === LEAD) ?? library.find(l => l.shared), first = lib ? onNet.filter(c => c.code === lib.code && !c.pending).sort((a, b) => a.height - b.height)[0] ?? lib : list.find(c => c.shared) ?? list[0], lead = first && ver.newest(first);
  if (!lead) { main.innerHTML = `<div class="hero"><h1>Programs that stay for good, and that anyone can build on.</h1><p class="lede">Nothing is here yet. <a href="#new">Write the first program</a>.</p></div>`; return; }
  // the first program anyone stood on it, if anyone has. And what else is in use: of the shared programs most
  // stood on (a dozen at most are asked about), the three that were sent a message last.
  const stander = list.filter(u => !u.builtin && !u.pending && u.built.some(b => b.id === lead.id)).sort((a, b) => a.height - b.height)[0] ?? null;
  const weight = (c: Cart) => new Set(list.filter(u => u.by !== c.by && u.built.some(b => b.id === c.id)).map(u => u.by)).size;
  const cands = list.filter(c => c.shared && !c.pending && c.id !== lead.id && c.id !== stander?.id).sort((a, b) => weight(b) - weight(a) || b.height - a.height).slice(0, 12);
  const on = !lead.builtin && lead.id.startsWith("0x"), a = letter(lead.title), line = `see ${a}="${short(lead.id)}"`, here = list.filter(c => !c.builtin && !ver.old(c) && !dup.of(c)).length;
  main.innerHTML = `<div class="hero">
      <div><h1>Programs that stay for good, and that anyone can build on.</h1><p class="lede">Laft is a small language. This is one of its programs, with all of its code.</p></div>
      <div class="pair">
        <div><div class="cap"><b>${esc(lead.title)}</b><span>${lead.bytes} bytes${lead.builtin ? "" : `, by ${esc(lead.who)}`}</span></div>
          <textarea class="own" spellcheck="false" autocomplete="off" autocapitalize="off" aria-label="The program's code: change it to try out your own"></textarea>
          <p class="err"></p><p class="note changeit">Change a line to try your own.</p>
          <div class="yours" hidden><span>This one is yours.</span><button class="btn small makeit" type="button">Make it a program of your own</button><button class="btn small putback" type="button">Put it back</button></div></div>
        <div><div class="cap"><b class="makes">${lead.builtin ? "Running" : "Live"}</b></div><div class="card"></div><p class="standing"></p></div>
      </div>
      <div class="onto">${stander
        ? `<div><b>${door(stander)} builds on it</b><p>by ${esc(stander.who)}</p></div><div class="code">${codeHtml(read(stander), id => !!byId(id))}</div><div class="card ontocard"></div>`
        : `<div><b>Nothing builds on it yet.</b>${on ? `<p><code>${esc(line)}</code></p><div class="acts"><button class="btn small startit" type="button">Start a program from it</button></div>` : ""}</div>`}</div>
    </div>
    <div class="band"><div class="cap"><h3>In use now</h3><a href="#all">${here ? `All ${here} programs` : "Every program"}</a></div>
      <div class="cards"></div></div>
    <div class="band whole"><div class="cap"><h3>Every program</h3><span>Each sits on what it builds on.</span></div>${wholeHtml()}</div>`;
  const q = <T extends HTMLElement = HTMLElement>(sel: string) => main.querySelector(sel) as T, ta = q<HTMLTextAreaElement>("textarea.own");
  ta.value = lead.code;
  // where the code sits under what it makes (a phone), the box is as tall as the whole program, so all of it shows at once
  const fit = () => { if (!matchMedia("(max-width: 860px)").matches) { ta.style.minHeight = ""; return; } ta.style.minHeight = "0px"; ta.style.minHeight = `${Math.min(ta.scrollHeight + 2, 720)}px`; };
  fit();
  stage = makeStage(q(".pair .card"), q(".standing"), { full: true }); stage.run(lead);
  if (stander) { const st = makeStage(q(".ontocard"), null); st.run(stander); others.push(st); }
  wireWall();
  (async () => {
    const last = await Promise.all(cands.map(async c => { try { const ms = c.builtin ? [] : (await net.messages(c)).msgs; return ms.length ? ms[ms.length - 1].height : c.height; } catch { return c.height; } }));
    const cards = main.querySelector<HTMLElement>(".cards"); if (view.kind !== "home" || !cards || cards.childElementCount) return;
    const inUse = cands.map((c, i) => ({ c, h: last[i] })).sort((x, y) => y.h - x.h).slice(0, 3).map(x => x.c);
    if (!inUse.length) { cards.parentElement!.remove(); return; }
    cards.innerHTML = inUse.map((c, i) => `<div><div class="ttl">${door(c)}${c.builtin ? "" : `<span>by ${esc(c.who)}</span>`}</div><div class="card" data-i="${i}"></div></div>`).join("");
    inUse.forEach((c, i) => { const st = makeStage(q(`.cards .card[data-i="${i}"]`), null); st.run(c); others.push(st); });
  })();
  // changing its code: it becomes yours, tried out here beside the code, with nothing sent
  const mine = (is: boolean) => { q(".yours").hidden = !is; q(".changeit").hidden = is; q(".makes").textContent = is ? "Yours" : lead.builtin ? "Running" : "Live"; };
  const tryIt = () => {
    if (ta.value === lead.code) { q(".err").textContent = ""; mine(false); stage?.run(lead); return; }
    const err = ta.value.trim() ? brokenOf(ta.value, "draft") : "there's nothing in it"; q(".err").textContent = err ? `It doesn't run yet: ${err}` : "";
    if (!err) { mine(true); stage?.run(draftOf(lead.title, ta.value, lead.builtin ? null : lead.id)); }
  };
  ta.addEventListener("input", () => { fit(); if (trying) clearTimeout(trying); trying = setTimeout(tryIt, 400); });
  ta.addEventListener("keydown", e => { if (e.key === "Tab") { e.preventDefault(); ta.setRangeText("  ", ta.selectionStart, ta.selectionEnd, "end"); } });
  q(".putback").addEventListener("click", () => { ta.value = lead.code; fit(); tryIt(); });
  q(".makeit").addEventListener("click", () => write({ title: `${lead.title} remix`.slice(0, 24), code: ta.value, parent: lead.builtin ? null : lead.id }));
  q(".startit")?.addEventListener("click", () => write({ title: "", parent: null, code: `${line}\n// ${lead.title} holds: ${read(lead).held.slice(0, 8).join(", ")}\nf(){head("Mine")\nsay(len(${a}.${read(lead).held[0] ?? "x"}))}\n` }));
}
// every program: the list beside it, and all of it as one picture
function showAll() { main.innerHTML = `<div class="band whole" style="border-top:0;padding-top:0"><div><h1>Every program</h1><p class="by">Each sits on what it builds on.</p></div>${wholeHtml()}</div>`; wireWall(); }
// The line that puts a program on somebody else's page. It names the player (one file that holds no
// program, kept beside the page it's put on) and the program's id, and no site: the program is read
// from the network there as it is here, so nothing leans on this site staying up.
const PLAYER = "laft-player.html";
// (words get a fixed height; a picture gets a frame that keeps its shape, with room under the screen for the buttons)
const EMBED_WORDS = "width:100%;max-width:520px;height:420px;border:0", EMBED_PICTURE = "width:100%;max-width:440px;aspect-ratio:2/3;max-height:600px;border:0";
const embedLine = (c: Cart, drawn = false) => `<iframe src="${PLAYER}#${short(c.id)}" title="${c.title.replace(/"/g, "")}" style="${drawn ? EMBED_PICTURE : EMBED_WORDS}"></iframe>`;
function showProgram(c: Cart) {
  const o = read(c), rel = (label: string, cs: (Cart | null)[]) => { const l = cs.filter((x): x is Cart => !!x); return l.length ? `<dt>${label}</dt><dd>${l.map(door).join(", ")}</dd>` : ""; };
  // (its writer's newer version isn't one more remix; and what it stands on may have a newer version it could move to)
  const newest = ver.old(c) ? ver.newest(c) : null, twin = dup.of(c), to = (x: Cart, words: string) => `<a class="door" href="#${esc(short(x.id))}">${words}</a>`;
  const stoodOn = c.built.map(b => byId(b.id)).filter((x): x is Cart => !!x).map(x => door(x) + (ver.old(x) ? ` (an older version: there's ${to(ver.newest(x), "a newer one")})` : ""));
  const rels = (ver.older(c) ? rel("A newer version of", [ver.older(c)]) : rel("A remix of", [byId(c.parent)])) + (stoodOn.length ? `<dt>Builds on</dt><dd>${stoodOn.join(", ")}</dd>` : "")
    + rel("Built on by", list.filter(u => u.built.some(b => b.id === c.id))) + rel("Remixed into", list.filter(u => u.parent === c.id && ver.newer(c) !== u));
  const on = !c.builtin && !c.pending && c.id.startsWith("0x"), a = letter(c.title);
  const whose = c.builtin ? "Not on the network yet." : `By ${esc(c.who)}.${c.pending ? " Landing." : ""}`;
  const line = `${c.shared ? "see" : "use"} ${a}="${short(c.id)}"`;
  const gives = and(c.shared ? [...o.held.slice(0, 8).map(v => `<code>${a}.${esc(v)}</code>`), `<code>${a}.send()</code>`] : o.fns.slice(0, 8).map(f => `<code>${a}.${esc(f.name)}(${esc(f.args.join(","))})</code>`));
  main.innerHTML = `<a class="back" href="#all">Every program</a>
    <div><h1>${esc(c.title)}</h1><p class="by">${whose} ${c.bytes} bytes.</p>${newest ? `<p class="newer">Its writer has posted ${to(newest, "a newer version")}. This one stays as it is.</p>` : twin ? `<p class="newer">The same as ${to(twin, "a program posted before")}. Lists show that one.</p>` : ""}${rels ? `<dl class="rel">${rels}</dl>` : ""}</div>
    <div class="split">
      <section class="use"><div class="card"></div><p class="standing"></p>${!c.shared && !c.seeing && /\bscore\s*\(/.test(c.code) ? `<p class="note"><a href="desk.html#${esc(short(c.id))}">Its scores are in 512</a></p>` : ""}
        ${c.builtin ? `<div class="acts"><button class="btn puton" type="button">Put it on the network</button></div><p class="status putsay"></p>` : ""}</section>
      <section class="read"><div class="code">${codeHtml(o, id => !!byId(id))}</div><p class="nameline" hidden></p>
        <div class="acts"><button class="btn remix" type="button">Remix</button>${on ? `<button class="btn start" type="button">Start a program from it</button>` : ""}${c.you && !c.builtin && !c.pending && !newest ? `<button class="btn fix" type="button">Post a newer version</button>` : ""}</div>
        ${on ? `<div class="onit"><p>Its address:</p>
          <p class="line"><code class="useline addrline">${esc(addressOf(c.id))}</code><button class="btn small" type="button" data-copy=".addrline">Copy</button></p></div>
        <div class="onit"><p>To build on it:</p>
          <p class="line"><code class="useline buildline">${esc(line)}</code><button class="btn small" type="button" data-copy=".buildline">Copy</button></p>
          ${gives ? `<p>It gives ${gives}.</p>` : ""}</div>
        <div class="onit"><p>To put it on a page of your own, keep <a href="${PLAYER}" download="${PLAYER}">the player</a> (one file) beside that page, then:</p>
          <p class="line"><code class="useline embedline">${esc(embedLine(c))}</code><button class="btn small" type="button" data-copy=".embedline">Copy</button></p></div>` : ""}</section>
    </div>`;
  const q = <T extends HTMLElement = HTMLElement>(s: string) => main.querySelector(s) as T;
  // (a picture needs more room on a page of your own than words do)
  stage = makeStage(q(".card"), q(".standing"), { play: true, onKind: k => { const l = main.querySelector(".embedline"); if (l) l.textContent = embedLine(c, k.drawn); } }); stage.run(c);
  q(".remix").addEventListener("click", () => write({ title: `${c.title} remix`.slice(0, 24), code: c.code, parent: c.builtin ? null : c.id }));
  q(".fix")?.addEventListener("click", () => write({ title: c.title, code: c.code, parent: c.id }));       // (the same title, from the same writer: that's what makes it the newer version)
  q(".start")?.addEventListener("click", () => write({ title: "", parent: null, code: c.shared
    ? `see ${a}="${short(c.id)}"\n// ${c.title} holds: ${o.held.slice(0, 8).join(", ")}\nf(){head("${c.title.replace(/"/g, "")}")\nsay(${a}.${o.held[0] ?? "x"})}\n`
    : `use ${a}="${short(c.id)}"\n// ${c.title} has: ${o.fns.map(f => `${f.name}(${f.args.join(",")})`).join(" ")}\nf(){head("Mine")\n\n}\n` }));
  for (const b of Array.from(main.querySelectorAll<HTMLElement>("[data-copy]"))) b.addEventListener("click", async () => {
    const t = q(b.dataset.copy!);
    try { await navigator.clipboard.writeText(t.textContent ?? ""); b.textContent = "Copied"; setTimeout(() => { b.textContent = "Copy"; }, 1500); }
    catch { const r = document.createRange(); r.selectNodeContents(t); getSelection()?.removeAllRanges(); getSelection()?.addRange(r); }
  });
  q(".puton")?.addEventListener("click", async e => {
    const b = e.currentTarget as HTMLButtonElement, st = q(".putsay"); b.disabled = true;
    const id = await net.publish({ title: c.title, parent: null, code: c.code }, (s, ok) => { st.textContent = s; st.className = "status putsay" + (ok ? " ok" : ""); });
    b.disabled = false; if (id) { await refresh(); location.hash = "#" + short(id); route(); }
  });
  light();
}
// the name being followed: lit wherever this code means it, with a line saying whose it is and who else uses it
function light() {
  const c = view.kind === "program" ? byId(view.id) : null, owner = focus && byId(focus.cart), line = main.querySelector<HTMLElement>(".nameline");
  for (const s of Array.from(main.querySelectorAll<HTMLElement>(".code [data-n]"))) s.classList.toggle("lit", !!focus && s.dataset.n === focus.name && (s.classList.contains("own") ? focus.cart === c?.id : s.dataset.go === focus.cart));
  if (!line) return;
  line.hidden = !(c && focus && owner); if (c && focus && owner) line.innerHTML = nameLine(focus, c, owner, list, read, door);
}
main.addEventListener("click", e => {
  const t = e.target as HTMLElement, d = t.closest<HTMLElement>(".code .door"), own = t.closest<HTMLElement>(".code .own");
  if (t.closest(".nameline .door")) carry = true;
  if (d) { const to = byId(d.dataset.go!); if (to) { focus = d.dataset.n ? { cart: to.id, name: d.dataset.n } : null; carry = true; location.hash = "#" + short(to.id); } }
  else if (own && view.kind === "program") { focus = focus?.cart === view.id && focus.name === own.dataset.n ? null : { cart: view.id, name: own.dataset.n! }; light(); }
});
main.addEventListener("keydown", e => { const d = (e.target as HTMLElement).closest<HTMLElement>(".code .door"); if (d && e.key === "Enter") { e.preventDefault(); d.click(); } });

// ---- writing one: tried out as it's written ----
function write(d: { title: string; code: string; parent: string | null }) { draft = d; if (location.hash === "#new") route(); else location.hash = "#new"; }
function showWrite() {
  net.welcome();       // someone who means to write: a newcomer's free start is looked for now, so it has landed by the time they post
  const d = draft ??= { title: "", code: STARTER, parent: null }, parent = byId(d.parent);
  main.innerHTML = `<a class="back" href="#all">Every program</a>
    <div><h1 id="wHead"></h1><p class="by" id="wBy"></p></div>
    <div class="split">
      <section class="write">
        <label>Title<input id="wTitle" maxlength="24" autocomplete="off" spellcheck="false"></label>
        <label>Code<textarea id="wCode" spellcheck="false" autocomplete="off" autocapitalize="off"></textarea></label>
        <p class="note" id="wSize"></p><p class="err" id="wErr"></p>
        <div class="acts"><button class="btn solid" id="wPost" type="button">Post it</button></div><p class="status" id="wSay"></p>
        <details><summary>The language, on one page</summary><pre>${esc(LANGUAGE)}</pre></details>
      </section>
      <section class="use"><div class="card"></div><p class="standing"></p></section>
    </div>`;
  const title = $<HTMLInputElement>("wTitle"), code = $<HTMLTextAreaElement>("wCode"), post = $<HTMLButtonElement>("wPost");
  title.value = d.title; code.value = d.code;
  stage = makeStage(main.querySelector<HTMLElement>(".card")!, main.querySelector<HTMLElement>(".standing"), { play: true });
  const measure = () => {
    d.title = title.value; d.code = code.value;
    const fix = !!parent && parent.you && M.cleanTitle(d.title) === parent.title;
    $("wHead").textContent = fix ? `A newer version of ${parent!.title}` : parent ? `A remix of ${parent.title}` : "A new program";
    $("wBy").textContent = fix ? "Posted, the old one stays as it is and points here. Change the title and it's a remix." : "Posted, it's here for good, under your name.";
    const t = d.title.trim() || "untitled", pages = 1 + cartPages({ title: t, parent: d.parent, code: d.code }).rest.length, err = d.code.trim() ? brokenOf(d.code, "draft") : null;
    $("wSize").textContent = `${byteLen(d.code)} bytes, ${posts(pages)}.${pages > MAX_PAGES ? ` That's too long: the most is ${MAX_PAGES} records.` : !d.title.trim() ? " It needs a title." : ""}`;
    $("wErr").textContent = err ? `It doesn't run yet: ${err}` : "";
    post.disabled = !!err || !d.code.trim() || !d.title.trim() || pages > MAX_PAGES;
    return !err && !!d.code.trim();
  };
  const tryIt = () => { if (measure()) stage?.run(draftOf(d.title.trim() || "untitled", d.code, d.parent)); };
  const soon = () => { measure(); if (trying) clearTimeout(trying); trying = setTimeout(tryIt, 450); };
  code.addEventListener("input", soon); title.addEventListener("input", measure);
  code.addEventListener("keydown", e => { if (e.key === "Tab") { e.preventDefault(); code.setRangeText("  ", code.selectionStart, code.selectionEnd, "end"); soon(); } });
  post.addEventListener("click", async () => {
    post.disabled = true; const st = $("wSay");
    const id = await net.publish({ title: d.title.trim(), parent: d.parent, code: d.code }, (s, ok) => { st.textContent = s; st.className = "status" + (ok ? " ok" : ""); });
    post.disabled = false; if (!id) return;
    draft = null; await refresh(); const c = byId(id); location.hash = c ? "#" + short(c.id) : ""; route();
  });
  tryIt();
}

// ---- learning it: the guide, the language and how it works (learn.ts), with programs running in them as they do here ----
function learnHost(): LearnHost {
  const lib = library.find(l => l.title === LEAD), vote = lib ? onNet.filter(c => c.code === lib.code && !c.pending).sort((a, b) => a.height - b.height)[0] : undefined;
  return {
    stage: card => makeStage(card, null, { play: true }), draft: code => draftOf("Yours", code, null), broken: code => brokenOf(code, "draft"),
    write: code => write({ title: "", code, parent: null }), seen: vote ? { id: short(vote.id), title: vote.title } : null,
    library: mostStoodOn(oneOfEach().filter(c => !c.builtin)).slice(0, 100).map(({ c, programs, writers }) => { const o = read(c), a = letter(c.title); return { href: short(c.id), title: c.title, who: c.who, writers, programs, old: ver.old(c), line: `${c.shared ? "see" : "use"} ${a}="${short(c.id)}"`,
      gives: c.shared ? [...o.held.slice(0, 8).map(v => `${a}.${v}`), `${a}.send()`] : o.fns.filter(f => !["f", "m", "b"].includes(f.name)).slice(0, 8).map(f => `${a}.${f.name}(${f.args.join(",")})`) }; }),
    limits: { record: M.MAX, records: MAX_PAGES, values: M.MSG_VALUES, letters: M.MSG_STRING, perMessage: M.STEPS_MSG, perBlock: M.STEPS_BLOCK, hold: M.WORLD_HOLD, lines: M.SAY_MOST, lineLetters: M.SAY_LONG, rowCells: M.ROW_MOST, uses: M.USE_MOST, deep: M.USE_DEPTH, sees: M.SEE_MOST },
  };
}

// ---- which of them the address says ----
function route() {
  stage?.stop(); stage = null; for (const o of others) o.stop(); others = []; if (trying) clearTimeout(trying);
  const h = decodeURIComponent(location.hash.slice(1)), c = byRef(h);
  view = h === "new" ? { kind: "write" } : h === "all" ? { kind: "all" } : h === "guide" || h === "language" || h === "library" || h === "how" ? { kind: "learn", page: h } : c ? { kind: "program", id: c.id } : { kind: "home" };
  if (!carry || view.kind !== "program" || (focus && !byId(focus.cart))) focus = null; carry = false;
  document.body.classList.toggle("one", view.kind !== "all"); document.body.classList.toggle("home", view.kind === "home" || view.kind === "learn");
  document.title = view.kind === "program" && c ? `${c.title}, on Laft` : view.kind === "write" ? "A new program, on Laft" : view.kind === "learn" ? `${{ guide: "A guide", language: "The language", library: "The library", how: "How it works" }[view.page]}, on Laft` : "Laft";
  if (view.kind === "write") showWrite(); else if (view.kind === "all") showAll(); else if (view.kind === "learn") others = showLearn(view.page, main, learnHost()); else if (c) showProgram(c); else showHome();
  drawList(); scrollTo(0, 0); main.scrollTop = 0;
  listEl.querySelector<HTMLElement>("a[aria-current]")?.scrollIntoView({ block: "nearest" });
  const lit = main.querySelector<HTMLElement>(".code .lit"); if (lit && lit.getBoundingClientRect().bottom > innerHeight - 40) lit.scrollIntoView({ block: "center" });
}
addEventListener("hashchange", route);

// ---- the clock: thirty frames a second for whatever is open ----
let last = performance.now(), acc = 0;
function loop(now: number) {
  acc += Math.min(0.2, (now - last) / 1000); last = now;
  while (acc >= 1 / FPS) { acc -= 1 / FPS; stage?.frame(); for (const o of others) o.frame(); }
  requestAnimationFrame(loop);
}
await refresh(); route(); requestAnimationFrame(loop);
// keeping up with the network: the list, and (if it was landing, or has gone) what's open
setInterval(async () => {
  const before = list.map(c => c.id + c.pending).join(); await refresh();
  if (list.map(c => c.id + c.pending).join() === before) return;
  outlines.clear(); if (view.kind === "program") { const was = byId(view.id); if (!was || was.pending === false && before.includes(view.id + "true")) route(); else drawList(); } else if (view.kind === "all" || (view.kind === "home" && !main.querySelector(".yours:not([hidden])"))) route(); else drawList();
}, net.online() ? 60000 : 20000);
if (net.pretend) (window as any).laft = { get list() { return list; }, get view() { return view; }, route, refresh };
