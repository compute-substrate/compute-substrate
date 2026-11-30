// The hiscores, as a page of their own: everyone who's rested on the island, how far they've come, how
// many different days they've been, what they've given; and what's been built at each camp. Nobody
// keeps this list. It's worked out here, in your browser, from the saves on the network, each one
// played again and counted only if it ends where it says (the same check the game makes).
// The page itself says none of that, and nothing the table already shows: only names and numbers.
import { connect } from "../../kit/src/index";
import * as S from "./sim";
import { makeNet, totalLevel, type Island, type Traveller } from "./net";
import { firstsOf } from "./chain";
import { nameOf, chose, loadNames } from "../../games/names";
import { friendlyName } from "../../kit/src/index";
import { masteryOf } from "./capes";
import { raresOf } from "./goals";
import type { Sitter } from "./figure";

const $ = (id: string) => document.getElementById(id) as HTMLElement;
const esc = (t: string) => t.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" } as Record<string, string>)[c]);
// (a chosen name is written as it was chosen, all small letters: here it gets a capital, like everyone's two words have)
const pretty = (a: string) => chose(a) ? nameOf(a).replace(/^\p{L}/u, c => c.toUpperCase()) : nameOf(a).split("-").map(w => w ? w[0].toUpperCase() + w.slice(1) : w).join(" ");
const ago = (sec: number) => { const d = Math.max(0, Date.now() / 1000 - sec); return d < 90 ? "just now" : d < 3300 ? `${Math.round(d / 60)} minutes ago` : d < 5400 ? "an hour ago" : d < 82800 ? `${Math.round(d / 3600)} hours ago` : d < 129600 ? "yesterday" : `${Math.round(d / 86400)} days ago`; };
// the colour someone wears in the game (the same sum the game does)
const colour = (key: string) => { let h = 7; for (const c of key.toLowerCase()) h = (h * 31 + c.charCodeAt(0)) >>> 0; return `hsl(${h % 360} 58% 50%)`; };
const given = (t: Traveller) => t.you.gave.reduce((a, b) => a + b, 0);
const net = connect({ node: new URLSearchParams(location.search).get("node") ?? undefined }), roam = makeNet(net, "0x" + "0".repeat(40));
let isle: Island | null = null, whole = false;

// Someone as the island draws them, stood beside what's written about them (figure.ts). It's fetched
// when someone's page is first opened and not before; and if it can't be had, or this browser can't
// draw it, the page is what it was without it.
const FIGURE = () => new URL("./figure.js", import.meta.url).href;   // (beside this file, wherever that is; worked out when it's wanted, so it isn't built in)
let stand: Promise<{ show: (who: Sitter) => void; stop: () => void } | null> | null = null, standing = "";
function pose(t: Traveller | undefined) {
  if (!t) { standing = ""; stand?.then(p => p?.stop()); return; }
  const who: Sitter = { addr: t.addr, gear: t.you.gear, hat: t.you.hat, xp: t.you.xp, rare: t.you.rare ?? 0, look: t.look };
  const key = [who.addr, who.gear.join(""), who.hat, who.xp.map(x => +(S.levelOf(x) >= 99)).join(""), who.rare, who.look ?? ""].join(" ");
  if (key === standing) return; standing = key;
  $("figure").setAttribute("aria-label", `${pretty(t.addr)}, as the island draws them`);
  stand ??= (import(FIGURE()) as Promise<typeof import("./figure")>).then(m => m.portrait($("figure") as HTMLCanvasElement)).catch(() => null);
  stand.then(p => { $("portrait").hidden = !p; if (p && standing === key) p.show(who); });
}

// someone's own page (at #p-their-name): everything about them the island knows
// (found by the name they chose or by their two words, so a link made before they chose still works)
const slugOf = (name: string) => `p-${name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}`;
const slug = (a: string) => slugOf(pretty(a));
function one(list: Traveller[]) {
  const h = location.hash.slice(1).toLowerCase(), t = list.find(x => slug(x.addr) === h) ?? list.find(x => slugOf(friendlyName(x.addr)) === h), el = $("one");
  $("all").hidden = !!t; el.hidden = !t; document.title = t ? `${pretty(t.addr)} on Fathom` : "Fathom hiscores"; pose(t); if (!t) return;
  const rank = list.indexOf(t) + 1, kit = [...S.GEAR.map((g, k) => g.steps[t.you.gear[k]]), t.you.hat ? `Winter hat of ${t.you.hat}` : "", masteryOf(t.you.xp)?.name ?? "", ...raresOf(t.you.rare ?? 0, t.nth)].filter(Boolean);
  const firsts = whole ? firstsOf(t.addr, isle!.memory) : [], seen = t.you.mossN ?? 0, first = whole && isle!.memory.moss?.addr === t.addr ? isle!.memory.moss : null;
  const notes = isle!.notes.filter(n => n.by === t.addr && !n.pending), gave = t.you.gave.map((n, c) => n ? `${S.CAMP_NAMES[c]} ${n.toLocaleString("en")}` : "").filter(Boolean);
  $("about").innerHTML = `<h2><i style="background:${colour(t.addr)}"></i>${esc(pretty(t.addr))}</h2>
    <div class="facts"><span>Rank <b>${rank}</b></span><span>Total <b>${totalLevel(t.you)}</b></span><span>Days <b>${t.days}</b></span><span>${S.CAMP_NAMES[t.you.camp]}, ${ago(t.time)}</span></div>
    <h3>Carries</h3><p>${esc(kit.join(", "))}</p>
    <div class="skills">${S.SKILLS.map((name, i) => { const xp = t.you.xp[i], l = S.levelOf(xp), a = S.xpFor(l), b = S.xpFor(Math.min(99, l + 1)); return `<div class="skill"><span>${name}</span><b>${l}</b><div class="meter"><i style="width:${l >= 99 ? 100 : (xp - a) / (b - a) * 100}%"></i></div><small>${xp.toLocaleString("en")} xp${l >= 99 ? "" : `, ${(b - xp).toLocaleString("en")} to level ${l + 1}`}</small></div>`; }).join("")}</div>
    ${seen ? `<h3>Old Mossback</h3><p>Sent back to sleep ${seen === 1 ? "once" : seen === 2 ? "twice" : `${seen} times`}${first ? `<br>The first to<small> ${new Date(first.time * 1000).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" })}</small>` : ""}</p>` : ""}
    ${firsts.length ? `<h3>On the standing stones</h3><p>${firsts.map(f => `First to ${esc(f.to)}<small> ${new Date(f.time * 1000).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" })}</small>`).join("<br>")}</p>` : ""}
    ${gave.length ? `<h3>Helped build</h3><p>${esc(gave.join(", "))}</p>` : ""}
    ${notes.length ? `<h3>Notes</h3>${notes.map(n => `<blockquote>${esc(n.text)}<small>${S.CAMP_NAMES[n.camp]}, ${ago(n.time)}</small></blockquote>`).join("")}` : ""}`;
}
addEventListener("hashchange", () => draw());
function draw() {
  if (!isle) return;
  const list = isle.travellers.filter(t => t.sure);   // (as the island hands them over: highest total level first; only those whose saves have all been checked)
  one(list);
  // (said only while there's nothing to show)
  $("how").textContent = list.length ? "" : whole ? "Nobody has rested on the island yet." : "Reading the island"; $("how").hidden = !!list.length;
  $("rows").innerHTML = list.slice(0, 500).map((t, i) => `<tr><td class="n">${i + 1}</td><td class="who"><i style="background:${colour(t.addr)}"></i><a href="#${slug(t.addr)}"><b>${esc(pretty(t.addr))}</b></a><small>${S.CAMP_NAMES[t.you.camp]}, ${ago(t.time)}</small></td><td class="tot">${totalLevel(t.you)}</td>${t.you.xp.map(x => `<td>${S.levelOf(x)}</td>`).join("")}<td class="d">${t.days}</td><td class="d">${given(t).toLocaleString("en")}</td></tr>`).join("");
  $("camps").innerHTML = S.CAMP_NAMES.map((name, c) => {
    const g = isle!.travellers.filter(t => t.you.gave[c]).sort((a, b) => b.you.gave[c] - a.you.gave[c]), total = g.reduce((n, t) => n + t.you.gave[c], 0), stage = S.campStage(total), next = S.CAMP_AT[stage + 1];
    const has = S.CAMP_HAS[stage].replace(/^an? /, ""), then = next ? S.CAMP_HAS[stage + 1].replace(/^an? /, "") : "";
    return `<div class="camp"><b>${name}</b><span>${has[0].toUpperCase() + has.slice(1)}</span>${next ? `<div class="meter"><i style="width:${Math.min(100, (total - S.CAMP_AT[stage]) / (next - S.CAMP_AT[stage]) * 100)}%"></i></div><small>${total.toLocaleString("en")} of ${next.toLocaleString("en")}, then ${then}</small>` : `<small>${total.toLocaleString("en")} brought in all</small>`}${g.length ? `<small class="who"><i style="background:${colour(g[0].addr)}"></i>${g.slice(0, 4).map(t => esc(pretty(t.addr))).join(", ")}</small>` : ""}</div>`;
  }).join("");
}
async function load() {
  try {
    // (the island's history comes a few pages at a time, from the newest back; the table fills in as it does)
    for (;;) { isle = await roam.island(so => { isle = so; draw(); }); whole = isle.whole; draw(); if (whole) break; await roam.more(6); }
    net.api.tip().then((t: any) => loadNames(net.node, Number(t.height))).then(changed => { if (changed) draw(); }).catch(() => {});
  } catch (e) { console.error(e); if (!isle) $("how").textContent = "Can't reach the island just now. Trying again."; }
  setTimeout(load, 90_000);
}
draw(); load();
