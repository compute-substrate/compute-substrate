// Fathom's hiscores: one page for the whole world. The skills from Stillwater, the deep from
// Lamplight, and the totals across both. Every rank is arithmetic anyone can redo from the records.
import { connect, writingKey, friendlyName } from "../../kit/src/index";
import * as R from "../../coast/src/rules";
import { rarity, type Catch } from "../../coast/src/fish";
import { fishImage } from "../../coast/src/fishart";
import { plan, allRelics, rarityOf, relicsOf, bottomOf, ordinalWord, DEPTH, EMPTY } from "../../deep/src/dungeon";
import { loadWorld, type World } from "../world";

const $ = (id: string) => document.getElementById(id) as HTMLElement;
const esc = (s: string) => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
const net = connect({ node: new URLSearchParams(location.search).get("node") ?? undefined });
const me = await writingKey("stillwater-lamplight"), mine = me.address.toLowerCase();
const who = (a?: string) => !a ? "someone" : a.toLowerCase() === mine ? "you" : friendlyName(a);
const Who = (a?: string) => { const w = who(a); return w[0].toUpperCase() + w.slice(1); };
const cap = (s: string) => s[0].toUpperCase() + s.slice(1);
const num = (n: number) => Math.round(n).toLocaleString("en-US");
const cm = (n: number) => n >= 100 ? `${(n / 100).toFixed(2)} m` : `${n.toFixed(1)} cm`;
const day = (t: number) => new Date(t * 1000).toLocaleDateString([], { day: "numeric", month: "short" });
const sizeOf = (c: Catch) => Math.min(1.3, (c.cm - c.species.size[0]) / (c.species.size[1] - c.species.size[0]));
const blocks = new Map<number, Promise<R.Block>>();
const block = (h: number) => {
  let b = blocks.get(h);
  if (!b) { b = fetch(`${net.node}/block/height/${h}`).then(r => r.json()).then(j => { if (!j.hash) throw new Error("no block"); return { hash: String(j.hash), time: Number(j.header.time) }; }); b.catch(() => blocks.delete(h)); blocks.set(h, b); }
  return b;
};

const TABS = ["overall", "fishing", "woodcutting", "cooking", "biggest", "kinds", "deep", "relics", "floors"];
let W: World | null = null;
let tab = TABS.includes(location.hash.slice(1)) ? location.hash.slice(1) : "overall";
addEventListener("hashchange", () => { const t = location.hash.slice(1); if (TABS.includes(t)) { tab = t; draw(); } });
document.querySelectorAll<HTMLAnchorElement>("[data-tab]").forEach(b => b.onclick = e => { e.preventDefault(); tab = b.dataset.tab!; history.replaceState(null, "", `#${tab}`); draw(); });

function draw() {
  document.querySelectorAll<HTMLElement>("[data-tab]").forEach(b => b.setAttribute("aria-current", String(b.dataset.tab === tab)));
  if (!W) { $("tabview").innerHTML = `<p class="empty">Reading the record…</p>`; return; }
  const C = W.coast, h = W.deep, tip = W.tip, now = h.stateAt(Infinity), age = now.age;
  const rank = (i: number) => `<td class="rank r${i + 1}">${i + 1}</td>`;
  const row = (a: string) => a === mine ? ` class="me"` : "";
  const table = (head: string, rows: string[], empty: string) => rows.length ? `<table><thead><tr>${head}</tr></thead><tbody>${rows.join("")}</tbody></table>` : `<p class="empty">${empty}</p>`;
  const pic = (name: string, size = 0.5) => `<img class="tpic" src="${fishImage(name, size)}" alt="">`;
  const dot = (cls: string) => `<span class="dot ${cls}"></span>`;
  // what each person has done down below
  const down = new Map<string, { deepest: number; relics: number; ups: number; graves: number }>();
  const of = (a: string) => down.get(a) ?? (down.set(a, { deepest: 0, relics: 0, ups: 0, graves: 0 }), down.get(a)!);
  for (const r of h.returns) { const p = of(r.by); p.deepest = Math.max(p.deepest, r.depth); p.ups++; }
  for (const f of h.falls) { const p = of(f.by); p.deepest = Math.max(p.deepest, f.depth); p.graves++; }
  for (const [, x] of h.home) of(x.by).relics++;
  $("which").textContent = ["deep", "relics", "floors"].includes(tab) && age.n > 1 ? `The ${ordinalWord(age.n)} deep. ${h.ages.slice(0, -1).map(a => a.ended?.by ? `The ${ordinalWord(a.n)} fell in when ${Who(a.ended.by)} brought up the ${bottomOf(a).name}.` : `The ${ordinalWord(a.n)} sank.`).join(" ")}` : "";

  if (tab === "overall") {
    // everyone in the world: the skills added up, then how deep they've been and what they brought up
    const all = [...new Set([...C.fishers, ...C.choppers, ...C.cooks, ...down.keys()])].map(f => {
      const xs = [C.xpOf(f, tip), C.wcXpOf(f, tip), C.cookXpOf(f, tip)], d = down.get(f);
      return { f, xs, total: xs.reduce((n, x) => n + R.levelFor(x), 0), xp: xs.reduce((n, x) => n + x, 0), deepest: d?.deepest ?? 0, relics: d?.relics ?? 0 };
    }).sort((x, y) => y.total - x.total || y.xp - x.xp || y.deepest - x.deepest);
    $("tabview").innerHTML = table(`<th>#</th><th class="l">Name</th><th>Total</th><th>Fishing</th><th>Woodcutting</th><th>Cooking</th><th>Deepest</th><th>Relics</th>`,
      all.map((x, i) => `<tr${row(x.f)}>${rank(i)}<td class="l name">${esc(Who(x.f))}</td><td class="lvlcell">${x.total}</td>${x.xs.map(v => `<td>${R.levelFor(v)}</td>`).join("")}<td>${x.deepest || ""}</td><td>${x.relics || ""}</td></tr>`),
      "Nobody is on the board yet. The first name here is still free.");
  } else if (tab === "fishing" || tab === "woodcutting" || tab === "cooking") {
    const list = tab === "fishing" ? C.fishers.map(f => ({ f, xp: C.xpOf(f, tip), n: C.kept.filter(k => k.by === f).length }))
      : tab === "woodcutting" ? C.choppers.map(f => ({ f, xp: C.wcXpOf(f, tip), n: C.logsOf(f, tip) }))
      : C.cooks.map(f => ({ f, xp: C.cookXpOf(f, tip), n: C.cooked.filter(c => c.by === f && !c.burnt).length }));
    list.sort((x, y) => y.xp - x.xp);
    $("tabview").innerHTML = table(`<th>#</th><th class="l">Name</th><th>Level</th><th>Experience</th><th>${tab === "fishing" ? "Kept" : tab === "woodcutting" ? "Logs" : "Cooked"}</th>`,
      list.map((x, i) => `<tr${row(x.f)}>${rank(i)}<td class="l name">${esc(Who(x.f))}</td><td class="lvlcell">${R.levelFor(x.xp)}</td><td>${num(x.xp)}</td><td>${num(x.n)}</td></tr>`),
      tab === "fishing" ? "Nobody has fished yet. The first name here is still free." : tab === "woodcutting" ? "Nobody has chopped a tree yet. The birches by the fire are a good place to start." : "Nobody has cooked a fish yet. Whatever you don't keep can go on the fire.");
  } else if (tab === "biggest") {
    const b = R.boards(C.kept);
    $("tabview").innerHTML = table(`<th>#</th><th class="l">Fish</th><th>Size</th><th class="l">Caught by</th><th>When</th>`,
      b.overall.map((k, i) => `<tr${row(k.by)}>${rank(i)}<td class="l name">${pic(k.catch.species.name, sizeOf(k.catch))}${esc(cap(k.catch.species.name))}${k.catch.specimen ? ` <span class="tag">specimen</span>` : ""}</td><td>${cm(k.catch.cm)}</td><td class="l name">${esc(Who(k.by))}</td><td>${day(k.at)}</td></tr>`),
      "Nothing kept yet. The biggest of everything is still out there.");
  } else if (tab === "kinds") {
    const b = R.boards(C.kept);
    $("tabview").innerHTML = table(`<th class="l">Fish</th><th>Kept</th><th>Biggest</th><th class="l">By</th><th class="l">First by</th>`,
      b.species.map(s => `<tr class="${s.count ? "" : "unclaimed"}"><td class="l name">${pic(s.species.name)}${esc(cap(s.species.name))} ${dot(rarity(s.species))}</td><td>${s.count || ""}</td><td>${s.biggest ? cm(s.biggest.catch.cm) : ""}</td><td class="l name">${s.biggest ? esc(Who(s.biggest.by)) : `<span class="muted">Never kept</span>`}</td><td class="l name">${s.first ? esc(Who(s.first.by)) : ""}</td></tr>`), "");
  } else if (tab === "deep") {
    const rows = [...down.entries()].sort((a, b) => b[1].deepest - a[1].deepest || b[1].relics - a[1].relics || b[1].ups - a[1].ups);
    $("tabview").innerHTML = table(`<th>#</th><th class="l">Name</th><th>Deepest</th><th>Relics</th><th>Runs</th><th>Deaths</th>`,
      rows.map(([a, p], i) => `<tr${row(a)}>${rank(i)}<td class="l name">${esc(Who(a))}</td><td>${p.deepest}</td><td>${p.relics}</td><td>${p.ups + p.graves}</td><td>${p.graves}</td></tr>`),
      "Nobody has gone down yet. The first name here is still free.");
  } else if (tab === "relics") {
    const relics = allRelics(age);
    const kinds = [...relicsOf(age).map(r => r.name), bottomOf(age).name].map(name => {
      const ids = relics.filter(r => r.name === name), floors = [...new Set(ids.map(r => r.depth))].sort((a, b) => a - b);
      const up = ids.filter(r => h.home.has(r.id)).map(r => h.home.get(r.id)!).sort((a, b) => a.height - b.height);
      return { name, ids, floors, up };
    }).sort((a, b) => b.floors[0] - a.floors[0]);
    $("tabview").innerHTML = table(`<th class="l">Relic</th><th>Floors</th><th>Found</th><th class="l">Found by</th>`, kinds.map(k => {
      const one = k.ids.length === 1, lies = one && now.graves.find(g => g.relics.includes(k.ids[0].id));
      const holders = k.up[0] ? esc(Who(k.up[0].by)) : lies ? `<span class="muted">In ${esc(who(lies.by))}'s grave</span>` : `<span class="muted">${one ? "Still down there" : "Nobody yet"}</span>`;
      return `<tr class="${k.up.length ? "" : "unclaimed"}${k.up.some(u => u.by === mine) ? " me" : ""}"><td class="l name">${dot(rarityOf(k.name))}${esc(k.name === bottomOf(age).name ? `The ${k.name}` : cap(k.name))}</td><td>${k.floors.length > 1 ? `${k.floors[0]} to ${k.floors[k.floors.length - 1]}` : k.floors[0]}</td><td>${k.up.length} of ${k.ids.length}</td><td class="l name">${holders}</td></tr>`;
    }), "");
  } else {
    const rows: string[] = [];
    for (let d = 1; d <= DEPTH; d++) {
      const first = h.firstTo.get(d), chests = plan(d, age).chests, left = chests.filter(c => !h.home.has(c.id)).length, graves = h.falls.filter(f => f.depth === d && f.age === age.n).length;
      rows.push(`<tr class="${first ? "" : "unclaimed"}"><td>${d}${d === DEPTH ? ` <span class="muted">bottom</span>` : ""}</td><td class="l name">${first ? esc(Who(first.by)) : `<span class="muted">Nobody yet</span>`}${now.rope?.depth === d ? ` <span class="tag">rope</span>` : ""}</td><td>${first ? esc(day(first.at)) : ""}</td><td>${left} of ${chests.length}</td><td>${graves || ""}</td></tr>`);
    }
    $("tabview").innerHTML = table(`<th>Floor</th><th class="l">First there</th><th>When</th><th>Relics left</th><th>Deaths</th>`, rows, "");
  }
}
void EMPTY;

async function refresh() {
  try { W = await loadWorld(net as any, block); draw(); }
  catch (e) { console.error(e); if (!W) $("tabview").innerHTML = `<p class="empty">Couldn't reach the network just now. It tries again by itself.</p>`; }
}
draw();
await refresh();
setInterval(refresh, 60_000);
