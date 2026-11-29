// Fathom's hiscores: one page for the whole world. The skills from Stillwater, the deep from
// Lamplight, and the totals across both. Every rank is arithmetic anyone can redo from the records.
import { blockReader } from "../blocks";
import { connect, writingKey, friendlyName } from "../../kit/src/index";
import { nameOf, loadNames, chose } from "../names";
import * as R from "../../coast/src/rules";
import { rarity, type Catch } from "../../coast/src/fish";
import { fishImage } from "../../coast/src/fishart";
import { plan, allRelics, rarityOf, relicsOf, bottomOf, ordinalWord, relicName, copiesOf, isBottom, ageOfId, DEPTH, EMPTY } from "../../deep/src/dungeon";
import { drawCharacter } from "../sprite";
import { loadWorld, type World } from "../world";

const $ = (id: string) => document.getElementById(id) as HTMLElement;
const esc = (s: string) => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
const net = connect({ node: new URLSearchParams(location.search).get("node") ?? undefined });
const me = await writingKey("stillwater-lamplight"), mine = me.address.toLowerCase();
const who = (a?: string) => !a ? "someone" : a.toLowerCase() === mine ? "you" : nameOf(a);
const Who = (a?: string) => { const w = who(a); return w[0].toUpperCase() + w.slice(1); };
// someone's page is at #p-their-name (their friendly name, not their key)
const slug = (a: string) => `p-${nameOf(a).toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
// an older link, by someone's two words, still finds them after they get a name
const oldSlug = (a: string) => `p-${friendlyName(a).toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
const link = (a?: string) => a ? `<a class="who" href="#${slug(a)}">${esc(Who(a))}</a>` : "someone";
const cap = (s: string) => s[0].toUpperCase() + s.slice(1);
const num = (n: number) => Math.round(n).toLocaleString("en-US");
const cm = (n: number) => n >= 100 ? `${(n / 100).toFixed(2)} m` : `${n.toFixed(1)} cm`;
const day = (t: number) => new Date(t * 1000).toLocaleDateString([], { day: "numeric", month: "short" });
const sizeOf = (c: Catch) => c.species.hat ? 0.5 : Math.min(1.3, (c.cm - c.species.size[0]) / (c.species.size[1] - c.species.size[0]));
// blocks, the settled ones kept in this browser
const block = blockReader(net.node);

const TABS = ["overall", "fishing", "woodcutting", "cooking", "biggest", "kinds", "deep", "relics", "floors"];
let W: World | null = null;
const fromHash = () => { const t = location.hash.slice(1); return TABS.includes(t) || t.startsWith("p-") ? t : "overall"; };
let tab = fromHash();
addEventListener("hashchange", () => { tab = fromHash(); draw(); scrollTo(0, 0); });
document.querySelectorAll<HTMLAnchorElement>("[data-tab]").forEach(b => b.onclick = e => { e.preventDefault(); tab = b.dataset.tab!; history.replaceState(null, "", `#${tab}`); draw(); });
// your own page, from the top
$("me").setAttribute("href", `#${slug(mine)}`);

function draw() {
  document.querySelectorAll<HTMLElement>("[data-tab]").forEach(b => b.setAttribute("aria-current", String(b.dataset.tab === tab)));
  if (!W) { $("tabview").innerHTML = `<p class="empty">Reading the record…</p>`; return; }
  const C = W.coast, h = W.deep, tip = W.tip, now = h.stateAt(Infinity), age = now.age;
  $("groups").hidden = tab.startsWith("p-");
  $("tabview").classList.toggle("bare", tab.startsWith("p-"));
  if (tab.startsWith("p-")) return player(tab);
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
      all.map((x, i) => `<tr${row(x.f)}>${rank(i)}<td class="l name">${link(x.f)}</td><td class="lvlcell">${x.total}</td>${x.xs.map(v => `<td>${R.levelFor(v)}</td>`).join("")}<td>${x.deepest || ""}</td><td>${x.relics || ""}</td></tr>`),
      "Nobody is on the board yet. The first name here is still free.");
  } else if (tab === "fishing" || tab === "woodcutting" || tab === "cooking") {
    const list = tab === "fishing" ? C.fishers.map(f => ({ f, xp: C.xpOf(f, tip), n: C.kept.filter(k => k.by === f).length }))
      : tab === "woodcutting" ? C.choppers.map(f => ({ f, xp: C.wcXpOf(f, tip), n: C.logsOf(f, tip) }))
      : C.cooks.map(f => ({ f, xp: C.cookXpOf(f, tip), n: C.cooked.filter(c => c.by === f && !c.burnt).length }));
    list.sort((x, y) => y.xp - x.xp);
    $("tabview").innerHTML = table(`<th>#</th><th class="l">Name</th><th>Level</th><th>Experience</th><th>${tab === "fishing" ? "Kept" : tab === "woodcutting" ? "Logs" : "Cooked"}</th>`,
      list.map((x, i) => `<tr${row(x.f)}>${rank(i)}<td class="l name">${link(x.f)}</td><td class="lvlcell">${R.levelFor(x.xp)}</td><td>${num(x.xp)}</td><td>${num(x.n)}</td></tr>`),
      tab === "fishing" ? "Nobody has fished yet. The first name here is still free." : tab === "woodcutting" ? "Nobody has chopped a tree yet. The birches by the fire are a good place to start." : "Nobody has cooked a fish yet. Whatever you don't keep can go on the fire.");
  } else if (tab === "biggest") {
    const b = R.boards(C.kept);
    $("tabview").innerHTML = table(`<th>#</th><th class="l">Fish</th><th>Size</th><th class="l">Caught by</th><th>When</th>`,
      b.overall.map((k, i) => `<tr${row(k.by)}>${rank(i)}<td class="l name">${pic(k.catch.species.name, sizeOf(k.catch))}${esc(cap(k.catch.species.name))}${k.catch.specimen ? ` <span class="tag">specimen</span>` : ""}</td><td>${cm(k.catch.cm)}</td><td class="l name">${link(k.by)}</td><td>${day(k.at)}</td></tr>`),
      "Nothing kept yet. The biggest of everything is still out there.");
  } else if (tab === "kinds") {
    const b = R.boards(C.kept);
    $("tabview").innerHTML = table(`<th class="l">Fish</th><th>Kept</th><th>Biggest</th><th class="l">By</th><th class="l">First by</th>`,
      b.species.map(s => `<tr class="${s.count ? "" : "unclaimed"}"><td class="l name">${pic(s.species.name)}${esc(cap(s.species.name))} ${dot(rarity(s.species))}</td><td>${s.count || ""}</td><td>${s.biggest ? cm(s.biggest.catch.cm) : ""}</td><td class="l name">${s.biggest ? link(s.biggest.by) : `<span class="muted">Never kept</span>`}</td><td class="l name">${s.first ? link(s.first.by) : ""}</td></tr>`), "");
  } else if (tab === "deep") {
    const rows = [...down.entries()].sort((a, b) => b[1].deepest - a[1].deepest || b[1].relics - a[1].relics || b[1].ups - a[1].ups);
    $("tabview").innerHTML = table(`<th>#</th><th class="l">Name</th><th>Deepest</th><th>Relics</th><th>Runs</th><th>Deaths</th>`,
      rows.map(([a, p], i) => `<tr${row(a)}>${rank(i)}<td class="l name">${link(a)}</td><td>${p.deepest}</td><td>${p.relics}</td><td>${p.ups + p.graves}</td><td>${p.graves}</td></tr>`),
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
      const holders = k.up[0] ? link(k.up[0].by) : lies ? `<span class="muted">In ${esc(who(lies.by))}'s grave</span>` : `<span class="muted">${one ? "Still down there" : "Nobody yet"}</span>`;
      return `<tr class="${k.up.length ? "" : "unclaimed"}${k.up.some(u => u.by === mine) ? " me" : ""}"><td class="l name">${dot(rarityOf(k.name))}${esc(k.name === bottomOf(age).name ? `The ${k.name}` : cap(k.name))}</td><td>${k.floors.length > 1 ? `${k.floors[0]} to ${k.floors[k.floors.length - 1]}` : k.floors[0]}</td><td>${k.up.length} of ${k.ids.length}</td><td class="l name">${holders}</td></tr>`;
    }), "");
  } else {
    const rows: string[] = [];
    for (let d = 1; d <= DEPTH; d++) {
      const first = h.firstTo.get(d), chests = plan(d, age).chests, left = chests.filter(c => !h.home.has(c.id)).length, graves = h.falls.filter(f => f.depth === d && f.age === age.n).length;
      rows.push(`<tr class="${first ? "" : "unclaimed"}"><td>${d}${d === DEPTH ? ` <span class="muted">bottom</span>` : ""}</td><td class="l name">${first ? link(first.by) : `<span class="muted">Nobody yet</span>`}${now.rope?.depth === d ? ` <span class="tag">rope</span>` : ""}</td><td>${first ? esc(day(first.at)) : ""}</td><td>${left} of ${chests.length}</td><td>${graves || ""}</td></tr>`);
    }
    $("tabview").innerHTML = table(`<th>Floor</th><th class="l">First there</th><th>When</th><th>Relics left</th><th>Deaths</th>`, rows, "");
  }
}
void EMPTY;

// ── someone's page: who they are, what they wear, what they've done ──
function player(t: string) {
  const C = W!.coast, h = W!.deep, tip = W!.tip;
  const everyone = [...new Set([...C.fishers, ...C.choppers, ...C.cooks, ...h.returns.map(r => r.by), ...h.falls.map(f => f.by)])];
  const a = everyone.find(x => slug(x) === t) ?? everyone.find(x => oldSlug(x) === t) ?? (slug(mine) === t || oldSlug(mine) === t ? mine : null);
  $("which").textContent = "";
  if (!a) { $("tabview").innerHTML = `<p class="empty">Nobody by that name has been here yet. <a class="who" href="#overall">Back to the hiscores</a></p>`; return; }
  const look = W!.look(a), skills = [["Fishing", C.xpOf(a, tip)], ["Woodcutting", C.wcXpOf(a, tip)], ["Cooking", C.cookXpOf(a, tip)]] as [string, number][];
  const total = skills.reduce((n, [, x]) => n + R.levelFor(x), 0);
  const ups = h.returns.filter(r => r.by === a), falls = h.falls.filter(f => f.by === a), deepest = Math.max(0, ...ups.map(r => r.depth), ...falls.map(f => f.depth));
  const mineRelics = [...h.home].filter(([, x]) => x.by === a).sort((p, q) => p[1].height - q[1].height);
  const many = h.ages.length > 1;
  const nth = (id: string) => { const name = relicName(id), same = [...h.home].filter(([i]) => relicName(i) === name).sort((p, q) => p[1].height - q[1].height || p[0].localeCompare(q[0])); return same.findIndex(([i]) => i === id) + 1; };
  const relicSaid = (id: string) => { const name = relicName(id), c = copiesOf(name); return `${isBottom(id) ? `The ${name}` : cap(name)}<span class="muted">${c === 1 ? ", the only one" : `, the ${R.ordinal(nth(id))} of ${c}`}${many ? `, from the ${ordinalWord(ageOfId(id))} deep` : ""}</span>`; };
  const kept = C.kept.filter(k => k.by === a && !k.catch.species.hat), hatsOf = C.kept.filter(k => k.by === a && k.catch.species.hat), best = [...kept].sort((p, q) => q.catch.cm - p.catch.cm).slice(0, 6), firsts = kept.filter(k => k.nth === 1);
  const wear = Object.values(look.wear).map(p => p!.cape ? `the ${p!.name}` : `the ${p!.name}`);
  $("tabview").innerHTML = `<div class="person">
    <div class="who-top"><canvas id="portrait" width="13" height="18" aria-label="${esc(Who(a))}"></canvas>
      <div><h2>${esc(Who(a))}</h2><p class="muted">Total level ${total}${deepest ? `. Deepest: floor ${deepest}` : ""}${mineRelics.length ? `. ${mineRelics.length} relic${mineRelics.length === 1 ? "" : "s"} brought up` : ""}.</p>${wear.length ? `<p>Wearing ${esc(wear.length > 1 ? `${wear.slice(0, -1).join(", ")} and ${wear[wear.length - 1]}` : wear[0])}.</p>` : ""}${a === mine && !chose(mine) ? `<p class="muted namehint">Others see you as ${esc(friendlyName(mine))}. ${me.doorway ? "Get a name of your own in Doorway" : `Want a name of your own? Bring yourself into <a href="https://doorway.place" target="_blank" rel="noopener">Doorway</a> and get one there`}, and it shows here by itself.</p>` : ""}</div></div>
    <div class="cols">
      <section><h3>Skills</h3><table><tbody>${skills.map(([n, x]) => `<tr><td class="l">${n}</td><td class="lvlcell">${R.levelFor(x)}</td><td>${num(x)} xp</td></tr>`).join("")}</tbody></table></section>
      <section><h3>The deep</h3><table><tbody><tr><td class="l">Deepest</td><td>${deepest ? `floor ${deepest}` : "Not yet"}</td></tr><tr><td class="l">Runs</td><td>${ups.length + falls.length}</td></tr><tr><td class="l">Back up</td><td>${ups.length}</td></tr><tr><td class="l">Deaths</td><td>${falls.length}</td></tr></tbody></table></section>
    </div>
    <section><h3>Relics</h3>${mineRelics.length ? `<table><tbody>${mineRelics.map(([id, x]) => `<tr><td class="l name">${`<span class="dot ${isBottom(id) ? "one" : rarityOf(relicName(id))}"></span>`}${relicSaid(id)}</td><td>floor ${x.from}</td><td>${day(x.at)}</td></tr>`).join("")}</tbody></table>` : `<p class="empty">Nothing brought up yet.</p>`}</section>
    ${hatsOf.length ? `<section><h3>Winter hats</h3><table><tbody>${hatsOf.map(k => `<tr><td class="l name"><img class="tpic" src="${fishImage(k.catch.species.name)}" alt="">${esc(cap(k.catch.species.name))}<span class="muted">, the ${R.ordinal(k.nth)}</span></td><td>${day(k.at)}</td></tr>`).join("")}</tbody></table></section>` : ""}
    <section><h3>Best catches</h3>${best.length ? `<table><tbody>${best.map(k => `<tr><td class="l name"><img class="tpic" src="${fishImage(k.catch.species.name, sizeOf(k.catch))}" alt="">${esc(cap(k.catch.species.name))}${k.nth === 1 ? ` <span class="tag">first ever</span>` : ""}${k.catch.specimen ? ` <span class="tag">specimen</span>` : ""}</td><td>${cm(k.catch.cm)}</td><td>${day(k.at)}</td></tr>`).join("")}</tbody></table>${firsts.length ? `<p class="muted note">First ever to keep: ${esc(firsts.map(k => k.catch.species.name).join(", "))}.</p>` : ""}` : `<p class="empty">Nothing kept yet.</p>`}</section>
    <p><a class="who" href="#overall">All the hiscores</a></p>
  </div>`;
  // their character, as everyone sees them, a few times bigger
  const cv = $("portrait") as HTMLCanvasElement, g = cv.getContext("2d")!;
  const paint = () => { if (!cv.isConnected) return; g.clearRect(0, 0, 13, 18); drawCharacter((x, y, c, al = 1) => { g.globalAlpha = al; g.fillStyle = c; g.fillRect(x, y, 1, 1); g.globalAlpha = 1; }, 1, 3, { key: a, look, pose: "stand", now: performance.now() }); requestAnimationFrame(paint); };
  paint();
}

async function refresh() {
  try { W = await loadWorld(net as any, block); draw(); loadNames(net.node, W.tip).then(changed => { if (changed) { $("me").setAttribute("href", `#${slug(mine)}`); draw(); } }); }
  catch (e) { console.error(e); if (!W) $("tabview").innerHTML = `<p class="empty">Couldn't reach the network just now. It tries again by itself.</p>`; }
}
draw();
await refresh();
setInterval(refresh, 60_000);
