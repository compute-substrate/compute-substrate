// Builds 512 into out/: a folder Doorway publishes as it is (Publish a site, pick out/).
//
//   node build.mjs              the site
//   node build.mjs --standin    out-standin/ instead: no network behind it, pretend people in it (not for publishing)
//                               (the plain build also makes out-cli/: 512 from a command line, src/cli.ts)
//   node build.mjs --machine    first makes a NEW machine from src/rule.ts (see below), then the site
//
// The machine is the one file that decides what every cartridge means (src/rule.ts and what it brings
// in). It's kept as machines/<its SHA-256>.js, and machines/current.json says which one the site is
// built for. The site never has the machine's code inside its own scripts: it carries that file beside
// them, and runs it only after checking its fingerprint (src/engine.ts).
// ONCE A MACHINE IS ON THE NETWORK IT IS NEVER REBUILT: cartridges live under a topic named after its
// fingerprint, so a new machine starts with an empty shelf. `npm test` says so if src/ has drifted from it.
import { build } from "esbuild";
import { cpSync, mkdirSync, rmSync, writeFileSync, readFileSync, existsSync, readdirSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { createHash } from "node:crypto";
import { machineOptions } from "./machine.build.mjs";

if (process.argv.includes("--machine")) {
  const src = Buffer.from((await build(machineOptions)).outputFiles[0].contents), hash = createHash("sha256").update(src).digest("hex");
  mkdirSync("machines", { recursive: true }); writeFileSync(`machines/${hash}.js`, src);
  writeFileSync("machines/current.json", JSON.stringify({ hash, size: src.length }, null, 2) + "\n");
  console.log(`made machine ${hash} (${src.length} bytes)`);
}
if (!existsSync("machines/current.json")) { console.error("There's no machine yet: run `node build.mjs --machine` once."); process.exit(1); }
const machine = JSON.parse(readFileSync("machines/current.json", "utf8")), machineSrc = readFileSync(`machines/${machine.hash}.js`);
if (createHash("sha256").update(machineSrc).digest("hex") !== machine.hash || machineSrc.length !== machine.size) { console.error("machines/ doesn't hold the machine current.json names."); process.exit(1); }
writeFileSync("src/machine.gen.ts", `// made by build.mjs from machines/current.json: the machine this site is built for\nexport const MACHINE = { hash: "${machine.hash}", size: ${machine.size} };\n`);

// the launch library, from carts/
const ORDER = [["garden", "Garden"], ["wall", "Wall"], ["pet", "Pet"], ["notes", "Notes"], ["counter", "Counter"], ["sheet", "Sign-up sheet"], ["hands", "Show of hands"], ["snake", "Snake"], ["flap", "Flap"], ["breakout", "Breakout"], ["rocks", "Rocks"], ["downhill", "Downhill"], ["kraken", "Kraken"], ["lander", "Lander"], ["pong", "Pong"], ["life", "Life"], ["plasma", "Plasma"], ["warp", "Warp"], ["parts/big", "Big"]];
writeFileSync("src/library.gen.ts", "// made by build.mjs from carts/\nexport const LIBRARY: { title: string; code: string }[] = " + JSON.stringify(ORDER.map(([f, title]) => ({ title, code: readFileSync(`carts/${f}.laft`, "utf8").trim() })), null, 1) + ";\n");

const standin = process.argv.includes("--standin"), out = standin ? "out-standin" : "out";
// The site's three pages: Laft's plain front (front.html) is what it opens on; 512 is behind it, as the
// desk (desk.html) and as the console alone (console.html, from index.html here).
const frontFile = "index.html", consoleFile = "console.html", deskFile = "desk.html";
const swap = { name: "standin", setup(b) { b.onResolve({ filter: /\/standin\.ts$/ }, a => ({ path: resolve(dirname(a.importer), "standin.on.ts") })); } };
rmSync(out, { recursive: true, force: true }); mkdirSync(out);
const page = { bundle: true, format: "esm", minify: true, target: "es2022", logLevel: "warning", legalComments: "none", plugins: standin ? [swap] : [] };
await build({ ...page, entryPoints: ["src/page.ts"], outfile: `${out}/page.js` });
await build({ ...page, entryPoints: ["src/desk.ts"], outfile: `${out}/desk.js` });
await build({ ...page, entryPoints: ["src/front.ts"], outfile: `${out}/front.js` });
await build({ ...page, entryPoints: ["src/embed.ts"], outfile: `${out}/embed.js` });
// (the machine's own code must not have been drawn into the page's scripts: there it would run unchecked)
for (const f of ["page.js", "desk.js", "front.js", "embed.js"]) if (/ran out of steps|calls itself too deeply/.test(readFileSync(`${out}/${f}`, "utf8"))) { console.error(`${f} has the machine's code inside it: something on the page's side imports it directly, not through engine.ts.`); process.exit(1); }
// the machine, beside them: the file itself, and the same file as a module for where a page may run only its own files
writeFileSync(`${out}/machine.js`, machineSrc); writeFileSync(`${out}/machine.mjs`, Buffer.concat([machineSrc, Buffer.from("\nexport default M;\n")]));
cpSync("index.html", `${out}/${consoleFile}`); cpSync("front.html", `${out}/${frontFile}`); cpSync("icon.svg", `${out}/icon.svg`); cpSync("laft.svg", `${out}/laft.svg`);
// the lettering, kept with the site so no page asks anyone else for it (fonts/: the files, what says which is which, and their licence)
mkdirSync(`${out}/fonts`); for (const f of readdirSync("fonts")) if (/\.(woff2|css|txt)$/.test(f)) cpSync(`fonts/${f}`, `${out}/fonts/${f}`);
// one program on somebody else's page (embed.html): the front's own styles, and nothing around the program
writeFileSync(`${out}/embed.html`, readFileSync("embed.html", "utf8").replace("/*FRONT-CSS*/", () => /<style>([\s\S]*?)<\/style>/.exec(readFileSync("front.html", "utf8"))[1]));
// The player (laft-player.html): that same page as ONE file, for anyone to keep beside a page of their own
// or in a folder on their computer. It holds no program: it's given an address and reads that program
// from the network. Inside it are the page's script and the machine's file, the machine as plain text
// that the script checks against its fingerprint before running, exactly as when it's a file beside
// the page. It asks nothing of any site: no lettering from anywhere, and its icon is inside it too.
{
  const js = readFileSync(`${out}/embed.js`, "utf8"), mach = machineSrc.toString("latin1");
  for (const [what, text] of [["the machine", mach], ["embed.js", js]]) if (/<!--/.test(text) || (what === "the machine" && /<\/script|\r/i.test(text))) { console.error(`${what} can't be put inside a page as it is.`); process.exit(1); }
  const html = readFileSync(`${out}/embed.html`, "utf8")
    .replace('<link rel="stylesheet" href="fonts/fonts.css">\n', "")
    .replace('<link rel="icon" href="laft.svg">', () => `<link rel="icon" href="data:image/svg+xml,${encodeURIComponent(readFileSync("laft.svg", "utf8").trim())}">`)
    .replace("<title>On Laft</title>", "<title>Laft player</title>")
    .replace('<script type="module" src="embed.js"></script>', () => `<script type="text/plain" id="laft-machine">${mach}</script>\n<script type="module">\n${js.replace(/<\/script/gi, "<\\/script")}</script>`);
  if (/fonts\.css|src="embed\.js"|href="laft\.svg"/.test(html) || !html.includes('id="laft-machine"')) { console.error("the player didn't come out as one file."); process.exit(1); }
  writeFileSync(`${out}/laft-player.html`, html);
}
// the desk: the same console, as one window of a computer everyone shares. Its page takes the
// console's styles and its markup from index.html, so there's one of each.
{
  const html = readFileSync("index.html", "utf8"), css = /<style>([\s\S]*?)<\/style>/.exec(html)[1], a = html.indexOf('<div class="grid">'), b = html.indexOf("<footer>");
  writeFileSync(`${out}/${deskFile}`, readFileSync("desk.html", "utf8").replace("/*CONSOLE-CSS*/", () => css).replace("<!--CONSOLE-->", () => html.slice(a, b).trimEnd()));
}
if (standin) { console.log("built out-standin/"); process.exit(0); }
// the command line (src/cli.ts): one script for Node, with the machine's file beside it. It finds and checks
// the machine the way the page does, so the machine's code mustn't be inside it either.
{
  rmSync("out-cli", { recursive: true, force: true }); mkdirSync("out-cli");
  await build({ entryPoints: ["src/cli.run.ts"], bundle: true, format: "esm", platform: "node", target: "node20", outfile: "out-cli/laft.mjs", logLevel: "warning", legalComments: "none", banner: { js: "#!/usr/bin/env node" } });
  if (/ran out of steps|calls itself too deeply/.test(readFileSync("out-cli/laft.mjs", "utf8"))) { console.error("laft.mjs has the machine's code inside it: something on the command line's side imports it directly, not through engine.ts."); process.exit(1); }
  writeFileSync("out-cli/machine.js", machineSrc);
  writeFileSync("out-cli/package.json", JSON.stringify({ name: "laft-cli", version: JSON.parse(readFileSync("package.json", "utf8")).version ?? "0.1.0", description: "Laft from a command line: programs that stay for good and that anyone can build on, for whoever has no screen.", type: "module", bin: { laft: "laft.mjs" }, files: ["laft.mjs", "machine.js", "README.md"], engines: { node: ">=20" }, license: "MIT", repository: { type: "git", url: "git+https://github.com/compute-substrate/compute-substrate.git", directory: "laft" } }, null, 2) + "\n");
  cpSync("CLI.md", "out-cli/README.md");
}
writeFileSync("out/doorway.json", JSON.stringify({ about: "Laft reads programs, scores, the messages sent to shared programs and the machine they run on from the network and its doors, checks every score by playing it again, reads blocks for each game's dice, and writes what you publish and send. It asks nothing of anyone else: its lettering is its own.", connect: ["https://*.aon.network"] }, null, 2) + "\n");
console.log(`built out/ for machine ${machine.hash.slice(0, 12)}…`);
