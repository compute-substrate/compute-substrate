// Builds the whole site into out/. Fathom, the island, is the front page (with its hiscores at
// hiscores/); the two earlier games, Stillwater and Lamplight, sit under earlier/ with their own front
// page and hiscores. One site means one key, so a player is the same person everywhere on it. Put out/
// anywhere static, or in Doorway.
import { execSync } from "node:child_process";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { build } from "../app/resolver/node_modules/esbuild/lib/main.js";
rmSync("out", { recursive: true, force: true });
mkdirSync("out/earlier", { recursive: true });
// the island
execSync("node build.mjs", { cwd: "../roam", stdio: "inherit" });
cpSync("../roam/out", "out", { recursive: true });
// the earlier games
for (const [dir, name] of [["../coast", "stillwater"], ["../deep", "lamplight"]]) {
  execSync("node build.mjs", { cwd: dir, stdio: "inherit" });
  cpSync(`${dir}/out`, `out/earlier/${name}`, { recursive: true });
  cpSync(`${dir}/icon.svg`, `out/earlier/${name}.svg`);
}
writeFileSync("out/earlier/index.html", readFileSync("site/index.html", "utf8").replaceAll("https://fathom.land/", "https://fathom.land/earlier/"));
cpSync("site/fathom.svg", "out/earlier/fathom.svg");
cpSync("site/card.png", "out/earlier/card.png");
await build({ entryPoints: ["hiscores/page.ts"], bundle: true, format: "esm", minify: true, target: "es2022", outfile: "out/earlier/hiscores/page.js", nodePaths: ["../app/resolver/node_modules", "../kit/node_modules"], logLevel: "warning" });
cpSync("hiscores/index.html", "out/earlier/hiscores/index.html");
writeFileSync("out/doorway.json", JSON.stringify({ about: "Fathom reads and writes your saves through the network and its doors, and reads blocks for the dice.", connect: ["https://*.aon.network", "https://fonts.googleapis.com", "https://fonts.gstatic.com"] }, null, 2) + "\n");
console.log("built out/: the island (index.html, hiscores/), and earlier/ (stillwater/, lamplight/, hiscores/)");
