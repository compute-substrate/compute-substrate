// Builds both games into one site: out/ with the front page, stillwater/ and lamplight/. One site
// means one key, so a player is the same person in both. Put out/ anywhere static, or in Doorway.
import { execSync } from "node:child_process";
import { cpSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { build } from "../app/resolver/node_modules/esbuild/lib/main.js";
rmSync("out", { recursive: true, force: true });
mkdirSync("out");
for (const [dir, name] of [["../coast", "stillwater"], ["../deep", "lamplight"]]) {
  execSync("node build.mjs", { cwd: dir, stdio: "inherit" });
  cpSync(`${dir}/out`, `out/${name}`, { recursive: true });
  cpSync(`${dir}/icon.svg`, `out/${name}.svg`);
}
cpSync("site/index.html", "out/index.html");
cpSync("site/fathom.svg", "out/fathom.svg");
cpSync("site/card.png", "out/card.png"); // the preview card when the link is shared
// the hiscores: one page for the whole world
await build({ entryPoints: ["hiscores/page.ts"], bundle: true, format: "esm", minify: true, target: "es2022", outfile: "out/hiscores/page.js", nodePaths: ["../app/resolver/node_modules", "../kit/node_modules"], logLevel: "warning" });
cpSync("hiscores/index.html", "out/hiscores/index.html");
writeFileSync("out/doorway.json", JSON.stringify({ about: "Fathom reads and writes through the network and its doors, and read blocks to see what bit and to draw each floor.", connect: ["https://*.aon.network"] }, null, 2) + "\n");
console.log("built out/: index.html, stillwater/, lamplight/, hiscores/");
