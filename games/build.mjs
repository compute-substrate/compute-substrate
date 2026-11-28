// Builds both games into one site: out/ with the front page, stillwater/ and lamplight/. One site
// means one key, so a player is the same person in both. Put out/ anywhere static, or in Doorway.
import { execSync } from "node:child_process";
import { cpSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
rmSync("out", { recursive: true, force: true });
mkdirSync("out");
for (const [dir, name] of [["../coast", "stillwater"], ["../deep", "lamplight"]]) {
  execSync("node build.mjs", { cwd: dir, stdio: "inherit" });
  cpSync(`${dir}/out`, `out/${name}`, { recursive: true });
  cpSync(`${dir}/icon.svg`, `out/${name}.svg`);
}
cpSync("site/index.html", "out/index.html");
writeFileSync("out/doorway.json", JSON.stringify({ about: "Stillwater and Lamplight read and write through the network and its doors, and read blocks to see what bit and to draw each floor.", connect: ["https://*.aon.network"] }, null, 2) + "\n");
console.log("built out/: index.html, stillwater/, lamplight/");
