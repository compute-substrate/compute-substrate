// Builds Roam into out/: index.html, its script, the helper that checks other travellers' saves, and what
// Doorway needs to know about it
import { build } from "../app/resolver/node_modules/esbuild/lib/main.js";
import { cpSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
rmSync("out", { recursive: true, force: true });
mkdirSync("out");
await build({ entryPoints: ["src/page.ts"], bundle: true, format: "esm", minify: true, target: "es2022", outdir: "out", entryNames: "page", nodePaths: ["./node_modules", "../app/resolver/node_modules", "../kit/node_modules"], logLevel: "warning" });
await build({ entryPoints: ["src/checker.ts"], bundle: true, format: "iife", minify: true, target: "es2022", outdir: "out", entryNames: "checker", logLevel: "warning" });
// the hiscores, as a page of their own (with their own copy of the helper)
await build({ entryPoints: ["src/scores.ts"], bundle: true, format: "esm", minify: true, target: "es2022", outfile: "out/hiscores/page.js", nodePaths: ["./node_modules", "../app/resolver/node_modules", "../kit/node_modules"], logLevel: "warning" });
// (and the figure that stands on someone's own page there: fetched only when one is opened)
await build({ entryPoints: ["src/figure.ts"], bundle: true, format: "esm", minify: true, target: "es2022", outfile: "out/hiscores/figure.js", nodePaths: ["./node_modules", "../app/resolver/node_modules", "../kit/node_modules"], logLevel: "warning" });
cpSync("hiscores.html", "out/hiscores/index.html"); cpSync("out/checker.js", "out/hiscores/checker.js");
// the cathedral, as a page of its own beside the island: the same building from the same records, to look at whole and to lay a stone at in one tap
await build({ entryPoints: ["../cathedral/src/page.ts"], bundle: true, format: "esm", minify: true, target: "es2022", outfile: "out/cathedral/page.js", nodePaths: ["./node_modules", "../app/resolver/node_modules", "../kit/node_modules"], logLevel: "warning" });
cpSync("../cathedral/index.html", "out/cathedral/index.html"); cpSync("../cathedral/icon.svg", "out/cathedral/icon.svg");
cpSync("index.html", "out/index.html");
cpSync("icon.svg", "out/icon.svg"); cpSync("icon-180.png", "out/icon-180.png"); // the browser tab's picture, and a phone's home screen's
cpSync("card.png", "out/card.png"); // the picture shown when the link is shared (index.html says where it will live)
writeFileSync("out/doorway.json", JSON.stringify({ about: "Roam reads and writes your saves through the network and its doors, and reads blocks for each stretch of play's seed.", connect: ["https://*.aon.network", "https://fonts.googleapis.com", "https://fonts.gstatic.com"] }, null, 2) + "\n");
console.log("built out/");
