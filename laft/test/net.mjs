// Checks the machine, then builds test/net.test.ts with the pretend network (test/mockkit.ts) in the
// kit's place and runs it twice: once with the page carrying the machine, once with the machine only
// in the (pretend) network's memory. Then the command line (test/cli.test.ts), the same way.
import { build } from "esbuild";
import { resolve } from "node:path";
import { rmSync, readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { machineOptions } from "../machine.build.mjs";
// the source still makes the machine the site is built for?
const current = JSON.parse(readFileSync("machines/current.json", "utf8"));
const made = createHash("sha256").update(Buffer.from((await build(machineOptions)).outputFiles[0].contents)).digest("hex");
if (made !== current.hash) {
  console.log(`FAIL the machine's source has changed: it now makes ${made.slice(0, 12)}…, and the site is built for ${current.hash.slice(0, 12)}….\n     If that machine is on the network, undo the change: a machine is never rebuilt.\n     If nothing is on the network yet, run \`npm run machine\` to make the new one.`);
  process.exit(1);
}
console.log("the source makes the machine the site is built for");
const mock = { name: "mock", setup(b) { b.onResolve({ filter: /vendor\/kit\/index\.ts$/ }, () => ({ path: resolve("test/mockkit.ts") })); } };
await build({ entryPoints: ["test/net.test.ts"], bundle: true, format: "esm", platform: "node", target: "es2022", outfile: "test/.net.test.mjs", logLevel: "warning", plugins: [mock] });
let failed = false;
for (const env of [{}, { MACHINE_FROM_NETWORK: "1" }]) failed = spawnSync(process.execPath, ["test/.net.test.mjs"], { stdio: "inherit", env: { ...process.env, ...env } }).status !== 0 || failed;
rmSync("test/.net.test.mjs", { force: true });
// the command line, against the same pretend network, keeping what it reads in a folder of its own
{
  const { mkdtempSync } = await import("node:fs"), { tmpdir } = await import("node:os"), home = mkdtempSync(resolve(tmpdir(), "512-test-"));
  await build({ entryPoints: ["test/cli.test.ts"], bundle: true, format: "esm", platform: "node", target: "es2022", outfile: "test/.cli.test.mjs", logLevel: "warning", plugins: [mock] });
  failed = spawnSync(process.execPath, ["test/.cli.test.mjs"], { stdio: "inherit", env: { ...process.env, LAFT_HOME: home } }).status !== 0 || failed;
  rmSync("test/.cli.test.mjs", { force: true }); rmSync(home, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
