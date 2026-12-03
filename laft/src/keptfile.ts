// The command line's shelf: what it has read from the network, and how far each shared program had
// been worked out, kept between runs so the next one doesn't start from nothing. (The page keeps the
// same things in the browser's database: history.ts.) A folder of small files, under ~/.laft or
// wherever LAFT_HOME says. Nothing in it is a secret, and all of it can be thrown away.
import { mkdirSync, readFileSync, writeFileSync, readdirSync, rmSync, renameSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";

export const HOME = process.env.LAFT_HOME || join(homedir(), ".laft");
const dir = join(HOME, "kept"), name = (k: string) => encodeURIComponent(k).replace(/\*/g, "%2A");
const read = (f: string) => { try { return JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { return undefined; } };
(globalThis as any).fiveTwelveKept = {
  get: async (k: string) => read(name(k)),
  under: async (p: string) => { try { const lead = name(p); return readdirSync(dir).filter(f => f.startsWith(lead) && !f.endsWith(".part")).sort().map(read).filter(x => x !== undefined); } catch { return []; } },
  // (written whole or not at all: to one side first, then moved into place)
  set: async (k: string, v: unknown) => { try { mkdirSync(dir, { recursive: true }); const f = join(dir, name(k)); writeFileSync(f + ".part", JSON.stringify(v)); renameSync(f + ".part", f); } catch {} },
  del: async (k: string) => { try { rmSync(join(dir, name(k)), { force: true }); } catch {} },
};
