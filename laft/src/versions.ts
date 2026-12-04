// Newer versions. A program can't be changed, so a fix is a new program. When a writer posts a remix of
// their own program under the same title, that says "this is the newer one". The old one stays exactly
// as it is, and so does everything standing on it: nothing is replaced and nothing moves by itself.
// It's only a pointer, from the old to the new, and it's read from records that were already there:
// a remix remembers what it came from, and a record says who wrote it. So only a program's own writer
// can point on from it, and all anyone gets is being shown the newer one.
export type Versioned = { id: string; parent: string | null; by: string; title: string; height: number; pending?: boolean };
export function versions<C extends Versioned>(list: C[]) {
  const byId = new Map(list.map(c => [c.id, c] as const)), next = new Map<string, C>(), prev = new Map<string, C>();
  for (const c of list) {
    const p = c.parent ? byId.get(c.parent) : undefined;
    if (!p || c.pending || p.by !== c.by || p.title !== c.title) continue;
    const had = next.get(p.id);          // (posted more than one: the latest is its writer's last word; of two in one block, the higher id)
    if (!had || c.height > had.height || (c.height === had.height && c.id > had.id)) next.set(p.id, c);
  }
  for (const [old, c] of next) prev.set(c.id, byId.get(old)!);
  return {
    newer: (c: C): C | null => next.get(c.id) ?? null,            // the one its writer posted to follow it
    newest(c: C): C { let x = c; for (let i = 0; i < 64; i++) { const n = next.get(x.id); if (!n) break; x = n; } return x; },
    older: (c: C): C | null => prev.get(c.id) ?? null,            // the one it follows
    old: (c: C): boolean => next.has(c.id),
  };
}

// Copies. Nothing posted can be taken back, so a program posted twice is there twice. A list shows one of
// them: the first that was posted, so posting a program again never moves or hides what was already there.
// The others stay where they are, each at its own address, and say which they're the same as.
// The same means the same title and the same code, whoever posted it. Give it only what could be a
// copy: not a shared program (two with the same code are two different worlds, each with its own
// messages), not a writer's older version, and not what isn't on the network.
export type Copied = { id: string; title: string; code: string; height: number };
export function copies<C extends Copied>(list: C[]) {
  const first = new Map<string, C>(), of = new Map<string, C>(), k = (c: C) => c.title + "\n" + c.code;
  for (const c of list) { const f = first.get(k(c)); if (!f || c.height < f.height || (c.height === f.height && c.id < f.id)) first.set(k(c), c); }
  for (const c of list) { const f = first.get(k(c))!; if (f !== c) of.set(c.id, f); }
  return {
    of: (c: { id: string }): C | null => of.get(c.id) ?? null,          // the one a list shows in its place, if it's a copy
    shown: (id: string): string => of.get(id)?.id ?? id,                 // an id, as a list has it
  };
}

// A program's address. It's the start of its id, with the word that says what kind of thing it is:
// laft:82bce85f85b7. Nothing in it names a site: whatever reads Laft opens it (a site, the player,
// Doorway, the command line). What's typed or pasted can be that, the bare id, or the whole id.
export const addressOf = (id: string) => `laft:${id.replace(/^0x/, "").slice(0, 12)}`;
export const refOf = (s: string) => s.trim().toLowerCase().replace(/^(web\+)?laft:(\/\/)?/, "").replace(/^0x/, "").replace(/\/$/, "");
// which program an address means: the one whose id starts with it (at least eight of its letters)
export const byAddress = <C extends { id: string }>(list: C[], s: string): C | null => { const r = refOf(s); return /^[0-9a-f]{8,64}$/.test(r) ? list.find(c => c.id.replace(/^0x/, "").startsWith(r)) ?? null : null; };
