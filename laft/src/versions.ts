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
