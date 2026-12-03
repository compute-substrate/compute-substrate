// The library. Nobody keeps one: it's whatever gets stood on. Programs in order of how many different
// writers (other than their own) stand on them, then how many programs do, then the oldest first.
// A program nothing stands on isn't in it.
export type Stands = { id: string; by: string; height: number; pending?: boolean; built: { id: string }[] };
export function mostStoodOn<C extends Stands>(list: C[]): { c: C; programs: number; writers: number }[] {
  const on = new Map<string, C[]>();
  for (const u of list) if (!u.pending) for (const id of new Set(u.built.map(b => b.id))) (on.get(id) ?? on.set(id, []).get(id)!).push(u);
  return list.filter(c => !c.pending && on.has(c.id))
    .map(c => ({ c, programs: on.get(c.id)!.length, writers: new Set(on.get(c.id)!.filter(u => u.by !== c.by).map(u => u.by)).size }))
    .sort((a, b) => b.writers - a.writers || b.programs - a.programs || a.c.height - b.c.height || (a.c.id < b.c.id ? -1 : 1));
}
export const stoodWords = (writers: number, programs: number) => `${writers ? `${writers} ${writers === 1 ? "writer" : "writers"}` : "its own writer"}, ${programs} ${programs === 1 ? "program" : "programs"}`;
