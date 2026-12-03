// The stand-in build (node build.mjs --standin) swaps this file for standin.on.ts: a few pretend
// people and what they've pretend-written, for showing 512 where there is no network. Here, in the
// real build, there's nothing: none of that ships.
type Row = { id: string; topic: string; text: string; by: string; height: number; time: number; pending: boolean };
export const pretend: { rows: (block: number) => Row[] } | null = null;
