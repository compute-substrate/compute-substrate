// Playing someone's save again takes a moment (a few hundredths of a second each). Other travellers'
// saves are played here, off to one side, so the game itself never waits on them. And when you rest,
// your own inputs are written the denser way here (dense.ts), which means playing the stretch through.
import * as S from "./sim";
import { playAgain } from "./chain";
import { writeChecked } from "./dense";
self.onmessage = (e: MessageEvent) => {
  const d = e.data as { id: number; you: S.Player; seed: string; evs: S.Ev[] | string; winter: number; rules: number; limit?: number; write?: string };
  // (`second`: this copy knows the second way of writing, so a page newer than a copy the browser has kept can tell, and do the job itself)
  if (d.write !== undefined) { (self as any).postMessage({ id: d.id, text: writeChecked(d.you, d.seed, d.winter, d.rules, d.evs as S.Ev[], d.write), second: true, knows: S.RULES }); return; }
  const r = playAgain(d.you, d.seed, d.evs, d.winter, d.rules, d.limit);
  // (`knows`: the newest rules this copy can play, so a page newer than it can tell and do the playing itself)
  (self as any).postMessage({ id: d.id, you: r.you, tick: r.tick, slain: r.slain, evs: r.evs, knows: S.RULES, second: true });
};
