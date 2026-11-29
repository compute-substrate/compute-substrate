// Playing someone's save again takes a moment (a few hundredths of a second each). Other travellers'
// saves are played here, off to one side, so the game itself never waits on them.
import * as S from "./sim";
self.onmessage = (e: MessageEvent) => {
  const { id, you, seed, evs, winter } = e.data as { id: number; you: S.Player; seed: string; evs: S.Ev[]; winter: number }, s = S.replay(you, seed, evs, undefined, winter);
  (self as any).postMessage({ id, you: s.you, tick: s.tick });
};
