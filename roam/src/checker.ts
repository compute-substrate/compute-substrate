// Playing someone's save again takes a moment (a few hundredths of a second each). Other travellers'
// saves are played here, off to one side, so the game itself never waits on them.
import * as S from "./sim";
self.onmessage = (e: MessageEvent) => {
  const { id, you, seed, evs } = e.data as { id: number; you: S.Player; seed: string; evs: S.Ev[] }, s = S.replay(you, seed, evs);
  (self as any).postMessage({ id, you: s.you, tick: s.tick });
};
