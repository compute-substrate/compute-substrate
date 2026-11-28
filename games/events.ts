// Events nobody can schedule: every hour on the network (HOUR blocks) starts with a block, and that
// block's fingerprint decides, once in a while, that something happens for the hour. Nobody, us
// included, can know which hour until its first block exists; anyone can check it afterwards.
//   shoal   at Stillwater, a shoal comes in: rare fish bite ten times as often, for the hour
//   sleep   in Lamplight, the deep sleeps: monsters don't stir until you're right next to them,
//           for every descent drawn in that hour
export const HOUR = 30;
export type WorldEvent = "shoal" | "sleep" | null;
export const hourStart = (h: number) => h - (h % HOUR);
export const EVENT_CHANCE = 1 / 12; // so each kind comes about once a day

const cache = new Map<string, Promise<WorldEvent>>();
export function eventOf(blockHash: string): Promise<WorldEvent> {
  const key = blockHash.toLowerCase().replace(/^0x/, "");
  let e = cache.get(key);
  if (!e) {
    e = crypto.subtle.digest("SHA-256", new TextEncoder().encode(`event|${key}`)).then(buf => {
      const b = new Uint8Array(buf), u = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
      return u / 4294967296 < EVENT_CHANCE ? (b[4] % 2 ? "sleep" : "shoal") : null;
    });
    cache.set(key, e);
  }
  return e;
}
