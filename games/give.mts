// Leave free starts for Fathom's newcomers: invites under fathom.welcome, which the games take from
// first (then the shared csd.welcome). Run it yourself, with the key the CSD is on:
//
//   npx tsx games/give.mts --count 20 --each 5
//
// It asks for the key (paste it; it isn't shown or kept). Ten invites go in one record; for more, it
// waits for each record to settle (a few minutes) before the next. Each invite costs `each` plus a
// tiny fee to move it on, and each record of ten costs one record's fee.
import { connect, makeInvites, keyFromPrivate, hexToBytes, INVITES_MAX, PUBLIC_NODE } from "../kit/src/index";
import { createInterface } from "node:readline";

const arg = (k: string, d: string) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const count = Math.floor(+arg("count", "10")), each = +arg("each", "5"), topic = arg("topic", "fathom.welcome"), node = arg("node", PUBLIC_NODE);
if (!(count >= 1 && each > 0)) { console.log("Usage: npx tsx games/give.mts --count 20 --each 5"); process.exit(1); }

const ask = (q: string) => new Promise<string>(res => {
  const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
  (rl as any)._writeToOutput = (s: string) => { if (s.startsWith(q)) process.stdout.write(q); };
  rl.question(q, a => { rl.close(); process.stdout.write("\n"); res(a.trim()); });
});
const key = (process.env.CSD_KEY ?? await ask("Key (hidden): ")).match(/0x[0-9a-fA-F]{64}|\b[0-9a-fA-F]{64}\b/)?.[0];
if (!key) { console.log("That isn't a key."); process.exit(1); }
const hex = (key.startsWith("0x") ? key : `0x${key}`) as `0x${string}`;
const addr = keyFromPrivate(hexToBytes(hex)).addr20;
const net = connect({ node });
const csd = async () => {
  try { return Number((await net.api.utxos(addr)).reduce((s: bigint, u: any) => s + BigInt(u.value), 0n)) / 1e8; }
  catch { console.log(`Couldn't reach ${node}. Try again, or pass --node <address>.`); process.exit(1); }
};

console.log(`${count} free starts of ${each} CSD under ${topic}, from ${addr}. About ${(count * each + Math.ceil(count / INVITES_MAX) * 0.25).toFixed(2)} CSD in all; it has ${await csd()}.`);
if ((await ask("Go ahead? (yes) ")).toLowerCase() !== "yes") process.exit(0);

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));
for (let left = count; left > 0;) {
  const n = Math.min(INVITES_MAX, left);
  try {
    await makeInvites(net as any, hex, { topic, count: n, each });
    left -= n;
    console.log(`Left ${n}. ${left ? `${left} to go; waiting for that to settle.` : "Done. They're open from the next block, in a couple of minutes."}`);
    if (left) await sleep(150_000);
  } catch (e: any) {
    const m = String(e?.message ?? e);
    if (/already spent|in mempool|conflict|missing utxo|prevout/i.test(m)) { console.log("Still settling; trying again in a minute."); await sleep(60_000); continue; }
    console.log(`Stopped: ${m}`); process.exit(1);
  }
}
