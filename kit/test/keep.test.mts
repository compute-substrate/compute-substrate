// Keeping a site: a record under csd.keep naming it, a year for the record and a year for every
// 0.25 CSD it burns; a site's time stacks, and restarts once it has run out
import { connect, keySigner, newKey, keptSites, keptYears, keepCost, keepRecord, BURN, YEAR_BLOCKS, PER_YEAR, MAX_YEARS, serializeTx, deserializeTx, bytesToHex, type Hex, type Rules } from "../src/index";

let failures = 0;
const ok = (c: unknown, what: string) => { console.log(`${c ? "ok  " : "FAIL"} ${what}`); if (!c) failures++; };
const site = "bafybeih4sszbxx3lao542tqhzwa37uk2clof5vxddvtbpqqp5nyaidsh24";
let submitted: any[] = [];
const events: { height: number; tx_raw: string }[] = [];
let tip = 150_000;
const fakeFetch = (async (u: string, init?: any) => {
  const url = new URL(String(u));
  const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
  if (url.pathname === "/tip") return json({ height: tip });
  if (url.pathname.startsWith("/utxos/")) return json({ utxos: [{ txid: "0x" + "11".repeat(32), vout: 0, value: "1000000000" }] });
  if (url.pathname === "/tx/submit") { submitted.push(JSON.parse(init.body).tx); return json({ ok: true, txid: "0x" + "cc".repeat(32) }); }
  if (url.pathname.startsWith("/events/csd.keep/")) { const from = Number(url.pathname.split("/")[3]); return json({ ok: true, to: tip, tip_height: tip, events: events.filter(e => e.height >= from) }); }
  return json({ ok: false }, 404);
}) as unknown as typeof fetch;

const net = connect({ node: "http://stand-in", fetch: fakeFetch });
const me = keySigner(net, newKey());
await net.keep(me, site, 5);
const tx = submitted[0];
ok(tx.app.Propose.domain === "csd.keep" && tx.app.Propose.uri === `ipfs://${site}`, "a keep record names the site");
const burned = tx.outputs.filter((o: any) => o.script_pubkey.every((b: number) => b === 0)).reduce((s: number, o: any) => s + Number(o.value), 0);
ok(burned === 4 * Number(PER_YEAR), "five years: the record's fee, and four burned");
ok(keepCost(5) === 1.25, "five years cost 1.25 CSD");

// the records, as a node lists them
const rec = (years: number, height: number) => {
  const t = deserializeTx(serializeTx({ version: 1, inputs: [{ txid: ("0x" + "11".repeat(32)) as Hex, vout: 0, scriptSig: new Uint8Array() }],
    outputs: [{ value: BigInt(years - 1) * PER_YEAR, addr20: BURN }, { value: 1n, addr20: ("0x" + "22".repeat(20)) as Hex }], locktime: 0,
    app: { kind: "propose", domain: "csd.keep", payloadHash: new Uint8Array(32), uri: `ipfs://${site}`, expiresEpoch: 1n } }, false));
  events.push({ height, tx_raw: bytesToHex(serializeTx(t, false)) });
};
rec(1, 148_000); rec(3, 148_010);
const k = await keptSites(net.api as any);
ok(k.until.get(site) === 148_000 + 4 * YEAR_BLOCKS, "a site's years stack");

// ── from the height the network's rules change ──────────────────────────────
// A record's fee is then what a node asks, 0.001 by default, and can no longer stand for a year:
// a keep record keeps a site a year for every 0.25 it burns, and nothing for its fee. Records
// from before that height count as they always have.
const H = 200_000;
ok(keptYears(0n, H - 1, H) === 1 && keptYears(2n * PER_YEAR, H - 1, H) === 3, "below the height: a year for the record and one for every 0.25 burned");
ok(keptYears(0n, H, H) === 0 && keptYears(PER_YEAR - 1n, H, H) === 0 && keptYears(PER_YEAR, H, H) === 1 && keptYears(3n * PER_YEAR, H + 5, H) === 3, "from the height: a year for every 0.25 burned, and none for less");
ok(keptYears(0n, 900_000, null) === 1 && keptYears(5000n * PER_YEAR, H, H) === MAX_YEARS, "with no height set nothing changes, and a record keeps at most 1000 years either way");

const asked: Rules = { newRules: true, minFeeTx: 100_000n, minFeePerByte: 10n, minOutput: 10_000n };
const before = keepRecord(site, 3, H - 10), after = keepRecord(site, 3, H + 10, asked);
ok(before.fee === PER_YEAR && before.burn === 2n * PER_YEAR && after.fee === 0n && after.burn === 3n * PER_YEAR, "three years: today the fee and two burned, from the height all three burned and the least in fee");
ok(keepCost(3) === 0.75 && keepCost(3, asked) === 0.751, "which costs 0.75 today and 0.751 from the height: a year is still 0.25");

// a node that carries the height: the same records below it, and from it only what is burned
{
  const evs: { height: number; tx_raw: string }[] = [];
  const burnt = (burn: bigint, height: number) => {
    const t = { version: 1, inputs: [{ txid: ("0x" + "11".repeat(32)) as Hex, vout: 0, scriptSig: new Uint8Array() }],
      outputs: [...(burn ? [{ value: burn, addr20: BURN }] : []), { value: 20_000n, addr20: ("0x" + "22".repeat(20)) as Hex }], locktime: 0,
      app: { kind: "propose" as const, domain: "csd.keep", payloadHash: new Uint8Array(32), uri: `ipfs://${site}`, expiresEpoch: 1n } };
    evs.push({ height, tx_raw: bytesToHex(serializeTx(t, false)) });
  };
  burnt(0n, H - 100);                 // the old way: a year for its fee
  burnt(0n, H + 1);                   // the old way after the height: nothing
  burnt(2n * PER_YEAR, H + 2);        // two years
  const api = { rules: async () => ({ switchOnHeight: H }), tip: async () => ({ height: H + 50 }), events: async (_d: string, from: number) => ({ to: H + 50, tip: H + 50, events: evs.filter(e => e.height >= from) }) };
  const kept = await keptSites(api as any);
  ok(kept.until.get(site) === H - 100 + 3 * YEAR_BLOCKS, "a year from before the height, nothing for the record that burned nothing after it, and two years for the one that burned 0.5");
  const unset = await keptSites({ ...api, rules: async () => null } as any);
  ok(unset.until.get(site) === H - 100 + 5 * YEAR_BLOCKS, "read through a node that carries no height, the same records count the old way");
}

// through a node under the new rules, keeping asks for every year to be burned
{
  submitted = [];
  const ruled = (async (u: string, init?: any) => new URL(String(u)).pathname === "/rules"
    ? new Response(JSON.stringify({ ok: true, next_height: H + 1, new_rules: true, switch_on_height: H, min_fee: { per_tx: 10_000, per_byte: 1 }, node_min_fee: { per_tx: 100_000, per_byte: 10 }, min_output: 10_000 }))
    : fakeFetch(u, init)) as unknown as typeof fetch;
  const net2 = connect({ node: "http://stand-in", fetch: ruled });
  await net2.keep(keySigner(net2, newKey()), site, 2);
  const t2 = submitted[0], out = (zero: boolean) => t2.outputs.filter((o: any) => o.script_pubkey.every((b: number) => b === 0) === zero).reduce((s: number, o: any) => s + Number(o.value), 0);
  ok(out(true) === 2 * Number(PER_YEAR) && 1_000_000_000 - out(true) - out(false) === 100_000, "two years through such a node: 0.5 burned, and 0.001 in fee");
}
console.log(failures ? `\n${failures} failed` : "\nall passed"); process.exit(failures ? 1 : 0);
