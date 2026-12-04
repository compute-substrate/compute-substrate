// Doorway's key: what a site may ask it to sign, and the proof the CSD/USDC market checks
import { wallet } from "../src/main";
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { hexToBytes, bytesToHex, concat, utf8, keyFromPrivate, buildAppTx, serializeTx, txid } from "../../../kit/src/core";
import { resolve } from "@inversealtruism/cairnx-core";
import { signSaid, whoSaid, grantDigest } from "../../../kit/src/live";

let failures = 0;
const ok = (c: unknown, what: string) => { console.log(`${c ? "ok  " : "FAIL"} ${what}`); if (!c) failures++; };
const refused = (body: any) => { try { wallet.readAsk(body); return false; } catch { return true; } };
const rec = { kind: "propose", domain: "guestbook.example", uri: "hi", payloadHash: "0x" + "11".repeat(32), expiresEpoch: "10004900" };

ok(wallet.readAsk({ app: rec, fee: "25000000" }).fee === 25_000_000n, "a record at its fee is read");
ok(refused({ app: rec, fee: "1000" }), "below the network's fee: refused");
ok(refused({ app: rec, fee: "100000001" }), "over 1 CSD: refused");
ok(refused({ app: { kind: "send", to: "0x00" }, fee: "25000000" }), "anything but a record or an attestation: refused (no sending CSD away)");
ok(refused({ app: { ...rec, uri: "x".repeat(513) }, fee: "25000000" }), "a record over 512 bytes: refused");
ok(wallet.readAsk({ app: { kind: "attest", proposalId: "0x" + "ab".repeat(32), score: 1 }, fee: "5000000" }).app.kind === "attest", "an attestation is read");

ok(refused({ app: { ...rec, domain: "cairnx:v1", uri: '{"v":1,"t":"nxfer","name":"alice","to":"0x' + "22".repeat(20) + '"}' }, fee: "25000000" }), "a site's Cairn record (it could give a name away): refused");

// pointing a name Doorway's key holds at a site keeps the rest of its profile
{
  const cid = "bafybeih4sszbxx3lao542tqhzwa37uk2clof5vxddvtbpqqp5nyaidsh24";
  const a = wallet.pointAsk("alice", { contenthash: "ipfs://bafybeihokgavuhapm534e7pknl3uqnfchemmvmk4fyshzdtlcb243zse4a", url: "https://example.com" }, cid, 147_600);
  const r = a.app.kind === "propose" ? JSON.parse(a.app.uri) : null;
  ok(a.app.kind === "propose" && a.app.domain === "cairnx:v1" && r?.t === "nprofile" && r?.name === "alice", "a name's site is set by its nprofile record");
  ok(r?.p?.contenthash === `ipfs://${cid}` && r?.p?.url === "https://example.com", "with the new site, and its link kept");
  ok(a.fee === 25_000_000n && a.burn === 0n, "for 0.25 CSD, nothing burned");
}

const keep = { kind: "propose", domain: "csd.keep", uri: "ipfs://bafybeih4sszbxx3lao542tqhzwa37uk2clof5vxddvtbpqqp5nyaidsh24", payloadHash: "0x" + "11".repeat(32), expiresEpoch: "1" };
ok(wallet.readAsk({ app: keep, fee: "25000000", burn: "250000000" }).burn === 250_000_000n, "keeping a site may burn whole years");
ok(refused({ app: rec, fee: "25000000", burn: "25000000" }), "nothing else may burn");
ok(refused({ app: keep, fee: "25000000", burn: "1000" }), "only whole years");
ok(refused({ app: keep, fee: "25000000", burn: String(1000n * 25_000_000n) }), "at most 1000 years");
const { key, address } = wallet.newKey();
ok(wallet.addressOf(key) === address, "a key's address");
{
  // the backup: the key and the secret together; one from before is the key alone
  const w = wallet.newKey(), b = wallet.backupOf(w);
  ok(/^0x[0-9a-f]{64}$/.test(w.secret) && w.secret !== w.key && wallet.newKey().secret !== w.secret, "a new key comes with a secret of its own, random each time");
  ok(/^[0-9a-f]{128}$/.test(b), "a backup is 128 hex characters");
  const r = wallet.readBackup(b);
  ok(r.key === w.key && r.address === w.address && r.secret === w.secret, "and gives back the key, its address and the secret");
  ok(wallet.readBackup(`  0x${b.slice(0, 70)}\n${b.slice(70).toUpperCase()} `).secret === w.secret, "however it was pasted");
  const before = wallet.readBackup(w.key);
  ok(before.key === w.key && before.address === w.address && before.secret === null, "a backup from before there was a secret restores the key, and says it holds no secret");
  ok(wallet.backupOf({ key: w.key }) === w.key.slice(2) && wallet.addressOf(b) === w.address, "a key with no secret backs up as it always did");
  const bad = (t: string) => { try { wallet.readBackup(t); return false; } catch { return true; } };
  ok(bad("") && bad(b.slice(1)) && bad(b + "00") && bad(b.replace(/.$/, "g")) && bad(w.key.slice(0, 40)), "anything else isn't a backup");
}
const authHash = "0x" + "22".repeat(32);
const p = wallet.prove(key as any, authHash);
const digest = keccak_256(concat(utf8("AON CSD/USDC: I control this CSD address for trade "), hexToBytes(authHash as any)));
const sig = hexToBytes(p.sig as any);
const pub = secp256k1.Signature.fromCompact(sig.slice(0, 64)).addRecoveryBit(sig[64] - 27).recoverPublicKey(digest).toRawBytes(false).slice(1);
ok(Buffer.from(pub).toString("hex") === p.pubKey.slice(2), "the market's ownership proof recovers to the key");
ok(keyFromPrivate(hexToBytes(key as any)).addr20 === address, "and it's this address's key");
// a site asking to speak as Doorway's key on a live channel: a key made for the visit is let speak for it
{
  const visit = keyFromPrivate(hexToBytes(wallet.newKey().key as any)), speaker = bytesToHex(visit.pub33).slice(2), now = 1_764_450_000_000;
  const g = wallet.liveGrant(key as any, "roam.here", speaker, now);
  const m = signSaid(visit, "roam.here", now + 5000, "hello", g);
  ok(whoSaid("roam.here", m) === address.toLowerCase(), "what a visit's key says with Doorway's grant is from Doorway's address, as doors and listeners check it");
  ok(g.until === now / 1000 + wallet.LIVE_HOURS * 3600 && whoSaid("roam.here", signSaid(visit, "roam.here", g.until * 1000 + 1, "late", g)) === null, "for a day, and no longer");
  ok(whoSaid("another.topic", signSaid(visit, "another.topic", now + 5000, "hello", g)) === null && whoSaid("roam.here", signSaid(keyFromPrivate(hexToBytes(wallet.newKey().key as any)), "roam.here", now + 5000, "hello", g)) === null,
    "under the one topic, for the one key, and no other");
  const no = (topic: any, pub: any) => { try { wallet.liveGrant(key as any, topic, pub, now); return false; } catch { return true; } };
  ok(no("", speaker) && no("a topic", speaker) && no("x".repeat(65), speaker) && no(7, speaker) && no("roam.here", "02" + "zz".repeat(32)) && no("roam.here", speaker.slice(2)) && no("roam.here", "04" + speaker.slice(2)) && no("roam.here", "02" + "ff".repeat(32)) && no("roam.here", null),
    "a topic that isn't one, or a key that isn't one: refused");
  // (what's signed can't be mistaken for a transaction's hash to sign, or the market's proof: it's tagged its own way)
  const tx = buildAppTx([{ txid: ("0x" + "11".repeat(32)) as any, vout: 0, value: 100_000_000n }], keyFromPrivate(hexToBytes(key as any)), { kind: "propose", domain: "guestbook.example", payloadHash: hexToBytes(("0x" + "11".repeat(32)) as any), uri: "hi", expiresEpoch: 10_004_900n } as any, 25_000_000n);
  ok(bytesToHex(grantDigest("roam.here", visit.pub33, g.until)) !== txid(tx) && !bytesToHex(serializeTx(tx)).includes(g.sig), "and a grant is nothing a transaction could use");
}
// getting a name with Doorway's key: commit, reveal, finalize, replayed by cairnx-core's own resolver
{
  const me = address.toLowerCase(), other = "0x" + "33".repeat(20);
  const ev = (a: any, height: number, pos: number, who = me) => ({ kind: "propose", id: "0x" + (height * 10 + pos).toString(16).padStart(64, "0"), proposer: who,
    uri: a.app.uri, payloadHash: bytesToHex(a.app.payloadHash), expiresEpoch: Number(a.app.expiresEpoch), height, pos,
    paidTo: a.pay ? { [a.pay.to.toLowerCase()]: String(a.pay.value) } : {} });
  const H = 148_400, salt = wallet.newSalt(), name = "doorwaytest";
  const c = wallet.commitAsk(name, salt, me as any, H), r = wallet.revealAsk(name, salt, H + 1);
  ok(!c.app.uri.includes(name), "the commit doesn't show the name");
  let st = resolve([ev(c, H, 1), ev(r, H + 1, 1)] as any, H + 2).names[name];
  ok(st?.pending && st.owner === me, "after the reveal it's a pending reservation, ours");
  let refusedEarly = false; try { wallet.finalizeAsk(name, salt, st, me as any, H, H + 5); } catch { refusedEarly = true; }
  ok(refusedEarly, "a finalize is refused before the contest is frozen");
  const T = H + wallet.FINALIZE_FROM;
  const f = wallet.finalizeAsk(name, salt, st, me as any, H, T);
  ok(f.pay && f.pay.value === 300_000_000n, "the finalize pays the year's fee (3 CSD for this name)");
  st = resolve([ev(c, H, 1), ev(r, H + 1, 1), ev(f, T + 1, 1)] as any, T + 2).names[name];
  ok(st && !st.pending && st.owner === me && typeof st.paidThroughEpoch === "number", "and the name is ours for a year");
  // an earlier rival commit wins the contest: then the finalize is refused, and no fee is sent
  const rs = wallet.newSalt();
  const rc = wallet.commitAsk(name, rs, other as any, H - 1), rr = wallet.revealAsk(name, rs, H + 2);
  st = resolve([ev(rc, H - 1, 1, other), ev(c, H, 1), ev(r, H + 1, 1), ev(rr, H + 2, 1, other)] as any, T).names[name];
  let refusedLost = false; try { wallet.finalizeAsk(name, salt, st, me as any, H, T); } catch { refusedLost = true; }
  ok(refusedLost && st.owner === other, "outbid by an earlier commit: no finalize, so no fee lost");
  const n = wallet.renewAsk(name, T + 100);
  ok(n.pay && n.pay.value === 300_000_000n && JSON.parse(n.app.kind === "propose" ? n.app.uri : "{}").t === "nrenew", "another year is a renewal with the fee");
}
// step 3 reads the reservation straight from a node's records (real signed transactions, as a
// node serves them), so it sees step 2 even when the name server doesn't list the name yet
{
  const { key: k2, address: me2 } = wallet.newKey();
  const ck = keyFromPrivate(hexToBytes(k2 as any));
  const coin = (i: number) => [{ txid: ("0x" + String(i).padStart(64, "0")) as any, vout: 0, value: 100_000_000n }];
  const H = 148_500, salt = wallet.newSalt(), name = "doorwaytest2";
  const txs = [
    { h: H, a: wallet.commitAsk(name, salt, me2 as any, H) },
    { h: H + 1, a: wallet.revealAsk(name, salt, H + 1) },
  ].map(({ h, a }, i) => { const tx = buildAppTx(coin(i + 1), ck, a.app, a.fee); return { txid: txid(tx), height: h, pos: 1, tx_raw: bytesToHex(serializeTx(tx)) }; });
  (globalThis as any).fetch = async () => new Response(JSON.stringify({ ok: true, events: txs }));
  const st = await wallet.reservation("http://node.test", name, H, H + wallet.FINALIZE_FROM);
  ok(st?.pending && st.owner.toLowerCase() === me2.toLowerCase(), "the node's own records show the reservation as ours");
  let ok3 = true; try { wallet.finalizeAsk(name, salt, st, me2 as any, H, H + wallet.FINALIZE_FROM); } catch { ok3 = false; }
  ok(ok3, "so step 3 goes ahead");
}

// a newcomer's single coin, spent by one post: until the next block the node lists the coin as
// being spent and doesn't list the change yet; what's left counts the change on its way
{
  const coin = { txid: "aa".repeat(32), vout: 0, value: "100000000" };
  const changeTx = "bb".repeat(32);
  let block = false;
  (globalThis as any).fetch = async (url: string) => {
    const avail = /available=true/.test(String(url));
    const utxos = block ? [{ txid: changeTx, vout: 1, value: "75000000" }] : avail ? [] : [coin];
    return new Response(JSON.stringify({ ok: true, utxos }));
  };
  const sent = [{ txid: changeTx, inputs: [`${coin.txid}:0`], change: 0.75, at: Date.now() }];
  const a = await wallet.spendable("http://n", "0x" + "11".repeat(20) as any, sent);
  ok(a.now === 0 && a.soon === 0.75 && a.waiting.length === 1, "after one post, what's left counts the change on its way (0.75, not 0)");
  block = true;
  const b = await wallet.spendable("http://n", "0x" + "11".repeat(20) as any, sent);
  ok(b.now === 0.75 && b.soon === 0.75 && b.waiting.length === 0, "once it's in a block, the change counts once, as spendable");
  const c = await wallet.spendable("http://n", "0x" + "11".repeat(20) as any, [{ ...sent[0], at: Date.now() - 2 * 3600_000 }]);
  ok(c.waiting.length === 0, "a write that never landed stops counting after an hour");
}
console.log(failures ? `\n${failures} failed` : "\nall passed"); process.exit(failures ? 1 : 0);
