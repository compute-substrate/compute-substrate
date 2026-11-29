// Live: what's said and not kept. Signed by the key that writes records, checked by whoever hears it,
// passed along by doors that hold it a few seconds (live/, csd-live). The first half needs nothing; the
// second runs two real doors' live channels on this machine, if csd-live has been built (cd live &&
// cargo build --release), and is left out if it hasn't.
import { existsSync } from "node:fs";
import { spawn, type ChildProcess } from "node:child_process";
import { live, liveDoors, signSaid, signGrant, whoSaid, saidDigest, keyFromPrivate, hexToBytes, bytesToHex, newKey, LIVE_TEXT_MAX, type Said } from "../src/index";

let failures = 0;
const ok = (c: unknown, what: string) => { console.log(`${c ? "ok  " : "FAIL"} ${what}`); if (!c) failures++; };
const nap = (ms: number) => new Promise(r => setTimeout(r, ms));
const until = async (f: () => boolean, ms = 4000) => { for (const t0 = Date.now(); Date.now() - t0 < ms;) { if (f()) return true; await nap(25); } return f(); };

// ── signing and checking ──
const me = keyFromPrivate(hexToBytes(newKey())), other = keyFromPrivate(hexToBytes(newKey())), T = 1_764_450_000_000;
const m = signSaid(me, "guestbook.here", T, "typing");
ok(whoSaid("guestbook.here", m) === me.addr20, "what's said is from the address its key would write records as");
ok(whoSaid("another.topic", m) === null && whoSaid("guestbook.here", { ...m, text: "typing!" }) === null && whoSaid("guestbook.here", { ...m, at: T + 1 }) === null && whoSaid("guestbook.here", { ...m, pub: bytesToHex(other.pub33).slice(2) }) === null,
  "moved to another topic, changed, re-dated, or given another's key, it's nobody's");
ok(whoSaid("guestbook.here", { ...m, sig: "00".repeat(64) }) === null && whoSaid("guestbook.here", { ...m, sig: "zz" } as any) === null && whoSaid("guestbook.here", {} as any) === null, "and nonsense is nobody's, without a fuss");
ok(bytesToHex(saidDigest("roam.here", T, "f1,1.5,-2.25,0.5,w")) === "0xff4e887b11115b5c462e6d84515035445712d157077c44475bca13d0e18f7d23", "what's signed is what a door's own tests say it is");
// a key held elsewhere lets one made for the visit speak for it, under one topic, for a while
const visit = keyFromPrivate(hexToBytes(newKey())), grant = signGrant(me, "guestbook.here", visit.pub33, T / 1000 + 3600);
const g = signSaid(visit, "guestbook.here", T, "typing", grant);
ok(whoSaid("guestbook.here", g) === me.addr20 && whoSaid("guestbook.here", signSaid(visit, "guestbook.here", T, "typing")) === visit.addr20, "with a grant, a visit's key speaks for the key that granted it; without, for itself");
ok(whoSaid("guestbook.here", signSaid(visit, "guestbook.here", T + 3_600_001, "late", grant)) === null && whoSaid("another.topic", signSaid(visit, "another.topic", T, "typing", grant)) === null
  && whoSaid("guestbook.here", signSaid(other, "guestbook.here", T, "typing", grant)) === null, "a grant is for its topic, its time, and the key it names, and no other");

// ── through doors ──
const bin = ["../../live/target/release/csd-live", "../../live/target/debug/csd-live"].map(p => new URL(p, import.meta.url).pathname).find(existsSync);
if (!bin) console.log("skip (csd-live isn't built: cd live && cargo build --release)");
else {
  const runs: ChildProcess[] = [];
  const door = async (port: number, ...more: string[]) => { const p = spawn(bin, ["--listen", `127.0.0.1:${port}`, "--cors", ...more], { stdio: "ignore" }); runs.push(p); await until(() => false, 250); return `http://127.0.0.1:${port}`; };
  try {
    const a = await door(18796, "--ttl", "3"), b = await door(18797, "--ttl", "3");
    for (const t0 = Date.now(); Date.now() - t0 < 5000;) { try { if ((await fetch(`${a}/live`)).ok && (await fetch(`${b}/live`)).ok) break; } catch {} await nap(50); }
    // which doors have one: asked, each of them (a door without is left out; so is anything not a door)
    const net = { node: a, api: { proposalsIn: async () => [{ uri: "https://not-a-door.invalid", height: 5 }] } };
    const found = await liveDoors(net, { also: [b, "http://127.0.0.1:18799"] });
    ok(found.join() === [a, b].join(), "the doors with a live channel are found by asking them");

    const mine = live("guestbook.here", { doors: [a, b], key: me }), theirs = live("guestbook.here", { doors: [a, b], key: other }), elsewhere = live("another.topic", { doors: [a], key: other });
    const got: Said[] = [], wrong: Said[] = [];
    const stop = theirs.listen(s => got.push(...s)), stop2 = elsewhere.listen(s => wrong.push(...s));
    await nap(150);
    const t0 = Date.now();
    ok(await mine.say("hello") === 2, "what's said goes to every door");
    ok(await until(() => got.length === 1) && got[0].from === me.addr20 && got[0].text === "hello" && Math.abs(got[0].at - Date.now()) < 5000, "and is heard by someone listening, once, though both doors pass it on");
    ok(Date.now() - t0 < 1500, `within a moment (${Date.now() - t0} ms), not at the next block`);
    await mine.say("one"); await mine.say("two"); await mine.say("three");
    ok(await until(() => got.length === 4) && got.map(s => s.text).join() === "hello,one,two,three" && got.every((s, i) => !i || s.at > got[i - 1].at), "in the order it was said");
    ok(wrong.length === 0, "and only under its own topic");
    // someone who comes a moment later hears what's still held; after its few seconds, it's gone
    const late: Said[] = []; const stop3 = live("guestbook.here", { doors: [b] }).listen(s => late.push(...s));
    ok(await until(() => late.length === 4), "someone arriving a moment later hears what the doors still hold");
    stop3();
    await nap(3400);
    const later: Said[] = []; const stop4 = live("guestbook.here", { doors: [a] }).listen(s => later.push(...s));
    await nap(400); stop4();
    ok(later.length === 0, "and after a few seconds a door has forgotten it");
    // listening only
    let threw = false; try { await live("guestbook.here", { doors: [a] }).say("x"); } catch { threw = true; }
    ok(threw, "a channel opened without a key can't speak");
    let long = false; try { await mine.say("x".repeat(LIVE_TEXT_MAX + 1)); } catch { long = true; }
    ok(long, "nor can anyone say more than a door will take");
    // one door gone: the other still carries it
    runs[0].kill(); await nap(200);
    ok(await mine.say("still here") === 1 && await until(() => got.some(s => s.text === "still here")), "with one door gone, the other still carries what's said");
    // a device whose clock is minutes out is put right by the door's
    const real = Date.now; Date.now = () => real() - 180_000;
    const off = live("guestbook.here", { doors: [b], key: keyFromPrivate(hexToBytes(newKey())) });
    const took = await off.say("my clock is wrong");
    Date.now = real;
    ok(took === 1 && await until(() => got.some(s => s.text === "my clock is wrong")), "a device whose clock is minutes out is put right by the door's, and heard");
    // a door doesn't take what isn't signed for it, and a listener wouldn't believe it if it did
    const forged = { ...signSaid(other, "guestbook.here", Date.now(), "I am someone else"), pub: bytesToHex(me.pub33).slice(2) };
    const r = await fetch(`${b}/live/guestbook.here`, { method: "POST", body: JSON.stringify(forged) });
    ok(r.status === 403 && (await r.json()).code === "signature", "a door turns away words signed by one key and put in another's mouth");
    const lying = (async (u: string, init?: any) => init?.method === "POST" ? fetch(u, init) : new Response(JSON.stringify({ now: Date.now(), next: 1, ttl: 3, msgs: [{ ...forged, from: me.addr20, seq: 1 }, { ...signSaid(other, "guestbook.here", Date.now(), "really me"), from: me.addr20, seq: 2 }] }))) as unknown as typeof fetch;
    const fooled: Said[] = []; const stop5 = live("guestbook.here", { doors: [b], fetch: lying }).listen(s => fooled.push(...s));
    await until(() => fooled.length > 0, 1500); stop5();
    ok(fooled.length >= 1 && fooled.every(s => s.from === other.addr20 && s.text === "really me"), "and a door that lies about who said what isn't believed: each message is checked where it's heard");
    stop(); stop2(); mine.close(); theirs.close(); elsewhere.close();
  } finally { for (const p of runs) p.kill(); }
}
console.log(failures ? `\n${failures} failed` : "\nall passed"); process.exit(failures ? 1 : 0);
