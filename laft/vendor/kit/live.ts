// Live: what people say to each other while they're there at the same moment, and nobody needs kept.
// A record on the network is for good, costs a little, and takes a block to land. This is for the
// rest: where someone stands right now, that they're typing, a move shown at once while its record
// settles. Doors pass it along for a few seconds and forget it (live/, csd-live); nothing is written.
//
//   const doors = await liveDoors(net);                         // the doors that have a live channel
//   const here = live("guestbook.here", { doors, key });        // key: the one you write records with
//   here.listen(said => { for (const s of said) show(s.from, s.text); });
//   await here.say("typing");
//
// Every message is signed by the same key that writes records, so `from` is the same address a
// record's author has, and each one is checked here, in the page: a door can lose what's said, but it
// can't put words in anyone's mouth. What a door doesn't judge is whether that address is anyone worth
// listening to. That's the app's to decide, from what the network says about it: a guestbook might
// only show people who've signed it, a game only those who've played.
//
// It's said to every door given and heard from every one of them, so two people needn't be using the
// same door to meet, and one door going away loses nothing.

import { secp256k1 } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha2";
import { CHAIN_ID_HASH, bytesToHex, concat, hash160, hexToBytes, sha256d, utf8, type Bytes, type CsdKey, type Hex } from "./core";

export const LIVE_TEXT_MAX = 256; // bytes of what's said at once
const u64 = (n: number) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return b; };
const withLen = (b: Bytes) => concat(u64(b.length), b);
const tagged = (tag: string, msg: Bytes) => { const t = sha256(utf8(tag)); return sha256(concat(t, t, msg)); };
const plain = (b: Bytes) => bytesToHex(b).slice(2);

// What a message's signature signs: the topic, when, and what was said (live/src/main.rs has the same,
// and its tests check the two against each other). Tagged, so it can never be a transaction's.
export const saidDigest = (topic: string, at: number, text: string): Bytes =>
  sha256d(tagged("CSD_LIVE_V1", concat(withLen(utf8(topic)), u64(at), withLen(utf8(text)), CHAIN_ID_HASH)));
// What a grant's signature signs: under this one topic, this key may speak for me, until then (seconds)
export const grantDigest = (topic: string, speaker33: Bytes, until: number): Bytes =>
  sha256d(tagged("CSD_LIVE_GRANT_V1", concat(withLen(utf8(topic)), speaker33, u64(until), CHAIN_ID_HASH)));

// A key held somewhere a page can't reach (a wallet) letting a key made for the visit speak for it
export type Grant = { pub: string; until: number; sig: string };
// A message as it travels: with what's needed to check it
export type Wire = { at: number; text: string; pub: string; sig: string; grant?: Grant; seq?: number; from?: string };
// A message as an app gets it: who (the address a record of theirs would carry), when (milliseconds,
// by the doors' clocks), and what
export type Said = { from: Hex; at: number; text: string };

export function signSaid(key: CsdKey, topic: string, at: number, text: string, grant?: Grant): Wire {
  return { at, text, pub: plain(key.pub33), sig: plain(secp256k1.sign(saidDigest(topic, at, text), key.priv, { lowS: true }).toCompactRawBytes()), ...(grant ? { grant } : {}) };
}
export function signGrant(owner: CsdKey, topic: string, speaker33: Bytes, until: number): Grant {
  return { pub: plain(owner.pub33), until, sig: plain(secp256k1.sign(grantDigest(topic, speaker33, until), owner.priv, { lowS: true }).toCompactRawBytes()) };
}
// Whose words these are, if the signatures hold: the address of the key that signed them, or of the
// key that granted that one the right to (and hadn't stopped granting it when they were said). Null if not.
export function whoSaid(topic: string, m: Wire): Hex | null {
  try {
    const pub33 = hexToBytes(m.pub), sig = hexToBytes(m.sig);
    if (pub33.length !== 33 || sig.length !== 64 || typeof m.text !== "string" || !Number.isSafeInteger(m.at) || m.at < 0) return null;
    if (!secp256k1.verify(sig, saidDigest(topic, m.at, m.text), pub33, { lowS: true })) return null;
    if (!m.grant) return bytesToHex(hash160(pub33));
    const gp = hexToBytes(m.grant.pub), gs = hexToBytes(m.grant.sig);
    if (gp.length !== 33 || gs.length !== 64 || !Number.isSafeInteger(m.grant.until) || m.grant.until * 1000 <= m.at) return null;
    if (!secp256k1.verify(gs, grantDigest(topic, pub33, m.grant.until), gp, { lowS: true })) return null;
    return bytesToHex(hash160(gp));
  } catch { return null; }
}

// The doors that have a live channel: the node you're reading from, any you name (`also`), and those
// announced on the network (records under csd.doors), each asked. At most `most` of them (3): what's
// said goes to every one, so more would only be more to send.
export async function liveDoors(net: { node: string; api: { proposalsIn: (d: string, limit?: number) => Promise<{ uri?: string; height: number | bigint }[]> } }, o: { most?: number; also?: string[]; fetch?: typeof fetch } = {}): Promise<string[]> {
  const f = o.fetch ?? ((...a: Parameters<typeof fetch>) => fetch(...a)), tidy = (u: string) => u.trim().replace(/\/+$/, "");
  let announced: string[] = [];
  try {
    announced = [...(await net.api.proposalsIn("csd.doors", 200))].sort((a, b) => Number(a.height) - Number(b.height)).map(p => tidy(p.uri ?? "")).filter(u => /^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(u));
  } catch { /* the node's not answering: go by the rest */ }
  const all = [...new Set([tidy(net.node), ...(o.also ?? []).map(tidy), ...announced])].slice(0, 12);
  const found = await Promise.all(all.map(async u => {
    try { const r = await f(`${u}/live`, { signal: AbortSignal.timeout(5000) }); const j = r.ok ? await r.json() : null; return j?.live === 1 ? u : null; } catch { return null; }
  }));
  return found.filter((u): u is string => !!u).slice(0, o.most ?? 3);
}

export type Live = {
  // Say something under the topic (up to LIVE_TEXT_MAX bytes, no control characters). Resolves to how
  // many doors took it: 0 means nobody will have heard. Never throws for a door's sake.
  say: (text: string) => Promise<number>;
  // Hear what's said from now on, and whatever the doors still hold from the last few seconds, in
  // the order it comes. Your own words come back too. Returns a way to stop listening.
  listen: (heard: (said: Said[]) => void) => () => void;
  // can this one speak? (it was given a key)
  speaks: boolean;
  close: () => void;
};

// A topic's live channel through these doors. `key`: what you speak with (leave it out to only
// listen). `grant`: when `key` was made for the visit and a key held elsewhere lets it speak for it.
// `check: false`: take the doors' word for who said what (for a stream too fast to check, where it
// doesn't matter much).
export function live(topic: string, o: { doors: string[]; key?: CsdKey; grant?: Grant; check?: boolean; fetch?: typeof fetch }): Live {
  const f = o.fetch ?? ((...a: Parameters<typeof fetch>) => fetch(...a));
  const doors = o.doors.map(u => ({ url: u.replace(/\/+$/, ""), after: undefined as number | undefined, fails: 0, restUntil: 0 }));
  const at = `/live/${encodeURIComponent(topic)}`;
  // (the doors' clocks, against this one: a message has to carry a door's time, and this device's may be minutes out)
  let skew = 0, lastAt = 0, open = true;
  const stops = new Set<AbortController>();
  const nap = (ms: number) => new Promise<void>(r => setTimeout(r, ms));
  const rest = (d: typeof doors[number], ms: number) => { d.restUntil = Date.now() + ms; };

  async function say(text: string): Promise<number> {
    if (!o.key) throw new Error("This channel was opened to listen only: it has no key to speak with.");
    if (!text || utf8(text).length > LIVE_TEXT_MAX) throw new Error(`What's said is 1 to ${LIVE_TEXT_MAX} bytes.`);
    const send = async (again: boolean): Promise<number> => {
      const when = Math.max(Math.round(Date.now() + skew), lastAt + 1); lastAt = when;
      const body = JSON.stringify(signSaid(o.key!, topic, when, text, o.grant));
      let clock = false;
      const took = await Promise.all(doors.filter(d => d.restUntil <= Date.now()).map(async d => {
        try {
          // (sent as plain text, which a browser lets a page post anywhere without asking first)
          const r = await f(d.url + at, { method: "POST", body, signal: AbortSignal.timeout(6000) });
          const j = await r.json().catch(() => null);
          if (typeof j?.now === "number") { if (j.code === "clock") clock = true; skew = j.now - Date.now(); }
          // (409: this door has it already, or something newer of ours, from another of our tabs)
          if (r.ok || r.status === 409) { d.fails = 0; return true; }
          if (r.status === 404 || r.status === 405) rest(d, 10 * 60_000);   // no live channel here
          return false;
        } catch { if (++d.fails >= 3) rest(d, Math.min(120_000, 5000 * d.fails)); return false; }
      }));
      const n = took.filter(Boolean).length;
      // this device's clock was out: said once more, by the door's
      return n === 0 && clock && again ? send(false) : n;
    };
    return send(true);
  }

  function listen(heard: (said: Said[]) => void): () => void {
    let on = true;
    const seen = new Set<string>(), order: string[] = [], own = new Set<AbortController>();
    for (const d of doors) (async () => {
      while (on && open) {
        if (d.restUntil > Date.now()) { await nap(Math.min(5000, d.restUntil - Date.now())); continue; }
        const stop = new AbortController(), began = Date.now(); stops.add(stop); own.add(stop);
        try {
          const r = await f(`${d.url + at}?wait=20${d.after !== undefined ? `&after=${d.after}` : ""}`, { signal: stop.signal });
          if (r.status === 404) { rest(d, 10 * 60_000); continue; }
          if (!r.ok) throw new Error(String(r.status));
          const j = await r.json();
          if (typeof j.now === "number") skew = j.now - Date.now();
          if (typeof j.next === "number") d.after = j.next;
          d.fails = 0;
          const fresh: Said[] = [];
          for (const m of (j.msgs ?? []) as Wire[]) {
            const from = o.check === false ? (/^0x[0-9a-f]{40}$/i.test(String(m.from)) ? String(m.from).toLowerCase() as Hex : null) : whoSaid(topic, m);
            if (!from) continue;
            // (heard from one door, it isn't heard again from another)
            const k = `${from}|${m.at}`; if (seen.has(k)) continue;
            seen.add(k); order.push(k); fresh.push({ from: from.toLowerCase() as Hex, at: m.at, text: m.text });
          }
          while (order.length > 8000) seen.delete(order.shift()!);
          if (fresh.length && on && open) heard(fresh);
          // (a door is asked to hold on until there's something to say. One that answers at once with
          // nothing isn't asked again straight away; and a busy topic is taken in a few gulps a second)
          const took = Date.now() - began; await nap(fresh.length ? Math.max(0, 80 - took) : Math.max(0, 500 - took));
        } catch {
          if (!on || !open) break;
          await nap(Math.min(60_000, 1500 * 2 ** Math.min(++d.fails, 5)));
        } finally { stops.delete(stop); own.delete(stop); }
      }
    })();
    return () => { on = false; for (const s of own) s.abort(); };
  }

  return { say, listen, speaks: !!o.key, close: () => { open = false; for (const s of stops) s.abort(); } };
}
