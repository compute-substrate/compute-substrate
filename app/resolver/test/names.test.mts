// What a name opens (src/main.ts, `opened`). Whether a name is held, pending, lapsed or free, who
// holds it and its address are Cairn's own reading of a replay (cairnx-core's nameView); where a
// held name points (its site, its link, else its holder's page) is Doorway's.
import { opened, wallet, heldBy } from "../src/main";
import { resolve, nameClaim, nameSet, nameProfile, nameRegFee, paidToFromOutputs, pickPrimaryName, TREASURY_ADDR, NAME_RE, RESERVED_NAMES } from "@inversealtruism/cairnx-core";

let failures = 0;
const ok = (c: unknown, what: string) => { console.log(`${c ? "ok  " : "FAIL"} ${what}`); if (!c) failures++; };
const A = "0x" + "a1".repeat(20), B = "0x" + "b2".repeat(20), VIA = "http://node.test";
const SITE = "bafybeigqtu3nfqikwhmevdp7unfajbhdx7eikz4nc7k4puvqluaebo3jc4";
let n = 0;
type Built = { uri: string; payloadHash: string };
const ev = (by: string, b: Built, height: number, pay: { addr: string; value: number }[] = []) =>
  ({ kind: "propose" as const, id: "0x" + (++n).toString(16).padStart(64, "0"), proposer: by.toLowerCase(), uri: b.uri, payloadHash: b.payloadHash, expiresEpoch: Math.floor(height / 30) + 100, height, pos: 1, paidTo: paidToFromOutputs(pay) });
const fee = (name: string, h: number) => [{ addr: TREASURY_ADDR, value: Number(nameRegFee(name, h)) }];
// after names had leases, before registration was sealed: a name is claimed in one record, with its fee
const H0 = 40_100;
const events = [
  ev(A, nameClaim({ name: "alice" }), H0, fee("alice", H0)),
  ev(B, nameClaim({ name: "alice" }), H0 + 5, fee("alice", H0 + 5)),
  ev(A, nameSet({ name: "alice", addr: B }), H0 + 10),
  ev(A, nameClaim({ name: "shop" }), H0 + 1, fee("shop", H0 + 1)),
  ev(A, nameProfile({ name: "shop", p: { contenthash: `ipfs://${SITE}` } }), H0 + 20),
  ev(B, nameClaim({ name: "link" }), H0 + 2, fee("link", H0 + 2)),
  ev(B, nameProfile({ name: "link", p: { url: "https://example.org/x" } }), H0 + 21),
  ev(B, nameClaim({ name: "plain" }), H0 + 3, fee("plain", H0 + 3)),
];
const now = resolve(events as any, H0 + 100).names as Record<string, any>;

const alice = opened("alice", now, VIA);
ok(alice.owner === A && alice.page === B && alice.open === `http://localhost:8790/?node=${encodeURIComponent(VIA)}#/p/${B}`, "a held name with an address set opens that address's page; the first claim holds it");
const plain = opened("plain", now, VIA);
ok(plain.owner === B && plain.page === B && !plain.why, "one with no address set opens its holder's page");
const shop = opened("shop", now, VIA);
ok(shop.open === `ipfs://${SITE}` && shop.owner === A && typeof shop.until === "number", "one that points to a site opens the site, and says how long it's held for");
ok(opened("link", now, VIA).open === "https://example.org/x", "one that points to a link opens the link");

const free = opened("nobody", now, VIA);
ok(free.free === true && free.why === "Nobody holds nobody." && !free.open, "a name nobody holds is free");
// "constructor" is a fine name, and every object in JavaScript answers to it: read as the name's own
// record, it is free until someone holds it
ok(NAME_RE.test("constructor") && !RESERVED_NAMES.has("constructor"), "constructor is a name someone could hold");
const word = opened("constructor", now, VIA);
ok(word.free === true && word.why === "Nobody holds constructor." && !word.owner && !word.open, "and until someone does, it is free like any other");
ok(opened("admin", now, VIA).free === true && opened("Not A Name", now, VIA).free === true, "a reserved name, or what isn't a name, is never held");

// a year and its grace later, nothing renewed
const later = resolve(events as any, H0 + 300_000).names as Record<string, any>;
const gone = opened("shop", later, VIA);
ok(gone.why === "Nobody holds shop now: its year ran out." && gone.free === false && !gone.open && !gone.profile, "a name whose year ran out opens nothing, and its old site isn't offered");

// a sealed registration between its second and third step: reserved, not yet anyone's
{
  const { address: me } = wallet.newKey();
  const salt = wallet.newSalt(), H = 148_500;
  const hex = (b: Uint8Array) => "0x" + Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
  const of = (a: any, h: number) => ev(me, { uri: a.app.uri, payloadHash: hex(a.app.payloadHash) }, h);
  const pending = resolve([of(wallet.commitAsk("soon", salt, me as any, H), H), of(wallet.revealAsk("soon", salt, H + 1), H + 1)] as any, H + 3).names as Record<string, any>;
  const soon = opened("soon", pending, VIA);
  ok(pending["soon"]?.pending === true && soon.why === "soon is being registered, and isn't ready yet." && !soon.open && soon.free === undefined, "a name being registered opens nothing yet");
}
// Who a key is shown as, and choosing it ("Show me as this"): real records, replayed
{
  const K = "0x" + "c3".repeat(20), H = 150_000;
  const mine = [
    ev(K, nameClaim({ name: "guestbook" }), H0 + 30, fee("guestbook", H0 + 30)),
    ev(K, nameClaim({ name: "fathom" }), H0 + 31, fee("fathom", H0 + 31)),
    ev(K, nameClaim({ name: "mats" }), H0 + 32, fee("mats", H0 + 32)),
    ev(K, nameClaim({ name: "lent" }), H0 + 33, fee("lent", H0 + 33)),
    ev(K, nameSet({ name: "lent", addr: A }), H0 + 34),
  ];
  let h = H;
  const all: any[] = [...events, ...mine];
  const state = () => resolve(all as any, h + 10).names as Record<string, any>;
  const send = (asks: any[]) => { for (const a of asks) all.push(ev(K, { uri: a.app.uri, payloadHash: "0x" + Array.from(a.app.payloadHash as Uint8Array, x => x.toString(16).padStart(2, "0")).join("") }, ++h)); };
  const agree = () => { const m = heldBy(state(), K), p = pickPrimaryName(Object.values(state()) as any, K); return p === null || p === m.shown; };

  let m = heldBy(state(), K);
  ok(m.shown === "guestbook" && m.names.map(n => n.name).join() === "guestbook,fathom,mats" && m.names.every(n => !n.own), "with nothing chosen, a key is shown by the first name it holds; one it pointed at someone else isn't among them");
  let asks = wallet.showAsAsks("mats", K as any, m.names, h);
  ok(asks.length === 1 && JSON.parse((asks[0].app as any).uri).t === "nset" && JSON.parse((asks[0].app as any).uri).addr === K, "choosing a name is one record: the name, pointed at its holder");
  send(asks); m = heldBy(state(), K);
  ok(m.shown === "mats" && m.names.find(n => n.name === "mats")!.own && agree(), "and from then on that's the name, by this rule and by the names' own");
  ok(wallet.showAsAsks("mats", K as any, m.names, h).length === 0, "choosing it again writes nothing");
  // an earlier name, chosen next: it comes first by the names' order, so one record does it
  asks = wallet.showAsAsks("fathom", K as any, m.names, h); send(asks); m = heldBy(state(), K);
  ok(asks.length === 1 && m.shown === "fathom" && agree(), "an earlier name is chosen with one record too");
  // back to the later one: the earlier one has to stop saying "this one is me"
  asks = wallet.showAsAsks("mats", K as any, m.names, h); send(asks); m = heldBy(state(), K);
  ok(asks.length === 1 && JSON.parse((asks[0].app as any).uri).name === "fathom" && m.shown === "mats" && agree() && !m.names.find(n => n.name === "fathom")!.own, "going back to a later name clears the earlier one, and nothing else");
  ok(opened("fathom", state(), VIA).page === K, "a name that was cleared still opens its holder's page");
  let refusedName = false; try { wallet.showAsAsks("alice", K as any, m.names, h); } catch { refusedName = true; }
  ok(refusedName, "a name the key doesn't hold can't be chosen");
  ok(heldBy(state(), A).shown === "alice" || heldBy(state(), A).shown === "shop", "someone else's names are theirs alone");
}
console.log(failures ? `\n${failures} failed` : "\nall passed"); process.exit(failures ? 1 : 0);
