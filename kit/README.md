# compute-substrate

Build an app on [Compute Substrate](https://computesubstrate.org) with no server, no database and no
account. Read any topic from any node, check every record against the network's proof-of-work
yourself, and write records signed by your own key or a wallet.

```
npm install compute-substrate
```

```js
import { connect, writingKey } from "compute-substrate";

const net = connect();                                   // a public node; or connect({ node: "http://127.0.0.1:8789" })
const entries = await net.read("guestbook.example");     // newest first, each one checked
const me = await writingKey("guestbook");                // Doorway's key, or one kept in this browser
await net.write(me.signer(net), "guestbook.example", "Hello from my own app");  // once me.address holds a little CSD
```

Or skip npm entirely: [`template/`](template) is a whole app, a guestbook, in one static page. Copy
the folder, change the topic, host it anywhere. To try it, serve the folder (`python3 -m http.server`
in it) and open `http://localhost:8000`; opened straight from disk, the browser won't load its script.

## How it works, in five lines

- **The network keeps records.** A *proposal* is a short text (up to 512 bytes) under a topic, called
  its *domain*, signed by its author. An *attestation* is a signed number on a proposal: a like, a vote, a
  check. That's all the network stores, and it stores them for good.
- **Meaning is your app's.** The network guarantees who wrote what, and when. What a record means
  (a post, a move in a game, a claim) is up to the code that reads it. Write those rules down, so anyone can
  read the same records and get the same answer.
- **Writing costs a little CSD.** 0.25 CSD for a proposal, 0.05 CSD for an attestation. CSD isn't a
  currency: it measures the cost of recording. Reading is free. (The network is due to replace
  those two fixed fees, at a block height still to be set: see "When the network's rules change".)
- **Nothing has to be trusted.** `read` checks every record in the page itself: its bytes hash to its id,
  its author's signature holds, and it sits in a block with the network's proof-of-work above it. A node
  can refuse to answer, but it can't feed you a false record.
- **Bigger things live elsewhere.** Put files on IPFS or Arweave, and write their address with
  `payloadHash` set to their hash, so readers can check them too.

## A writing key

The simplest way to let people write is no wallet at all. `browserKey()` makes a key the first time
someone visits and keeps it in their browser. Your page shows its address and says "send CSD here to
write". Or it takes an invite link with `claimInvite()`, so a newcomer can start with nothing.

Think of it as a spending wallet: a little CSD for writing, topped up from wherever someone keeps
the rest. It's only as safe as the browser's storage (clearing site data loses it), so keep small
amounts on it and offer `backup()` and `restore()`, as the template does. For more than that, or one
identity across apps, sign with a wallet instead (`cairnSigner()`).

**With Doorway, one key for every site.** `writingKey()` is `browserKey()`, except that on a page
opened through [Doorway](../app) (at `<name>.localhost`) it uses the key Doorway keeps: one balance
and one backup for every site, and each write approved in Doorway's window, where the person can
also let a site write without asking, up to 1 CSD a day. The page never sees the key. Doorway signs
records and attestations only, never a payment, and nothing over 1 CSD; `me.doorway` is true, and
`backup()`, `restore()` and `forget()` point to Doorway's Settings. The welcome and the USDC top-up
work with it as they are.

## Two minutes, without the wait

A record is in the network once it's in a block, about two minutes after it's sent. `read()`
doesn't make people wait for that: what this browser just wrote comes first, with `pending: true`,
until the block has it (then it's read from the block, checked, like everything else). Show it
dimmed, or "on its way", as the template does.

## Live: what's said and not kept

Some things people say to each other aren't worth a record: where they are right now, that they're
typing, a move shown the moment it's made while its record settles. Doors pass those along for a few
seconds and forget them (`live/`, csd-live). Nothing is written, and it costs nothing.

```js
import { live, liveDoors } from "compute-substrate";
const here = live("guestbook.here", { doors: await liveDoors(net), ...await me.speaker("guestbook.here") });
const stop = here.listen(said => { for (const s of said) show(s.from, s.text); });
await here.say("typing");
```

Each message is signed with the key that writes records, so `from` is the address a record of theirs
would carry, and each is checked in the page: a door can lose what's said, but can't put words in
anyone's mouth. What's said goes to every door given and is heard from every one, so two people
needn't be on the same door to meet.

`me.speaker(topic)` is what to speak with: the key itself when the browser keeps it. Through Doorway
the key never reaches the page, so a key is made for the visit and Doorway lets it speak for the
person's, under that one topic, for a day (they're asked first, unless they've told Doorway that site
needn't ask). It's null if they decline; the channel can still be listened to.

Two things are yours to decide. A door takes a message from any key, a few a second, so show only
people the network gives you a reason to (a guestbook: those who've signed it). And nothing here is
kept, so anything that should last still needs its record.

## Keeping a site up, for years

A site lives on the doors while a name points to it. To keep one up longer, with or without a name,
anyone can pay to keep it: `await net.keep(signer, cid, years)` writes a record under `csd.keep`
naming the site, a year for the record's fee (0.25 CSD) and a year for every 0.25 CSD it burns (sends
to the all-zero address, which nobody can spend). Years stack, and anyone can add more to any site.
`await net.kept()` reads how long every site is kept, from the records alone, so a page can say
"kept up until 2051" and anyone can check it. Doors keep every site with time left.

## A welcome, so writing just works

Writing costs a little CSD, but the person writing needn't be the one who pays, any more than a
website's visitors pay for its hosting. `makeInvites()` splits some CSD into small invites and lists
them in the welcome pool every app shares (`csd.welcome`), or under a topic of your own. `welcome()`
gives each new writing key one of them the first time
it opens your page. For a newcomer, writing just works.

```js
// you, once in a while (from any key holding CSD):
await makeInvites(net, myKey, { count: 10 });
// every visitor's page:
await welcome(net, me);   // takes one when this key has never held CSD
```

There's no server deciding who gets one. The codes are public and first come, first served, so keep
each one small: the most anyone can take is what you listed. The template does both, with a button
for anyone to leave invites for the next person.

## Paying in dollars

For someone with USDC and no CSD, `compute-substrate/topup` buys a little CSD onto their writing key
through the open CSD/USDC market: their Ethereum wallet signs two messages, with no transaction and
no gas, a market maker sends the CSD, and a contract on Ethereum pays the maker only once that
payment is proven on Compute Substrate. Nobody holds anyone's money in between, and nobody runs
the market: anyone can make offers on it.

```js
const { topUpWithUsdc, topUpError } = await import("compute-substrate/topup");  // loaded only when needed
await topUpWithUsdc(net, me, 1, step => show(step));   // 1 USDC; the CSD arrives within minutes
```

It's a separate file because it carries an Ethereum library. The template loads it only when
someone presses *Buy with 1 USDC*: posting with no CSD shows the three ways to get some right there
(a free invite, USDC, or sending CSD), and the post waits in its box meanwhile.

## The API

| | |
| --- | --- |
| `connect({ node?, fetch? })` | a network handle; `node` defaults to a public node |
| `net.read(domain, { limit?, check? })` | a topic's newest records, each with `id`, `text`, `height`, `time`, and (when checked, the default) `author`; records that don't prove are left out |
| `net.check(id)` | prove one record: `{ ok, author, height, depth }` or `{ ok: false, reason }` |
| `net.write(signer, domain, text, { payloadHash?, fee? })` | write a record; returns its id. It shows from the next block, about 2 minutes. Without `fee` it pays the least there is |
| `net.attest(signer, id, score, { confidence?, fee? })` | attest to a record with a number your app gives meaning to. Its fee is its weight; without `fee` it pays the least there is |
| `net.rules()` | the rules the next block is under, as the node says them: `newRules`, and then `minFeeTx`, `minFeePerByte`, `minOutput`. `null` from a node that doesn't say: today's rules |
| `net.balance(address)` | CSD at an address |
| `writingKey(app?)` | Doorway's key when the page was opened through Doorway, else `browserKey(app)` (async) |
| `browserKey(app?)` | the writing key this browser keeps for your app: `address`, `signer(net)`, `backup()`, `restore(hex)`, `forget()`, and `kept` (false in a private window) |
| `claimInvite(net, link, address)` | move an invite link's CSD onto an address; a link like `…/#/invite/<code>`, as Commonplace makes, or the bare code |
| `makeInvites(net, key, { topic, count, each? })` | split `each` CSD into `count` invites (up to 10) off a key you hold, and list them under `topic` in the same transaction. Without `each`, enough for a start: `inviteSize(await net.rules())` |
| `openInvites(net, topic)` | the invites listed under `topic` that still hold CSD (Commonplace's `cp.invites` too) |
| `welcome(net, me, topic)` | once per browser: if this writing key has never held CSD, take one of those invites onto it |
| `liveDoors(net, { most?, also? })` | the doors that have a live channel: the node you read from and those announced on the network, each asked |
| `me.speaker(topic)` | what a writing key speaks with on a live channel, to spread into `live`'s options: `{ key }` for a key the browser keeps; through Doorway `{ key, grant }`, a key made for the visit that Doorway lets speak for the person's for a day (they're asked); `null` if they decline (async) |
| `live(topic, { doors, key?, grant?, check? })` | a topic's live channel: `say(text)` (up to 256 bytes; resolves to how many doors took it), `listen(heard)` (returns a way to stop), `close()`. Without `key` it only listens |
| `newKey()` | a fresh private key (hex) |
| `keySigner(net, privateKey)` | sign with a key you hold |
| `cairnSigner()` | sign with [Cairn Wallet](https://cairn-substrate.com), approving each record in its window |

Underneath, everything is exported too: transactions, signing, the node's HTTP API (`net.api`), and the
light client (`lightClient`).

## When the network's rules change

At a block height still to be set, the network adds a second kind of signature, SLH-DSA
(FIPS 205), which does not rest on elliptic curves, and replaces its two fixed fees. Nothing
below takes effect until a node says the new rules apply to the next block (`net.rules()`), and
the kit asks by itself, so a page built on it today keeps working across that height unchanged.

- **What writing costs.** The fixed 0.25 and 0.05 go. A transaction then pays what the node it
  is sent through asks: 0.001 CSD by default, and 10 base units a byte once it is over 10,000
  bytes. `write` and `attest` pay that when you name no fee, and what you name when it is more.
  If you show a price or count what someone has left, take it from `net.rules()` and not from
  `MIN_FEE_PROPOSE`.
- **Keys.** A key your page holds keeps signing as it does today. An address can be bound to a
  new key by a key record (`keyRecord`), and from that height only the new key spends from it:
  `newKeyFromSeed(seed48, address)` makes one, and `signTx`, `sendAs` and the three builders take
  either kind. Doorway does all of this for the people who use it.
- **Who wrote a record.** `read` and `check` already name the author by the coin the record's
  first input spends, which is the network's rule from that height, whatever signed it. If you
  read a topic's raw events yourself, use `authorsOn(net.api)`: it gives the rule (`of(tx, place)`)
  and how far it can be applied yet (`readTo`).
- **Building transactions yourself.** `buildAppTx`, `buildSendTx` and `buildSplitTx` take the
  node's rules as a last argument and then pay a fee that follows the transaction's size and
  make no output under 0.0001 CSD. `sendAs(net, key, app, fee)` does the whole of it.

## Which node

Any node answers the same questions, and the kit checks what it says, so it doesn't matter much whose
it is. Three choices:

- **The public node** (`https://csd.aon.network`), the default.
- **Your own**, with [Doorway](../app/README.md), which runs one: `connect({ node: "http://127.0.0.1:8789" })`.
- **Anyone's**, if they run one with its RPC open to browsers (`csd node --rpc-allow-any-origin`).

## Shipping it

The app is static files: put them on any host, or on IPFS so no host is needed, and give it a `.csd`
name on Cairn that points to it. With [Doorway](../app/README.md), typing the name opens it from the
visitor's own computer, checked byte for byte.

## Checks it relies on

The light client carries a list of block hashes (`src/anchors.json`, one every 1000 blocks), made from
a full check of every header since the start of the network. Records newer than the newest anchor are
checked by verifying every header since it: proof-of-work, difficulty and links. As it does that, it
keeps a block hash every 1000 blocks of its own in the browser's storage, so the next visit starts from
there. Nobody has to keep the list fresh for returning visitors. A first visit on an old version checks
up to 100,000 blocks past the shipped anchors (about 4.5 months), and refuses beyond that rather than
download too much; newer versions of the package carry newer anchors.

Lifted from [Commonplace](https://github.com/intervalplace/commonplace), one example of an app on the
network, which uses the same code. MIT licensed.

## What your site connects to

Opened through Doorway, a site may reach only itself, this computer, the network and its doors, and
the services it lists in a `doorway.json` at its root (the template has one):

```json
{ "connect": ["https://*.aon.network", "https://arweave.net"] }
```

Each entry is `https://` and a host (`*.` for its subdomains). Anything else, an ad network or a
tracker, the browser refuses, so people know a site can't quietly follow them. For now Doorway only
notes what it would refuse (Settings, Outside connections); it starts refusing in a later release.

