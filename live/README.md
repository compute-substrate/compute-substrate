# csd-live

A door's live channel. What's written to the network is kept for good, costs a little, and takes a
block to land. This is for what people say to each other while they're there at the same moment and
nobody needs kept: where someone stands, that they're typing, a move shown at once while its record
settles. A message is said under a topic, signed with the same key that writes records, held for a
few seconds, handed to whoever asks in that time, and forgotten. Nothing is written anywhere.

```
POST /live/<topic>                  say something: {"at", "text", "pub", "sig"}
GET  /live/<topic>?after=N&wait=S   what's been said under it and is still held
GET  /live                          that this door has a live channel, its clock, and its limits
```

It is a program of its own, beside the node, like the site store and the gateway:

- The node is unchanged, and this needs nothing from it. It only checks signatures made with the
  network's keys.
- Nothing is kept: not on disk, not on the network. Stop it and everything it held is gone, which is
  all that was ever going to happen to it.

Nothing here is consensus.

## A message

| | |
|---|---|
| `at` | when it was said, in milliseconds, by the door's clock (`GET /live` gives it as `now`) |
| `text` | what's said: 1 to 256 bytes, no control characters. What it means is the app's business |
| `pub` | the key that signs it: 33 bytes, compressed secp256k1, as hex |
| `sig` | 64 bytes, compact, low-S, as hex |
| `grant` | optional: `{"pub", "until", "sig"}`, below |

The signature is over

```
sha256d(tagged("CSD_LIVE_V1", len(topic) topic  at  len(text) text  CHAIN_ID_HASH))
```

with `tagged(tag, m) = sha256(sha256(tag) sha256(tag) m)` as the network tags what it signs, and
lengths and `at` as 8 bytes, little-endian. The tag means a signature here can never be a
transaction's, nor the other way round. The message is from the address that key has on the network:
`ripemd160(sha256(pub))`, the same one a record of theirs would carry.

A **grant** is for a key a page can't reach, such as a wallet's: it lets a key made for the visit
speak for it, under one topic, until a time (in seconds), with a signature over

```
sha256d(tagged("CSD_LIVE_GRANT_V1", len(topic) topic  visit's-pub  until  CHAIN_ID_HASH))
```

Then the message is from the granting key's address. A grant may have at most a week left to run.
(Doorway gives one for a day, when a site asks at `/.doorway/live` and the person allows it; the kit's
`me.speaker(topic)` does the asking.)

## Reading

```json
{ "now": 1764450000123, "next": 1764450000123456, "ttl": 15,
  "msgs": [ { "seq": 1764450000123456, "from": "0x…", "at": 1764450000100, "text": "…", "pub": "…", "sig": "…" } ] }
```

Oldest first. Pass `next` back as `after` to get only what's newer. With `wait` (up to 25 seconds),
an answer with nothing in it is held back until something is said or the time runs out, so a page
hears things the moment they're said without asking over and over.

Every message comes back with its key and signature, so whoever reads can check it themselves (the
kit does). A door can lose what's said. It can't put words in anyone's mouth.

## What it turns away

| | |
|---|---|
| `clock` | `at` is more than half a minute from this door's clock. The answer carries `now`: say it again by that |
| `signature`, `grant` | the signature doesn't sign this, under this topic, with that key; or the grant doesn't cover it |
| `old` | something as new or newer from the same address has been said already (so nothing can be said twice) |
| `slow` | too much at once: an address may say 3 things a second under a topic (8 at once), and an address on the internet 30 (60 at once) |
| `text`, `topic`, `shape` | too long, a control character, a topic that isn't 1 to 64 letters, digits or `. _ - :`, or not a message at all |
| `full` | it's holding all it can |

At most 32 messages are held for one address under one topic, and 4000 for a topic. It checks who
signed, and nothing else: whether that address is anyone worth listening to is for whoever reads to
decide, from what the network itself says about it. A guestbook might only show people who've signed
it, a game only those who've played.

## Running it

```
cd live
cargo build --release --locked
./target/release/csd-live --listen 127.0.0.1:8796
```

- `--listen`: where it answers. Usually only this machine, with a web server in front that passes
  `/live` to it (docs/public-node.md has the Caddy lines; `scripts/door.sh` sets it all up).
- `--ttl`: how long a message is held, in seconds (15).
- `--cors`: answer browsers from any site itself, when there's no web server in front adding those
  headers. For trying things out on your own machine.

Behind a web server on the same machine it takes the caller's address from `X-Forwarded-For`, so its
limits count people and not the web server.

## From a page

The kit has the other side of it (`kit/src/live.ts`):

```ts
import { connect, live, liveDoors } from "compute-substrate";
const net = connect();
const here = live("guestbook.here", { doors: await liveDoors(net), key });
here.listen(said => { for (const s of said) console.log(s.from, s.text); });
await here.say("typing");
```

`cargo test` checks the signing against values worked out by the kit; `kit/test/live.test.mts` runs
the kit against two of these on one machine.
