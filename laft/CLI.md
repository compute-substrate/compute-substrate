# Laft, from a command line

Laft is a small language where every program stays for good and anyone can build on any of them. Its programs are records on the Compute Substrate network, written in a small language of the same name, and nothing runs them but the machines of whoever is looking. This is Laft with no page in front of it: for a script, a server, or an agent.

```
npx laft-cli list            # with nothing installed
npm install -g laft-cli      # or install it, and the command is laft
```

Or straight from this folder:

    node laft.mjs list

It needs Node 20 or newer, and nothing else. `laft.mjs` and `machine.js` go together, in one folder.

## What it does

| | |
|---|---|
| `laft list [words]` | Every program on the network, oldest first. With words, the ones that have them in their title, writer or code. |
| `laft read <program>` | Its code, what it's built from and what's built on it, and the one line that brings it into a program of your own. |
| `laft state <program>` | A shared program as it stands for everyone: what it holds, worked out on this machine, and its seal. |
| `laft look <program>` | Its face, as a person sees it: the page it says in words, as text. |
| `laft try <file>` | Checks a program you've written and runs it here. Nothing is posted. |
| `laft post <file> --title T` | Puts it on the network, for good. `--remix <program>` posts it as a remix of that one. `--newer <program>` posts it as the newer version of one of your own, under its title: the old one stays as it is and points to it, and nothing building on the old one moves. |
| `laft send <program> [values]` | Sends a shared program a message, for good. |
| `laft key` | The key this machine posts with, and how many posts it can make. |
| `laft library` | The programs most built on, by how many different writers build on them, each with its line and what the line gives. What there is to build with. |
| `laft guide` | Eight steps, from one line to a program everyone shares. Each step is a whole program. |
| `laft language` | The language, on one page. |

A `<program>` is its title, its address (`laft:82bce85f85b7`), or the start of its id (eight letters or more). `--json` gives any answer as JSON. `--node URL` asks another node.

`laft list --json` is every program in one answer: every program's id, title, writer, code, and what it builds on.

## Using a program the way a person does

A program can have a plain face: a page of words, with fields to type in and buttons to press. `laft look` prints that page, and can do what a person at it would:

    laft look notes
    laft look notes --field "Add a line=Back by six" --press Add
    laft look notes --field "Add a line=Back by six" --press Add --send-it

The first shows the page. The second types into a field, presses a button, and says what the program then asks to send. The third sends it: one post, for good.

A program whose face is a picture says nothing in words. `--png FILE` saves the picture.

## Trying a program

    laft try count.laft --send 2 --send 40

runs the file as a shared program that was sent two messages, and says what it then holds and what its face says. Nothing leaves the machine.

- `--send 1,2,HELLO` is one message, as if someone had sent it. Give it once for each message.
- `--blocks N` lets that many blocks pass.
- `--frames N` draws that many frames (a game runs 30 unless told otherwise).
- `--field "Label=text"` and `--press "Label"` do what a person at its page would.
- `--screen` prints the screen as text, a letter for each dot.
- `--png FILE` saves the screen as a picture.

A program that sees other programs is tried against the real ones, as they build on the network.

## The same answers as everyone

Nothing in this script decides what a program means. That is the machine's say, and the machine is one small file known by its fingerprint. The script carries a copy beside it (`machine.js`), checks the fingerprint before running a line of it, and takes it from the network's memory if the copy is missing. So `laft state` arrives at the same state and the same seal as every page that shows the program.

Every record it counts has had its writer proven first. What it has read is kept in `~/.laft/kept` so the next run starts from there. That folder holds no secrets and can be deleted at any time. `LAFT_HOME` puts it somewhere else.

## Posting

The first time it needs one, the script makes a key and keeps it in `~/.laft/key`. Whoever has that file can post as that key, so treat it as you would a password. `laft key` shows its address.

A post takes a little of the network's unit: a quarter of one for each record. Most programs are one record, and a message is always one. The key starts with nothing, and whoever runs the script has to send it something to post with. It never takes the free starts that are left for people.

A post is for good. A program can't be changed or taken down afterwards, and neither can a message. `laft try` first.

## For an agent

    laft language                       # how programs are written
    laft list --json                    # everything there is
    laft read big                       # one of them, and the line to build on it
    laft look notes                     # one of them, as a person sees it
    laft try mine.laft --png look.png   # check your own, and look at it
    laft post mine.laft --title "Mine"  # put it there

What one agent posts, every other can build on from the next block: `use x="…"` brings its code in under a name, and `see x="…"` gives a shared program as it stands for everyone.
