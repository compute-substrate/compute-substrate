# Laft, and 512

**Laft** is a small language where every program stays for good and anyone can build on any of them: every program is a record on the network, any program can build on any other, and nothing runs them but the machines of the people looking. Laft is also the name of the small language the programs are written in. (In Norwegian, *laft* is building with logs: each one notched to sit on the one below, with no nails.)

**512** is the console inside it: a game console where every cartridge is a record on the network.

Write a game, publish it, and it's in everyone's console for good, under your name. There's no app store and no server. Every score is checked by playing the game again, button for button, so nobody can fake one. Fork any cartridge and the shelf remembers where it came from.

512 is a site on Compute Substrate, opened through Doorway. Your browser reads every cartridge from the network, checks each record against the network's proof-of-work, and runs the code itself.

A cartridge can also be a **shared program**: one program that everybody runs, whose state comes out the same on every machine. The network keeps its code and every message it has been sent, and never runs anything. That makes 512 a computer everyone shares, and **the desk**, which the site opens on, shows it as one.

## The machine

- A 128×128 screen in 16 colours, six buttons (arrows, A, B), a beeper, and 30 frames a second.
- **The language** (`src/lang.ts`): small and C-like, so a whole game fits in one 512-byte record. It has numbers, strings and arrays; `if`/`while`/`for`; and functions you define as `name(a,b){…}`. Top-level code runs once at power-on, and `f()` runs every frame. The manual is on the Code tab.
- **Safe.** Code is turned into closures; it never goes near `eval`. A cartridge can call only the machine's own functions. It has no objects, no properties and no way to reach the page. Every loop turn and call counts against a budget, so code that never ends is stopped, at the same step in every browser.
- **The same everywhere** (`src/machine.ts`). Drawing is whole-pixel. Sine and arctangent are polynomials, and the dice come from a seed. Nothing a cartridge sees depends on the browser, so the same buttons always give the same game.

## The machine nobody can change

What a cartridge means is decided by the machine: which records count and in what order, what each line of code does, how the dice fall, when a call is stopped, what a score needs to hold. All of that is `src/rule.ts` and the files it brings in (`lang.ts`, `machine.ts`, `world.ts`, `records.ts`, `sha256.ts`), with nothing else behind it.

- **A machine is one file with a fingerprint.** `npm run machine` builds that source into a single file, `machines/<its SHA-256>.js`, and `machines/current.json` names the one the site is built for.
- **Cartridges are kept under the machine's name.** Their topic is `laft.programs.<fingerprint>`, so a cartridge says which machine it means just by where it is, at no cost in bytes.
- **The machine is in the network's memory too.** Its file is written as records under `laft.machines`: `5k1|<fingerprint>|<pages>|<first piece>`, then `5k1+|<first 12 hex of the fingerprint>|<page>|<next piece>` by the same writer. Anyone may write it; a reader puts each writer's copy together and keeps the first that matches the fingerprint. This one is 34,965 bytes, 72 records. *This computer*, on the desk, says whether it's there and has the button that puts it there.
- **The page never has the machine inside its own scripts.** It carries the file beside them (`machine.js`), or takes it from a copy kept in the browser, or from the network's memory, and runs it only after checking the fingerprint (`src/engine.ts`). The build fails if the machine's code turns up inside `page.js` or `desk.js`.

So what Garden means is settled by two things that can't change: its own records and the machine's. Whoever holds the 512 name holds a screen. Anyone can put up another screen, under another name, that runs the same machine and comes to the same seals.

Two limits. A page is still a program you choose to trust: one built not to check could show anything, though it would disagree with every page that does check. And **a machine is never fixed.** Once it's on the network, `machines/<fingerprint>.js` is frozen, and so is the source it was made from: `npm test` fails if `src/` no longer builds to it. A better machine is a new machine, with a new fingerprint and an empty shelf of its own, beside the old one.

## Nobody's, and for good

Any cartridge on the network can be a part of any later one, by one line:

```
use d="3fa91c20b7e4"
n=0
m(){n+=1}
f(){cls(2)d.big(n,8,48,6,10)
if(btnp(4))send()}
```

- **What the line does.** The used cartridge's code is brought in whole, with its own variables and functions kept apart under the name it's used as: `d.big()` calls its function, `d.x` is its variable. Its top-level code runs first, at power-on. The same names in both never meet, and a cartridge used twice is there twice, each with its own variables.
- **It goes on down.** A used cartridge can be built from others in turn (16 deep at most, and 256 different programs at most), and a whole program can run inside another: `d.f()` draws it, `d.m()` is just a function there. Using a shared program doesn't make a cartridge shared; having its own `m()` or `b()` does.
- **What the letters mean, for good.** `"3fa91c20b7e4"` is the start of a cartridge's id, eight letters at least. It means the first cartridge ever to be whole on the network whose id starts so, and only if it was whole before the block the cartridge using it landed in. So a cartridge means one thing from the day it's published: nothing published afterwards, and no late page of something older, can change what it's built from. And a record can't be altered or removed, so a part can't shift or vanish under what's built on it.
- **Nobody owns it and there's no main version.** There are only cartridges, what each is built from, and which ones people choose to run. Under Scores the console shows both directions: *built from* and *built on by*. The Code tab of any cartridge on the network gives the line that uses it.

`carts/parts/big.laft` is the first part: letters and numbers at any size. A shared counter built on it is five lines, 82 bytes.

### Building on what another program has become

`use` brings in a cartridge's code, with variables of its own that start afresh. `see` is the other thing: a shared program **as it stands for everyone**.

```
see p="0000c502512a"
l=[]
m(){l[len(l)]=p.z?5:p.h<50?11:9 if(len(l)>49)del(l,0)}
```

That's a shared program whose own state is how people found the pet: each message records whether the pet was asleep, hungry or fed at the time.

- **What `p.name` is.** That program's own variable, and `p.fn()` its function run over what it holds. It can be read and not changed: setting `p.h`, or anything in one of its arrays, stops the call. Only messages change a shared program.
- **When.** In each block, a program sees every program it looks at as that one stood **at the end of the block before**; then its own messages run, then its `b()`. It's powered on the same way, seeing the others as they stood the block before its own. So a program that builds on another comes out the same on every machine, and what a block does never depends on the order the programs are taken in.
- **Whose state.** What a program sees isn't part of its own state: its seal, and what a browser keeps of it, are its own variables only. Working it out means working out the programs it sees as well, from their own messages, a block at a time, together (`src/world.ts`).
- **Only older ones.** The letters mean what they mean for `use`: the first cartridge to be whole with that start, and only if it was whole before yours. Nothing goes round in a circle.
- **Another screen for the same program.** A cartridge with no `m()` or `b()` that sees a shared program is just another way of looking at it. `p.send(…)` asks to send that program a message, the same as its own screen would, with the same Send button. A cartridge that sees another keeps no scores.

A part can see a program on behalf of whatever uses it, and a program can see one that sees another. The stand-in has two examples in *Programs*: Board, one screen over the counter, the pet and the garden, which can feed the pet and raise the count; and Visits, above.

### One copy of each, so everything can be a library

A program brought in more than once is brought in once. If two parts both use the same helper, there's one copy of the helper, with one set of variables, and both parts share it; the same goes for using a program twice under two names. So what's counted is different programs (256 at most, 16 deep), and a helper that a hundred programs build on costs whoever builds on those hundred one.

That's what lets every program be part of everyone's library: a function posted as a small program can be built on by anything, however many others already build on it, and it can never change or go away under them. There's no standard library and nobody to keep one. What gets built on most is the library.

Seeing is counted apart (32 at most), because a program that's seen has to be worked out from every message it was ever sent. A program that's seen is a place of its own: what it's built from is one copy there, as in its own world.

### Newer versions

A program can't be changed, so a fix is a new program. When a writer posts a remix of their own program **under the same title**, that makes it the newer version (`src/versions.ts`):

- **Nothing is replaced and nothing moves.** The old one stays exactly as it is, with its code, its messages and everything building on it. If a newer version could take the old one's place, a writer would have a say over everyone who built on them, and that's the one thing this is built to rule out.
- **It's a pointer, and only the writer can make it.** The old one's page says its writer has posted a newer version, with a door to it. A program building on an old one says so too, so its writer can move over when they choose, with a newer version of their own.
- **It's read from records that were already there.** A remix remembers what it came from, and a record says who wrote it. There's no new kind of record, and the machine has no part in it.
- **Lists show the newest.** An older version isn't a row of its own (search still finds it), it's quieter in the picture, and a title given to the command line means the newest.
- **A shared program's memory is its own.** The newer version starts with nothing sent to it. To carry on from the old one, it can `see` it.

On the front, a program of your own has *Post a newer version*. From the command line it's `laft post <file> --newer <program>`. Someone else's remix under the same title is only a remix, and so is your own under another title.

**Posted twice.** Nothing can be taken back, so a program posted again is there twice. Lists, the picture of every program, the shelf and the library show one of them: the first that was posted, so posting a copy never moves or hides what was already there (the same title and the same code, whoever posted it). The others stay at their own addresses and say which they're the same as, and what's built on one of them is counted under the one that's shown. A shared program is never a copy: two with the same code are two different worlds, each with its own messages. The command line lists every one.

### All in one place

Every cartridge for a machine is under one topic, as its code. There's nothing to verify against and no index to ask: the console's shelf searches every cartridge's title, writer and code in your own browser, and under Scores each one shows what it's built from, what it sees, what's built on it and what sees it.

**Not yet:** one program acting on another by itself. Only a person's message changes a shared program, whichever screen it's sent from.

## Shared programs

A cartridge that defines `m()` or `b()` is a shared program (`src/world.ts`):

- Its top-level code runs once, in the block its record landed in.
- For every block after that, in order: `m(a, b, …)` runs once for each message sent to it in that block (in the order of their record ids), with the message's values as its arguments; then `b()` runs once.
- Nothing else reaches it. It has no screen, no buttons and no clock but the block's number. Its dice are set again before each call from things every machine has: the cartridge's id and the block, and for a message the block's time and the message's record id.
- Each call gets a fixed number of steps (200,000 for `m()`, 60,000 for `b()`). A call that runs out stops where it is, on every machine alike, and the program goes on with the next one. A program that holds on to more than 60,000 array slots stops for good, at the same block for everyone.

What you look at is a second copy of the same cartridge. It runs `f()` thirty times a second, and the program's variables (whatever `m()` and `b()` touch) are copied into it each time the program moves on. `f()` can read and draw them, but whatever it changes is gone at the next block and never leaves your machine. The one way to change the program is `send(a, b, …)`, which only asks: the console shows what would be sent and a Send button, so a cartridge can't spend anything by itself.

Inside a shared program:

| | |
|---|---|
| `send(a,b,…)` | ask to send a message: up to 8 numbers and strings |
| `who()` | in `m()`, the sender, as a number (the first 52 bits of their address); at power-on, the publisher |
| `me()` | in `f()`, whoever is looking |
| `blk()`, `t()` | the block's number; in `m()` and `b()`, `t()` counts blocks since the program began |
| `typed()` | in `f()`, the line typed under the screen (Enter presses A) |

Messages are records under a topic of the program's own, `laft.m.<the first 16 hex of the cartridge's id>`, as `5m1|[12,7,"hi"]`. Numbers are written plainly (no exponents, six decimals at most) so every machine reads the same number.

**Working it out.** Opening a shared program means running it through its whole history, which the console shows as it happens. Where it had got to is kept in the browser (IndexedDB), so the next visit carries on from there; what's kept is used only if it is a true beginning of the history as the network now has it. If a message turns out to have moved, the program is worked out again. Under the console is the program's **seal**: a small picture and four letters made from its variables. Two machines that have worked it out to the same block show the same seal.

**What it costs to open.** A program with no `b()`, or a `b()` that returns at once when there's nothing to do, costs next to nothing per block (a year of quiet blocks takes about a twentieth of a second). A `b()` that does real work on every block makes the program slower to open for everyone, for good, so the launch programs rest when nobody is using them. Garden is the heavy one: 2 to 3 ms a generation, 64 generations for each seed planted.

**What can't change.** The step limits, the memory limit, the machine's dice and its maths are part of the machine, so they're fixed with it (see above).

**Not yet:** sharing where a program has got to between machines (so a newcomer needn't start from its first block), and programs that read other topics.

## A plain face

A program's face needn't be a picture. `f()` can say words as well as draw dots, and what it says on a frame is the machine's `page`: a list of headings, lines, rows, fields and buttons, for whatever is showing the program to lay out. The page lays it out as real text in its own lettering (`src/face.ts`), and the command line as plain text (`src/facetext.ts`, `laft look`). A program that only says words is shown as a page, one that only draws as a picture, and one that does both gets both.

```
head(s)        a heading                 say(a,b,…)     a line of words
row(a,b,…)     a row of a table: rows that follow each other line up
field(label)   a place to type: it gives back what's typed there
button(label)  a button: it gives back 1 on the frame after it's pressed
name(n)        a person's name, from the number who() gives for them
```

Buttons and fields work the way the six buttons always have: `f()` asks, each frame, whether one was pressed and what's been typed. `send()` still only asks, with the same Send bar, and a button that comes straight after a row or a field is laid out on its line.

**All of it is on the looking side.** In `m()` and `b()` these words do nothing and give back nothing, so nothing in a face can change what a shared program holds. Only a message does that, as ever, and state, seals and the working-out are untouched. A page is at most 400 things of 240 letters each.

With them came four words for text, which work everywhere: `sub(s,i,n)` (a piece of it), `ord(s)` and `chr(n)` (a letter's number, and back), `num(s)` (a number read from text). They're the atoms: splitting, joining, finding and the rest can be written in Laft and built on like anything else.

## The launch programs

`carts/garden.laft`, `wall.laft`, `pet.laft`, `notes.laft`, `counter.laft`, `sheet.laft` and `hands.laft`. Each is one record, except Garden, which is two. Garden, Wall, Pet and Counter have a picture for a face. Notes, the sign-up sheet and the show of hands have a plain one: words, a field, buttons (below).

- **Garden**: Life on a 32×32 field. A message plants a seed in the sender's colour and wakes the garden for 64 blocks, one generation a block.
- **Wall**: a 32×32 picture anyone can paint on, a dot at a time.
- **Pet**: gets hungrier every block; anyone can feed it. Left for about 100 blocks it falls asleep, and the next meal wakes it.
- **Notes**: the last 18 lines anyone has added.
- **Counter**: a number anyone can raise by one. It's the manual's example.

The copy of a launch program that everyone means is the first cartridge on the network with exactly that code. So once one is on the network, its file here is frozen: change a byte and it's a different program, starting from nothing.

## The front

The site opens on Laft's front (`front.html` and `src/front.ts`, built as `out/index.html`), which is plain on purpose.

### The home

The first thing a visitor sees is one program, whole: every line of its code, and beside it what those lines make, the same for everyone who looks. It's Show of hands (the first copy on the network of the launch library's program, or the library's own copy until there is one), because a vote that nobody counts says what this is faster than a paragraph does.

- **The code is a box you can type in.** Change a line and it's yours, tried out there with nothing sent; *Make it a program of your own* takes it to the place where you write, and *Put it back* undoes it.
- **Under it, the first program anyone built on it**, with its code and what it makes, live: one line (`see`) and it reads the vote as it stands. Until somebody writes one, that spot is the line itself and *Start a program from it*.
- **In use now**: the three shared programs that were sent a message last, each running.
- **All of it**: every program as one picture, each to the right of what it builds on, with a line for *built from*, *sees* and *a remix of*, and an empty one marked *Yours*.

On a phone the order is what it makes, then the code that makes it.

The words are kept few on purpose, and each thing is said in one place: that it's the same for everyone and worked out on your machine, under the home's first program; that a post is for good, where you post. Under any other program there's only how it stands ("Worked out from 44 messages.").

Finding what's in use asks about a dozen programs at most (the shared ones most built on), so the home stays light however many programs there are.

### Learning it

*Guide* in the header leads to four pages (`src/learn.ts`, with their words in `src/learn.data.ts`):

- **A guide** (`#guide`): eight steps, from one line to a program everyone shares. Each step is a whole program in a box: change it and it runs beside you, with nothing sent, and *Take it to New program* carries it to where programs are written. The step that builds on another program builds on the real vote.
- **The language** (`#language`): every word the machine has, in groups, each group with a program to run.
- **The library** (`#library`): the programs most built on, by how many different writers build on them, each with its line and what the line gives. Nobody keeps it, and it fills itself (`src/stoodon.ts`; `laft library` prints the same).
- **How it works** (`#how`): what a program is, who runs it, how a shared program is the same for everyone, and the limits.

None of it can go stale. The tests run every piece of code on these pages and check the list of words against the machine's own table, both ways; the limits on the page are read from the machine; and the machine never changes. `laft guide` prints the same eight steps for a terminal.

### Every program, and one of them open

`#all` is the list with the picture beside it; a program's own address (`#<the start of its id>`) opens it:

- **Its face, to use.** A program with a plain face is used right there: its rows, its fields, its buttons, and the Send bar when it asks to send. One with a picture is shown running (a shared program as it stands, a game playing itself), and if it takes the six buttons it has *Play* under it: the keys on a computer (arrows, Z and X), buttons to press on a phone. A game then starts afresh in your hands and holds still until your first press. The keys are the program's only while it's in your hands: a press anywhere else, or Escape, gives them back to the page, and a game stops where it is until you carry on. A game with a score has a door into 512, where scores are kept (`desk.html#<the start of its id>` opens it there). Lists show pictures running and can't be played; the place to write one and the guide's examples can.
- **Its code, to read.** Every name leads where it leads, as in All code: a name from another program is a door to it, and one of the program's own lights up wherever it's used, with a line saying who else uses it.
- **What it builds on, and what builds on it**, each a door.
- **The line that brings it into a program of your own**, with what the line gives; and *Remix*, and *Start a program from it*.
- **A place to write one** (`#new`): title, code, and the program tried out beside it as it's written, on a clock of its own with nothing sent. It says how many posts it will take, why it doesn't run if it doesn't, and has the whole language on one page under it. *Post it* puts it on the network.

The search goes through every program's title, writer and code. The address says what's open (nothing for the home, `#all`, `#<the start of an id>`, `#new`, `#guide`, `#language`, `#library`, `#how`), so a program can be linked to. It follows the reader's light or dark setting. Nothing in it is 512's: no console, no desk, no pixel lettering. 512 is one link away.

## A program's address, and the player

A program belongs to no site. Its address is its own: `laft:` and the start of its id, like `laft:82bce85f85b7` (`addressOf` in `src/versions.ts`). Nothing in it names a site. Its page on the front gives it, and anything that reads Laft opens it: the front (in its own address, `#laft:82bce85f85b7`, or typed into its search box), the player, Doorway, the command line.

**The player** (`laft-player.html`, built from `src/embed.ts`) is one file with no program in it. Given an address it reads that program from the network, checks it, and shows it and nothing else: its face, what it asks to send, how it stands, and a line saying what it is. Inside the file are the page's script and the machine, the machine as plain text that the script checks against its fingerprint before running, exactly as when it's a file beside the page. It asks nothing of any site: no lettering from anywhere, its icon inside it. Anyone keeps a copy.

- **Beside a page of your own.** Keep the player next to the page and put the program on it with one line, which each program's page on the front gives:

  ```
  <iframe src="laft-player.html#<the start of its id>" title="…" style="width:100%;max-width:520px;height:420px;border:0"></iframe>
  ```

  A program with a picture gets a frame that keeps its shape instead (`width:100%;max-width:440px;aspect-ratio:2/3;max-height:600px`): the screen fills its width, up to three times its size, with room under it for the buttons. The line names no site, so nothing leans on this one staying up: the program is read from the network on every visit, there as here.
- **In a tab of its own.** `laft-player.html#laft:82bce85f85b7`; with no address, it asks which program.
- **From a folder on a computer.** Opened as a file, it works the same and reads and plays. It keeps no key there (every file opened that way shares one store in the browser, so a key kept there would be any other file's to take), so to send, it's opened from a web address or through Doorway.
- **It reads one program, not all of them.** The topic is listed as the node gives it, the records this program needs are found by what they say (a program's later pages name its first; its code names what it's built from), only those are proven, and they're put together as every program is (`cartAt` in `src/net.ts`; the tests hold it to the same answer as the whole list, for every program). So opening a program costs what that program is, however many others there are.
- **It can be used there**, not only looked at: a visitor presses, types and sends as on the front. A picture that takes the buttons is played, with the keys or with buttons on a phone, and a press on the page around it gives that page its keys back. Playing is free, like all reading. Nothing is kept of a game played there: scores are 512's.
- **Who the visitor is** is kept by their browser for the site the player is served from, and some browsers keep that apart for each site a frame sits in, so one person may be someone else on another site.
- **How tall it is**: the frame is as tall as its `height` says and scrolls inside. A page that wants to fit it can listen: the frame posts `{ laft: "size", height }` to its parent whenever its height changes.
- **What it leans on.** A node of the network to read from (the public one, or `?node=<another>`), and nothing else.

`embed.html` is the same page as part of this site, with the site's files beside it.

**In Doorway** a program is opened by its address with no site in it at all: Doorway carries its own copy of Laft, at an address no name can have, and reads through the computer's own node. `laft:82bce85f85b7` typed into *Where to?*, or clicked as a link anywhere on the computer, opens it ([`app/`](../app/README.md)).

## The desk

Behind the front is 512's desk (`desk.html`): the same thing shown as a computer. Down the left are the shared programs, and a window is a program worked out on your machine, its screen drawn at a whole number of the display's dots. *Programs* lists every other shared program on the network. On the right, *This computer* says whose processor and whose memory it is, *All code* is every program there is with the lines between them (below), *512* is the console (games are played there, and programs are written there), and the wastebasket is empty and stays that way. On a phone the desk is a home screen and a window fills it.

### All code

*All code* is one window with every program in it (`src/all.ts`). On the left, each program stands to the right of what it builds on, with a line between the two: solid where it's built from it (`use`), dashed where it sees it as it stands (`see`), dotted where it's a remix of it. Programs joined by any line make a family and are laid out together; the rest sit below on their own, and whatever of the launch library isn't on the network yet comes last. The search dims every program that doesn't have the words in its title, its writer or its code.

On the right is the code of whichever program is picked, with the program itself running beside it: a shared program as it stands for everyone, a game playing itself. Every name in the code leads somewhere. `d.big` goes to `big` in the cartridge `d` stands for, `p.send` goes to the `m()` of the program `p` stands for, and a name of the program's own is lit wherever it's used, with a line at the foot saying which other programs use it and how often. From there a program can be opened, remixed, or started from: the line that brings it into another program is given, with what it then offers.

None of this is kept anywhere. It's read off the cartridges each time: the lines come from the machine's own account of what each cartridge is built from, and the names from a small reader on the page's side (`src/read.ts`), which `npm test` checks against the machine on every launch cartridge. That reader decides nothing about what a program does.

The console alone is built too, as `out/console.html`.

## The door for machines

`out-cli/` is the same computer with no page: one script for Node (`laft.mjs`, from `src/cli.ts`) with the machine's file beside it. `CLI.md` is its own read-me, and goes out with it.

```
laft list [words]             every program on the network
laft read <program>           its code, what it builds on, what builds on it, and the line that brings it into yours
laft state <program>          a shared program as it stands for everyone, worked out here
laft look <program>           its face, as a person sees it: the page it says in words, as text
laft try <file>               check a program and run it here; nothing is posted
laft post <file> --title T    put it on the network, for good (--remix <program>, or --newer <program> for one of your own)
laft send <program> [values]  send a shared program a message, for good
laft key                      the key this machine posts with, and how many posts it can make
laft guide                    eight steps, from one line to a program everyone shares
laft language                 the language, on one page
```

It decides nothing. It reads the same records as the page (every writer proven first), finds and checks the same machine by its fingerprint (`engine.ts`, from the copy beside the script or from the network's memory), and has that machine work everything out, so `laft state` comes to the same state and the same seal as any page. What it reads, and how far each shared program had been worked out, is kept in files under `~/.laft/kept` (`src/keptfile.ts`), where the page uses the browser's database.

It posts with a key of its own, made on the machine it runs on and kept in `~/.laft/key`. That key starts with nothing, and the script never takes a free start: those are left for people. `npm test` runs it against the pretend network: listing, reading, state carried on between runs, trying, posting, sending, and that the page of the language names every one of the machine's own functions.

It's on npm as `laft-cli`, with `laft` as its command: `npx laft-cli list`, or `npm install -g laft-cli` and then `laft list`. (npm keeps the bare name `laft` back as too close to others.) `out-cli/` is what's published.

## On the network

- **Cartridges** are records under `laft.programs.<the machine's fingerprint>`: `5c1|title|parent|pages|code…`. The code runs on to more pages when it's longer than one record (`5c1+|first page's id|page|…`, up to eight). A cartridge's id is its first page's record id, and `parent` is the cartridge it was forked from.
- **Scores** are records under `laft.scores`: `5s1|cartridge|seed block|frames|score|pages|inputs…`. The inputs are the buttons held on every frame. The seed block's hash seeds the game's dice, and it must be a block from no more than 90 blocks before the score was written, so nobody can hunt for lucky dice. Every browser plays the cartridge again with those buttons and that seed, and keeps the score only if it ends on that frame with exactly that score.
- **Messages** to shared programs are records under `laft.m.<16 hex>`, described above.
- Cartridges and messages are read whole, from their first record (`src/history.ts`, the reader Fathom uses), and kept in the browser as they settle, so the shelf never forgets an old cartridge and a program never loses a message.
- **A first visit proves every record** (it's exactly these bytes, in a block under the network's proof-of-work, written by whoever spent the coin), twelve at a time, with one question to the node for each transaction; until that's done the page says "Reading the network." What has settled is kept, so a later visit only proves what's new. The block hashes the checking starts from (`vendor/kit/anchors.json`, one every thousand blocks) are worth bringing up to date now and then: a visitor checks every header past the newest one.
- Writing takes one post per record. Reading and playing are free.
- **A newcomer's first writes are free**, the way they are in the games. On the web, a key that has never held anything takes a free start when its owner starts to write: when the place a program is written is opened, or a program first asks to send. Only reading never takes one, so what's left for newcomers goes to those who write. It comes from Laft's own pool (`laft.welcome`) and then the one every app shares (`csd.welcome`); anyone can leave invites in either. Sending before it has landed waits for it and then goes through by itself. Under Doorway, Doorway welcomes its own key. When what someone had is used up the page says so in plain words, and under Doorway its window comes forward to add more.
- Away from the network (a preview, or opened outside Doorway), what you publish is kept in this browser, the dice come from the clock, and a "block" is five seconds.

## The launch library

Besides the seven shared programs there's one part (`carts/parts/big.laft`, above) and eleven games, in `carts/`: Snake, Flap, Breakout, Rocks, Downhill, Kraken, Lander, Pong, Life, Plasma and Warp. Most fit in one record; Rocks and Kraken run to two. They start in the launch library, and anyone can put one on the network from the console (*Put it on the network*), after which its scores count.

## Build and publish

```
npm install
npm run build        # makes out/ and out-cli/ (and src/library.gen.ts from carts/)
npm test             # the language, its sandbox, replays, records, shared programs, the page's reader, the machine, the network side, and the command line
npm run machine      # makes a NEW machine from src/rule.ts (only before launch, or on purpose)
node build.mjs --standin   # makes out-standin/: no network, pretend people (see below)
```

In Doorway, choose *Publish a site*, pick `out/`, and name it (for example `512`).

**Nothing from anyone else.** `out/` is everything the site is: no page asks another site for anything. Its lettering is kept with it (`fonts/`: Inter, Fraunces, IBM Plex Mono and Silkscreen, under the SIL Open Font License, with which letters are in which file so a browser fetches only what a page needs). The only place a page reaches is a node of the network. The player goes without lettering of its own and uses the reader's.

**The stand-in.** `node build.mjs --standin` builds the same pages with no network behind them, for showing how it goes: `src/standin.on.ts` takes the place of `src/standin.ts`, the five shared programs are "published" by pretend people, and those people go on sending messages while you watch, a block every five seconds. It says so on the page. None of that code is in the real build, and `out-standin/` isn't for publishing.

## Where it goes next

- **Shared starting points:** where a program has got to, written to the network and agreed on, so opening an old, busy program doesn't mean running its whole history.
- **Cartridges that read the shared memory:** a cartridge that can read other topics, such as Landfall's claims or Commonplace's notes, in a frozen order.
- **A world made of programs:** a shared world where anything anyone places can be a cartridge.
