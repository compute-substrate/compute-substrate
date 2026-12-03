// What there is to learn, as plain data: the guide's steps and every word of the language. The front
// shows them (learn.ts), the command line prints them (laft guide), and the tests run every piece of
// code in here and check the words against the machine's own table, so none of it can go stale. And
// since the machine never changes, neither does what's written here.

export type Step = { id: string; title: string; says: string; code: string; needs?: "seen" };
// (where a step stands on a program that's on the network, this is where its id goes)
export const SEEN = "SEEN-PROGRAM";

export const GUIDE: Step[] = [
  { id: "say", title: "Say something",
    says: "A program's face is f(). The machine runs it thirty times a second, and head and say put words on it.",
    code: `f(){head("Hello")\nsay("This is a program.")}` },
  { id: "remember", title: "Remember something",
    says: "Code outside a function runs once, when the program starts. What it sets is remembered from then on. A button gives 1 when it's pressed.",
    code: `n=0\nf(){head("Count")\nsay(n)\nif(button("One more"))n+=1}` },
  { id: "share", title: "Share it",
    says: "Give it m() and it's one program for everyone. m() runs once for every message anyone sends it, in the same order on every machine, so everyone ends up with the same n. From here on f() only looks: to change anything, it asks to send a message.",
    code: `n=0\nm(){n+=1}\nf(){head("Count")\nsay(n)\nif(button("One more"))send()}` },
  { id: "type", title: "Let people type",
    says: "A field gives back what's typed in it, and a message can carry that. The extra names in f(i,s) start at 0 and belong to the function: that's how it gets variables of its own.",
    code: `l=[]\nm(s){if(len(s))l[len(l)]=s}\nf(i,s){head("A list")\nfor(i=0;i<len(l);i++)say(l[i])\ns=field("Add a line")\nif(button("Add")&&len(s))send(s)}` },
  { id: "who", title: "Know who",
    says: "In m(), who() is whoever sent the message, as a number, and name() turns that into a name. It's enough for one each: one vote, one seat, one turn.",
    code: `w=[]\nm(i){for(i=0;i<len(w);i++)if(w[i]==who())return\nw[len(w)]=who()}\nf(i){head("Who's here")\nfor(i=0;i<len(w);i++)say(name(w[i]))\nif(button("I'm here"))send()}` },
  { id: "stand", title: "Build on another program", needs: "seen",
    says: "One line brings in a shared program as it stands for everyone. What it holds can be read and never changed. Every program's page gives its line.",
    code: `see h="${SEEN}"\nf(){head("Hands so far")\nsay(len(h.w),"people have chosen")}` },
  { id: "draw", title: "Or draw",
    says: "A face can be a picture as well: 128 by 128 dots, 16 colours, and six buttons to play it with in 512.",
    code: `x=64 d=1\nf(){cls(1)\nx+=d\nif(x<8||x>120)d=-d\ncirc(x,64,6,10)\ntext("LAFT",56,100,7)}` },
  { id: "post", title: "Post it",
    says: "Write it under New program, where it runs beside you as you type. Posting takes one post for every 512 bytes, and then it's there for good: nobody can change it or take it away, you included. To fix one, post a newer version of it.",
    code: "" },
];

// ---- the language: every word the machine has, in groups, each group with something to run ----
export type Word = { sig: string; says: string };
export type Group = { id: string; title: string; says?: string; words: Word[]; code?: string };

// (the three functions a program writes itself, which the machine calls)
export const YOURS: Word[] = [
  { sig: "f()", says: "the program's face: run thirty times a second" },
  { sig: "m(a,b,…)", says: "run once for every message anyone sends it. Having one makes it a shared program" },
  { sig: "b()", says: "run once for every block. Leave it out unless something has to happen by itself" },
];

export const BASICS = "Every variable is global, except a function's parameters. Parameters that aren't passed start at 0, so extra ones work as variables of the function's own: f(a,i,j). Values are numbers, text and arrays: a=[1,2] and a[len(a)]=3. Reading past the end of an array gives 0. There's = += -\u2060= *= /= %= ++ and -\u2060-, if and else, while, for(;;), break, continue and return, and name(a,b){ } makes a function. Semicolons are optional. A note starts with //. A name of your own can't be one of the machine's words: t, row and name are taken.";

export const WORDS: Group[] = [
  { id: "page", title: "Words on a page", words: [
    { sig: "head(s)", says: "a heading" },
    { sig: "say(a,b,…)", says: "a line of words" },
    { sig: "row(a,b,…)", says: "a row of a table: rows that follow each other line up" },
    { sig: "field(label)", says: "a place to type: it gives back what's typed there" },
    { sig: "button(label)", says: "a button: it gives back 1 on the frame after it's pressed" },
    { sig: "name(n)", says: "a person's name, from the number who() gives for them" },
  ], code: `f(i,s){head("Squares")\nfor(i=1;i<5;i++)row(i,i*i)\ns=field("Your name")\nif(len(s))say("Hello,",s)}` },
  { id: "shared", title: "Shared programs", says: "In m() and b() there's no screen and there are no buttons, rnd() gives the same dice on every machine, and each call gets only so many steps. Whatever f() changes is put back.", words: [
    { sig: "send(a,b,…)", says: "in f(): asks whoever is looking to send a message, of up to 8 numbers and pieces of text" },
    { sig: "who()", says: "in m(): who sent the message, as a number. At the start: who posted the program" },
    { sig: "me()", says: "in f(): who is looking" },
    { sig: "blk()", says: "the block's number" },
    { sig: "typed()", says: "in f(): the line typed under the screen, in 512" },
  ], code: `n=0 l=0\nm(a){n+=a l=who()}\nf(){head("Total")\nsay(n)\nif(n)say("Last from",name(l))\nif(button("Add 5"))send(5)}` },
  { id: "draw", title: "Drawing", says: "The screen is 128 by 128 dots, in 16 colours numbered 0 to 15.", words: [
    { sig: "cls(c)", says: "clears the screen to one colour" },
    { sig: "pset(x,y,c)", says: "one dot" },
    { sig: "pget(x,y)", says: "the colour of a dot" },
    { sig: "rect(x,y,w,h,c)", says: "a filled rectangle" },
    { sig: "box(x,y,w,h,c)", says: "the outline of one" },
    { sig: "circ(x,y,r,c)", says: "a filled circle" },
    { sig: "ring(x,y,r,c)", says: "the outline of one" },
    { sig: "line(x0,y0,x1,y1,c)", says: "a line" },
    { sig: "text(s,x,y,c)", says: "words, in capitals 3 dots by 5" },
    { sig: "cam(x,y)", says: "moves the camera: everything drawn after it is shifted" },
  ], code: `f(i){cls(1)\nfor(i=0;i<16;i++)rect(i*8,0,8,8,i)\ncirc(40,56,12,8)ring(88,56,12,11)\nbox(20,86,88,20,7)text("DOTS",56,94,7)\nline(0,127,127,112,12)}` },
  { id: "buttons", title: "Buttons", says: "Six of them: 0 left, 1 right, 2 up, 3 down, 4 A, 5 B.", words: [
    { sig: "btn(i)", says: "1 while it's held" },
    { sig: "btnp(i)", says: "1 on the frame it's pressed" },
  ], code: `x=60 y=60\nf(){cls(1)\nif(btn(0))x-=1\nif(btn(1))x+=1\nif(btn(2))y-=1\nif(btn(3))y+=1\nrect(x,y,8,8,10)}` },
  { id: "numbers", title: "Numbers", says: "An angle is a part of a turn, so 0.25 is a right angle.", words: [
    { sig: "rnd(n)", says: "a number picked at random, from 0 up to n" },
    { sig: "flr(n)", says: "rounded down" },
    { sig: "ceil(n)", says: "rounded up" },
    { sig: "abs(n)", says: "without its sign" },
    { sig: "sgn(n)", says: "its sign: -1, 0 or 1" },
    { sig: "min(a,b)", says: "the smaller" },
    { sig: "max(a,b)", says: "the larger" },
    { sig: "mid(a,b,c)", says: "the middle one of three" },
    { sig: "sqrt(n)", says: "the square root" },
    { sig: "sin(t)", says: "the sine of an angle" },
    { sig: "cos(t)", says: "the cosine" },
    { sig: "atan2(y,x)", says: "the angle of a direction" },
  ], code: `f(){head("Numbers")\nrow("flr(7.8)",flr(7.8))\nrow("mid(1,9,5)",mid(1,9,5))\nrow("max(3,4)",max(3,4))\nrow("sqrt(81)",sqrt(81))}` },
  { id: "arrays", title: "Arrays", words: [
    { sig: "len(a)", says: "how many values it has. For text, how many letters" },
    { sig: "arr(n,v)", says: "a new one of n values, each of them v" },
    { sig: "del(a,i)", says: "takes the i-th out (the first is 0)" },
  ], code: `a=arr(3,7)\na[len(a)]=9\ndel(a,0)\nf(i){head("An array")\nfor(i=0;i<len(a);i++)row(i,a[i])}` },
  { id: "text", title: "Text", says: "\"a\"+\"b\" joins two pieces, and a piece of text is 256 letters at most.", words: [
    { sig: "sub(s,i,n)", says: "n letters of it, from the i-th (the first is 0)" },
    { sig: "ord(s)", says: "its first letter's number" },
    { sig: "chr(n)", says: "the letter for a number" },
    { sig: "num(s)", says: "the number written in it" },
  ], code: `s="laft"\nf(){head("Text")\nrow("sub(s,1,2)",sub(s,1,2))\nrow("ord(s)",ord(s))\nrow("chr(76)",chr(76))\nrow("num of 12, and 1",num("12")+1)}` },
  { id: "game", title: "A game", words: [
    { sig: "t()", says: "the frames so far. In m() and b(): the blocks since the program began" },
    { sig: "score(n)", says: "sets the score" },
    { sig: "over()", says: "ends the game" },
    { sig: "beep(note,frames,wave)", says: "a sound" },
  ], code: `f(){cls(1)\ntext(flr(t()/30),60,60,7)\nif(t()>150){score(5)over()}}` },
];

// standing on other programs: two lines, not functions
export const OTHERS: Word[] = [
  { sig: `use d="3fa91c20b7e4"`, says: "another program's code, under a name: d.big(…) calls its function and d.x is its variable. Its own code runs before yours, and its names never meet yours. Brought in twice, by any road, it's one copy" },
  { sig: `see g="81c0de55aa07"`, says: "a shared program as it stands for everyone: g.a can be read and never changed, and g.send(…) asks to send it a message. It's seen as it stood a block ago" },
];

// the guide as plain text, for a terminal
export function guideText(): string {
  return ["Laft: a guide. Each step is a whole program. Try one with: laft try <file>", "",
    ...GUIDE.flatMap((s, i) => [`${i + 1}. ${s.title}`, s.says, ...(s.code ? ["", ...s.code.replace(SEEN, "<the start of a shared program's id: laft read gives it>").split("\n").map(l => "    " + l)] : []), ""]),
    "The language, on one page: laft language"].join("\n");
}
