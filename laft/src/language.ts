// The language, for whoever writes a program without the page's manual beside them. (test/cli.test.ts
// checks that every one of the machine's own functions is named here.) The command line prints it, and
// the front shows it beside the place where programs are written.
export const LANGUAGE = `Laft, the language, on one page.

A program is text: up to 8 records of 512 bytes. It draws on a screen of 128 by 128 dots in 16 colours
(0 to 15), and it has six buttons: 0 left, 1 right, 2 up, 3 down, 4 A, 5 B.

  x=64 y=64            top-level code runs once, when the program starts
  f(){                 f() runs 30 times a second, and draws the screen
    cls(1)
    if(btn(0))x-=2
    if(btn(1))x+=2
    circ(x,y,4,10)
  }

Every variable is global, except a function's parameters. Parameters that aren't passed start at 0, so
extra ones work as locals: f(a,i,j). Values are numbers, strings and arrays: a=[1,2] and a[len(a)]=3.
Reading past the end of an array gives 0. Statements: = += -= *= /= %= ++ --, if and else, while,
for(;;), break, continue, return, { }, and name(a,b){ } to make a function. Semicolons are optional.
A note starts with //.

  Drawing   cls(c)  pset(x,y,c)  pget(x,y)  rect(x,y,w,h,c)  box(x,y,w,h,c)  circ(x,y,r,c)  ring(x,y,r,c)
            line(x0,y0,x1,y1,c)  text(s,x,y,c), in capitals 3 dots by 5  cam(x,y), which moves the camera
  Buttons   btn(i), held  btnp(i), just pressed
  Numbers   rnd(n)  flr(n)  ceil(n)  abs(n)  sgn(n)  min(a,b)  max(a,b)  mid(a,b,c)  sqrt(n)
            sin(t)  cos(t)  atan2(y,x): an angle is a part of a turn, so 0.25 is a right angle
  Arrays    len(a)  arr(n,v), a new one of n values  del(a,i), which takes one out
  Text      "a"+"b" joins, and len(s) counts  sub(s,i,n), n letters from the i-th (the first is 0)
            ord(s), a letter's number  chr(n), the letter for a number  num(s), a number read from text
  A game    t(), the frames so far  score(n)  over(), which ends it  beep(note,frames,wave)

f() makes the program's face, and a face can be words as well as dots. A program that only says words
is shown as a page of real text, with fields to type in and buttons to press, and reads the same from a
command line (laft look). One that draws as well shows both.

  head(s)        a heading                 say(a,b,…)     a line of words
  row(a,b,…)     a row of a table: rows that follow each other line up
  field(label)   a place to type: it gives back what's typed there
  button(label)  a button: it gives back 1 on the frame after it's pressed
  name(n)        a person's name, from the number who() gives for them

  l=[]
  m(s){if(len(s))l[len(l)]=s}
  f(i,s){head("A list")for(i=0;i<len(l);i++)say(l[i])
  s=field("Add a line")if(button("Add")&&len(s))send(s)}

A program with m() or b() is a shared program: one program for everyone.

  n=0
  m(a){n+=a}           m(a,b,…) runs for every message anyone sends it, in the same order on every machine
  b(){}                b() runs once for every block (leave it out unless something has to happen by itself)
  f(){cls(1)text(n,60,60,7)if(btnp(4))send(1)}

Its top-level code runs once, in the block it's posted in. After that only messages and blocks change
it. f() draws it but only looks: whatever f() changes is put back. send(a,b,…) asks whoever is looking
to send a message: up to 8 numbers and strings. In m() and b() there's no screen and there are no
buttons, rnd() gives the same dice on every machine, and each call gets only so many steps.
  who()    in m(): who sent the message, as a number (at the start: who posted the program)
  me()     in f(): who is looking
  blk()    the block's number        t()  in m() and b(): blocks since the program began
  typed()  in f(): the line typed under the screen

A program can build on others. laft read <program> gives the line for any of them.

  use d="3fa91c20b7e4"   an older program's code, under a name: d.big(…) calls its function, d.x is its
                         variable. Its top-level code runs before yours, and its names never meet yours.
                         Up to 256 programs, 16 deep. One brought in twice, by any road, is one copy.
  see g="81c0de55aa07"   a shared program as it stands for everyone: g.a can be read and never changed,
                         and g.send(…) asks to send it a message. It's seen as it stood a block ago.
                         Up to 32 can be seen.`;
