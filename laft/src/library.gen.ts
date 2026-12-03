// made by build.mjs from carts/
export const LIBRARY: { title: string; code: string }[] = [
 {
  "title": "Garden",
  "code": "n=32 a=arr(n*n,0)g=64\nfor(i=0;i<150;i++)a[flr(rnd(n*n))]=[8,9,10,11,12,13,14,15,7,6,3][flr(rnd(11))]\nx=16 y=16\nm(x,y,k,j){x=flr(x)y=flr(y)k=[8,9,10,11,12,13,14,15,7,6,3][who()%11]\nfor(j=0;j<5;j++)a[((y+[0,0,1,1,2][j])%n+n)%n*n+((x+[1,2,0,1,1][j])%n+n)%n]=k\ng=64}\nb(p,q,i,j,c,k,v,s){if(g<1)return\ng-=1 s=arr(n*n,0)\nfor(q=0;q<n;q++)for(p=0;p<n;p++){c=0\nfor(j=-1;j<2;j++)for(i=-1;i<2;i++){v=a[(q+j+n)%n*n+(p+i+n)%n]if(v){c+=1 k=v}}\nv=a[q*n+p]\nif(v){if(c==3||c==4)s[q*n+p]=v}else if(c==3)s[q*n+p]=k}\na=s}\nf(){d=btn(0)+btn(1)+btn(2)+btn(3)?d+1:0\nif(d==1||d>9&&d%2<1){x=(x+btn(1)-btn(0)+n)%n y=(y+btn(3)-btn(2)+n)%n}\ncls(0)for(i=0;i<n*n;i++)if(a[i])rect(i%n*4,flr(i/n)*4,3,3,a[i])\nif(t()%16<10)box(x*4-1,y*4-1,5,5,7)\nrect(0,127,g*2,1,5)\nif(btnp(4))send(x,y)}"
 },
 {
  "title": "Wall",
  "code": "n=32 p=arr(n*n,1)\nfor(i=0;i<n*n;i++){y=flr(i/n)x=i%n\np[i]=y>23?3:[1,1,2,2,13,14,15,9][flr(y/3)]\nif((x-22)*(x-22)+(y-17)*(y-17)<30&&y<24)p[i]=10}\nx=16 y=12 c=7\nm(x,y,c){x=flr(x)y=flr(y)if(x>=0&&x<n&&y>=0&&y<n)p[y*n+x]=c&15}\nf(){d=btn(0)+btn(1)+btn(2)+btn(3)?d+1:0\nif(d==1||d>9&&d%2<1){x=(x+btn(1)-btn(0)+n)%n y=(y+btn(3)-btn(2)+n)%n}\nif(btnp(5))c=(c+1)%16\nfor(i=0;i<n*n;i++)rect(i%n*4,flr(i/n)*4,4,4,p[i])\nif(t()%16<10){rect(x*4,y*4,4,4,c)box(x*4-1,y*4-1,6,6,7)}\nif(btnp(4))send(x,y,c)}"
 },
 {
  "title": "Pet",
  "code": "h=20 z=0 k=0 w=11\nm(){if(z)h=70\nz=0 h=max(0,h-30)k+=1 w=[8,9,10,11,12,14,15][who()%7]}\nb(){if(!z){h+=1 if(h>99)z=1}}\nf(){cls(1)u=z?0:flr(sin(t()/50)*2)e=z?0:h>70?1:2\nrect(0,100,128,28,2)\ncirc(44,46+u,10,w)circ(84,46+u,10,w)circ(64,70+u,28,w)\nrect(51,62+u-e,6,e*2+1,0)rect(72,62+u-e,6,e*2+1,0)\nif(z)text(\"Z\",102,30-flr(t()/9)%10,7)\nelse if(h<50){line(57,80+u,64,85+u,0)line(64,85+u,71,80+u,0)}\nelse circ(64,83+u,h>70?4:2,0)\nbox(13,112,102,7,6)rect(14,113,100-h,5,11)\ntext(k,2,2,6)\nif(btnp(4))send()}"
 },
 {
  "title": "Notes",
  "code": "// notes: anyone can add a line. The last 200 are kept\nl=[] w=[]\nm(s){if(len(s)){l[len(l)]=s w[len(w)]=who()\nif(len(l)>200){del(l,0)del(w,0)}}}\nf(i,s){head(\"Notes\")\nfor(i=0;i<len(l);i++)row(l[i],name(w[i]))\ns=field(\"Add a line\")\nif(button(\"Add\")&&len(s))send(s)}"
 },
 {
  "title": "Counter",
  "code": "n=0 w=7\nm(){n+=1 w=[8,9,10,11,12,14,15][who()%7]}\nf(){cls(1)s=\"\"+n k=len(s)*4-1\ntext(s,0,0,7)\nfor(y=0;y<5;y++)for(x=0;x<k;x++)if(pget(x,y)==7)rect(64-k*4+x*8,44+y*8,8,8,w)\nrect(0,0,k,5,1)\nif(t()%40<28)text(\"A: ONE MORE\",42,112,6)\nif(btnp(4))send()}"
 },
 {
  "title": "Sign-up sheet",
  "code": "// a sign-up sheet: one name against each day, and a clean sheet every week\nd=[\"Monday\",\"Tuesday\",\"Wednesday\",\"Thursday\",\"Friday\"]\np=arr(5,0) k=0\nm(i,j){j=flr(blk()/5040)if(j!=k){k=j p=arr(5,0)}\ni=flr(i)if(i>=0&&i<5&&!p[i])p[i]=who()}\nf(i,q){head(\"Who opens the shop this week\")\nfor(i=0;i<5;i++){q=flr(blk()/5040)==k?p[i]:0\nrow(d[i],q?name(q):\"nobody yet\")\nif(!q&&button(\"Take \"+d[i]))send(i)}}"
 },
 {
  "title": "Show of hands",
  "code": "// a show of hands: one each, and you can change yours\no=[\"Tea\",\"Coffee\",\"Neither\"] v=[] w=[]\nm(i,k){i=flr(i)if(i<0||i>2)return\nfor(k=0;k<len(w);k++)if(w[k]==who()){v[k]=i return}\nif(len(w)<5000){w[len(w)]=who() v[len(v)]=i}}\nf(i,k,n){head(\"Tea or coffee?\")\nfor(i=0;i<3;i++){n=0\nfor(k=0;k<len(v);k++)n+=v[k]==i\nrow(o[i],n)if(button(\"Choose \"+o[i]))send(i)}\nsay(len(w),\"so far\")}"
 },
 {
  "title": "Snake",
  "code": "s=[[8,8]]d=0 e=[1,0,-1,0]q=[0,1,0,-1]a=[4,4]g=0\nf(){for(i=0;i<4;i++)if(btnp(i)){j=[2,0,3,1][i]if((j+2)%4!=d)d=j}\nif(t()%4<1){x=(s[0][0]+e[d]+16)%16 y=(s[0][1]+q[d]+16)%16\nfor(i=1;i<len(s);i++)if(s[i][0]==x&&s[i][1]==y){over()beep(20,20)}\nb=[[x,y]]k=x==a[0]&&y==a[1]\nif(k){g+=1 score(g)a=[flr(rnd(16)),flr(rnd(16))]beep(60,3)}\nfor(i=0;i<len(s)-!k;i++)b[i+1]=s[i]\ns=b}\ncls(1)rect(a[0]*8+2,a[1]*8+2,4,4,8)\nfor(i=0;i<len(s);i++)rect(s[i][0]*8,s[i][1]*8,7,7,i?11:10)\ntext(g,3,3,7)}"
 },
 {
  "title": "Flap",
  "code": "y=64 v=0 p=128 h=50 g=0\nf(){cls(12)rect(0,122,128,6,4)v+=.25\nif(btnp(4)||btnp(2)){v=-3.2 beep(70,2)}\ny+=v p-=1.5\nif(p<-12){p=128 h=14+rnd(66)g+=1 score(g)beep(80,3)}\nrect(p,0,12,h,11)rect(p-1,h-4,14,4,3)rect(p,h+38,12,90,11)rect(p-1,h+38,14,4,3)\ncirc(30,y,4,10)pset(32,y-1,0)rect(25,y,4,2,9)\nif(y>118||y<0||p<34&&p>13&&(y-3<h||y+3>h+38)){over()beep(30,12)}\ntext(g,62,6,7)}"
 },
 {
  "title": "Breakout",
  "code": "x=52 a=64 b=100 u=1.2 v=-1.7 k=arr(40,1)g=0\nf(){cls(1)if(btn(0))x-=3 if(btn(1))x+=3 x=mid(0,x,104)\na+=u b+=v if(a<2||a>125)u=-u if(b<2)v=-v\nif(b>117&&b<122&&a>x-2&&a<x+26){v=-abs(v)u=(a-x-12)/7 beep(50,2)}\nif(b>130)over()\nfor(i=0;i<40;i++)if(k[i]){c=i%8*16 w=flr(i/8)*7+12 rect(c+1,w,14,5,8+flr(i/8))\nif(a>c&&a<c+16&&b>w&&b<w+6){k[i]=0 v=-v g+=1 score(g)beep(70+i,2)if(g>39)over()}}\nrect(x,119,24,3,7)circ(a,b,2,10)text(g,3,3,6)}"
 },
 {
  "title": "Rocks",
  "code": "x=64 y=64 a=0 u=0 w=0 r=[] s=[] g=0\nn(p,q,z){r[len(r)]=[p,q,rnd(2)-1,rnd(2)-1,z]}\nf(){cls(0)if(btn(0))a+=.02 if(btn(1))a-=.02\nif(btn(2)){u+=cos(a)*.08 w-=sin(a)*.08}\nx=(x+u+128)%128 y=(y+w+128)%128 u*=.99 w*=.99\nif(btnp(4)){s[len(s)]=[x,y,cos(a)*3,-sin(a)*3,40]beep(90,1)}\nif(!len(r))for(i=0;i<5;i++)n(rnd(128),0,8)\nfor(i=len(s)-1;i>=0;i--){b=s[i]b[0]+=b[2]b[1]+=b[3]b[4]-=1 pset(b[0],b[1],7)if(b[4]<0)del(s,i)}\nfor(i=len(r)-1;i>=0;i--){o=r[i]o[0]=(o[0]+o[2]+128)%128 o[1]=(o[1]+o[3]+128)%128 ring(o[0],o[1],o[4],6)\nif(abs(o[0]-x)+abs(o[1]-y)<o[4])over()\nfor(j=len(s)-1;j>=0;j--)if(abs(s[j][0]-o[0])+abs(s[j][1]-o[1])<o[4]+1){del(s,j)del(r,i)g+=1 score(g)beep(40,4)if(o[4]>3){n(o[0],o[1],o[4]/2)n(o[0],o[1],o[4]/2)}break}}\nline(x+cos(a)*5,y-sin(a)*5,x-cos(a+.4)*4,y+sin(a+.4)*4,10)line(x+cos(a)*5,y-sin(a)*5,x-cos(a-.4)*4,y+sin(a-.4)*4,10)text(g,3,3,7)}"
 },
 {
  "title": "Downhill",
  "code": "x=64 v=0 g=0 o=[] m=1\nf(){cls(7)m+=.002 if(btn(0))v-=.25 if(btn(1))v+=.25 v*=.9 x=mid(4,x+v,124)\nif(t()%12<1)o[len(o)]=[rnd(116)+6,132,rnd(1)<.3]\nfor(i=len(o)-1;i>=0;i--){p=o[i]p[1]-=2*m\nif(p[2]){rect(p[0]-12,p[1],3,4,8)rect(p[0]+9,p[1],3,4,12)if(abs(p[1]-30)<2&&abs(p[0]-x)<10){g+=5 score(g)beep(80,2)}}\nelse{line(p[0],p[1]-6,p[0]-4,p[1]+2,3)line(p[0],p[1]-6,p[0]+4,p[1]+2,3)rect(p[0],p[1]+2,1,2,4)\nif(abs(p[1]-30)<3&&abs(p[0]-x)<4){over()beep(10,20)}}\nif(p[1]<-10)del(o,i)}\ng+=m/10 score(flr(g))rect(x-2,26,5,7,9)line(x-3,33,x+3,33,1)text(flr(g),3,3,1)}"
 },
 {
  "title": "Kraken",
  "code": "x=64 g=0 k=[] b=[rnd(110)+8,0]\nf(){cls(1)for(i=0;i<9;i++)line(0,i*16+t()%16,128,i*16+t()%16,3)\nif(btn(0))x-=1.6 if(btn(1))x+=1.6 x=mid(6,x,122)\nb[1]+=.8 rect(b[0]-3,b[1]-3,6,6,4)if(b[1]>130)b=[rnd(110)+8,0]\nif(abs(b[0]-x)<7&&abs(b[1]-100)<7){g+=1 score(g)beep(70,3)b=[rnd(110)+8,0]}\nif(t()%50<1)k[len(k)]=[rnd(120)+4,0]\nfor(i=len(k)-1;i>=0;i--){q=k[i]q[1]+=1 h=sin(q[1]/40)*34\nfor(j=0;j<h;j+=3)circ(q[0]+sin(j/30+t()/40)*3,128-j,3-j/18,8)\nif(h>4&&abs(q[0]-x)<6&&128-h<104){over()beep(10,30)}if(q[1]>80)del(k,i)}\nrect(x-5,100,11,4,4)line(x,92,x,100,7)rect(x+1,93,5,5,7)text(g,3,3,10)}"
 },
 {
  "title": "Lander",
  "code": "x=20 y=10 u=1 v=0 e=99 p=40+rnd(60)g=0\nf(){cls(0)for(i=0;i<128;i+=8)pset((i*37)%128,(i*11)%60,6)\nv+=.03 if(btn(0)&&e>0){u-=.04 e-=.2}if(btn(1)&&e>0){u+=.04 e-=.2}\nif((btn(2)||btn(4))&&e>0){v-=.08 e-=.5 circ(x,y+6,1+rnd(2),9)beep(20,1)}\nx+=u y+=v rect(0,118,128,10,5)rect(p,116,20,2,10)\nrect(x-3,y-3,7,5,7)line(x-4,y+3,x-5,y+5,6)line(x+4,y+3,x+5,y+5,6)\ntext(\"FUEL \"+flr(e),3,3,6)\nif(y>113){if(x>p&&x<p+20&&v<1.2&&abs(u)<1){g=flr(e)+100 text(\"LANDED!\",50,60,11)beep(80,20)}else{text(\"CRASHED\",50,60,8)beep(10,20)}score(g)over()}}"
 },
 {
  "title": "Pong",
  "code": "a=50 c=50 x=64 y=64 u=1.5 v=1 g=0 h=0\nf(){cls(1)if(btn(2))a-=3 if(btn(3))a+=3 a=mid(0,a,104)\nc+=mid(-1.6,y-c-12,1.6)x+=u y+=v if(y<1||y>126)v=-v\nif(x<7&&y>a&&y<a+24){u=abs(u)*1.05 v=(y-a-12)/6 beep(60,2)}\nif(x>120&&y>c&&y<c+24){u=-abs(u)beep(50,2)}\nif(x<0){h+=1 x=64 u=1.5 beep(20,8)}if(x>128){g+=1 score(g)x=64 u=-1.5 beep(80,8)}\nif(h>4)over()\nfor(i=0;i<128;i+=8)rect(63,i,2,4,5)\nrect(3,a,3,24,7)rect(122,c,3,24,8)rect(x-1,y-1,3,3,10)text(g,50,4,7)text(h,74,4,8)}"
 },
 {
  "title": "Life",
  "code": "n=32 a=arr(n*n,0)for(i=0;i<n*n;i++)a[i]=rnd(1)<.3\nf(){if(btnp(4))for(i=0;i<n*n;i++)a[i]=rnd(1)<.3\nif(t()%3<1){b=arr(n*n,0)for(y=0;y<n;y++)for(x=0;x<n;x++){c=0\nfor(j=-1;j<2;j++)for(i=-1;i<2;i++)c+=a[(y+j+n)%n*n+(x+i+n)%n]\nc-=a[y*n+x]b[y*n+x]=c==3||c==2&&a[y*n+x]}a=b}\ncls(1)for(i=0;i<n*n;i++)if(a[i])rect(i%n*4,flr(i/n)*4,3,3,11)}"
 },
 {
  "title": "Plasma",
  "code": "f(){u=t()/90\nfor(y=0;y<128;y+=4)for(x=0;x<128;x+=4){\nv=sin(x/90+u)+sin(y/70-u)+sin((x+y)/110+u*2)+sin(sqrt((x-64)*(x-64)+(y-64)*(y-64))/50-u)\nrect(x,y,4,4,[1,2,14,8,9,10,15,7,12,13,1][flr((v+4)*1.3)])}}"
 },
 {
  "title": "Warp",
  "code": "s=arr(90,0)for(i=0;i<90;i++)s[i]=[rnd(2)-1,rnd(2)-1,rnd(1)]\nf(){cls(0)k=btn(4)?.03:.008\nfor(i=0;i<90;i++){o=s[i]o[2]-=k if(o[2]<.02){o[0]=rnd(2)-1 o[1]=rnd(2)-1 o[2]=1}\np=64+o[0]/o[2]*40 q=64+o[1]/o[2]*40 c=o[2]<.3?7:o[2]<.6?6:5\nline(p,q,64+o[0]/(o[2]+k*3)*40,64+o[1]/(o[2]+k*3)*40,c)}\ntext(\"HOLD A\",52,120,5)}"
 },
 {
  "title": "Big",
  "code": "// BIG: letters and numbers at any size. In another cartridge: d.big(what,x,y,size,colour)\nbig(s,x,y,k,c,i,w,q){s=\"\"+s w=len(s)*4 q=arr(w*5,0)\nfor(i=0;i<w*5;i++)q[i]=pget(i%w,flr(i/w))\nrect(0,0,w,5,0)text(s,0,0,7)\nfor(i=0;i<w*5;i++)q[i]+=(pget(i%w,flr(i/w))==7)*16\nfor(i=0;i<w*5;i++)pset(i%w,flr(i/w),q[i]%16)\nfor(i=0;i<w*5;i++)if(q[i]>15)rect(x+i%w*k,y+flr(i/w)*k,k,k,c)\nreturn w*k}\nf(){cls(1)big(\"BIG\",10,14,9,10)big(flr(t()/30),10,70,6,12)big(\"ANY SIZE\",10,112,2,6)}"
 }
];
