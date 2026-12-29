/* arm32 eBPF JIT vs interpreter, runtime operands (mmapable array map).
 * (atomics + tail calls variant) d=A, s=B, other tracked regs=C; op; store all regs + flag + mem.
 * Every program is loaded twice (jit=0, jit=1); load failures and jited length
 * are counted, so "0 mismatches" cannot hide programs that never ran. */
typedef unsigned int u32; typedef unsigned long long u64; typedef unsigned char u8;
void *memset(void*s,int c,unsigned n){u8*p=s;while(n--)*(volatile u8*)p++=(u8)c;return s;}
void *memcpy(void*d,const void*s,unsigned n){u8*a=d;const u8*b=s;while(n--)*(volatile u8*)a++=*b++;return d;}
static long sc(long n,long a,long b,long c,long d,long e,long f){
 register long r7 asm("r7")=n,r0 asm("r0")=a,r1 asm("r1")=b,r2 asm("r2")=c,r3 asm("r3")=d,r4 asm("r4")=e,r5 asm("r5")=f;
 asm volatile("svc #0":"+r"(r0):"r"(r7),"r"(r1),"r"(r2),"r"(r3),"r"(r4),"r"(r5):"memory");return r0;}
static void out(const char*s){u32 n=0;while(s[n])n++;sc(4,1,(long)s,n,0,0,0);}
static void hex(u32 v){char b[9];for(int i=0;i<8;i++){u32 x=(v>>(28-4*i))&15;b[i]=x<10?'0'+x:'a'+x-10;}b[8]=0;out(b);}
static void kv(const char*k,u32 v){out(k);hex(v);}
struct insn{u8 code,regs;short off;int imm;};
#define I(c,d,s,o,i) (struct insn){(u8)(c),(u8)((s)<<4|(d)),(short)(o),(int)(i)}
static u32 attr[40]; static char lic[]="GPL"; static int jfd,mfd; static volatile u32*V;
static void jit(int on){sc(19,jfd,0,0,0,0,0);sc(4,jfd,(long)(on?"1":"0"),1,0,0,0);}
static int load(struct insn*p,int n){memset(attr,0,160);attr[0]=1;attr[1]=n;attr[2]=(u32)p;attr[4]=(u32)lic;return sc(386,5,(long)attr,128,0,0,0);}
static u32 info[64];
static u32 jlen(int fd){memset(attr,0,160);memset(info,0,256);attr[0]=fd;attr[1]=232;attr[2]=(u32)info;return sc(386,15,(long)attr,16,0,0,0)<0?0xffffffff:info[4];}
static u8 pkt[64];
static int run(int fd){memset(attr,0,160);attr[0]=fd;attr[2]=64;attr[4]=(u32)pkt;attr[8]=1;return sc(386,10,(long)attr,80,0,0,0);}

static const u32 OP[][2]={{0,0},{1,0},{0x80000000,0},{0xffffffff,0},{0xffffffff,0xffffffff},{0,0x80000000},{0xffffffff,0x7fffffff},{0,1},{0x9abcdef0,0x12345678}};
#define NV (sizeof(OP)/8)
static u32 fails,bugs;
static struct insn p[128];static int n;
static u32 rr;/* retval */
static int go(int fd){int r=run(fd);rr=attr[1];return r;}
static void e(struct insn i){p[n++]=i;}
static void ldmap(int r,int kind,int fd){e(I(0x18,r,kind,0,fd));e(I(0,0,0,0,0));}
/* ---------- atomics: checked against a reference computed here ---------- */
static u32 at_ld,at_rej,at_jit,at_run,at_bad;
static void atom(int sz,int imm){ /* sz: 0xc3 W, 0xdb DW, 0xcb H, 0xd3 B */
 static const u8 SR[]={0,1,2,6,7};u32 bad0=at_bad,rej=0,ld=0,jd=0,shown=0;
 for(int si=0;si<5;si++){int s=SR[si];if(imm==0xf1&&s==0)continue;
  n=0;ldmap(9,2,mfd);e(I(0x79,0,9,16,0));e(I(0x79,s,9,8,0));
  if(imm==0x100)e(I(sz,s,9,72,imm));else e(I(sz,9,s,72,imm));
  e(I(0x7b,9,0,24,0));e(I(0x7b,9,s,32,0));e(I(0xb7,0,0,0,0));e(I(0x95,0,0,0,0));
  int f[2];jit(0);f[0]=load(p,n);jit(1);f[1]=load(p,n);
  if(f[0]<0||f[1]<0){rej++;at_rej++;if(f[0]>=0||f[1]>=0){fails++;out("ATOM LOAD-ASYM\n");}
   if(!shown++){kv("  reject i=",f[0]);kv(" j=",f[1]);out("\n");}
   if(f[0]>=0)sc(6,f[0],0,0,0,0,0);if(f[1]>=0)sc(6,f[1],0,0,0,0,0);continue;}
  ld++;at_ld++;if(jlen(f[1])){jd++;at_jit++;}
  for(u32 a=0;a<NV;a++)for(u32 b=0;b<NV;b++)for(int c=0;c<2;c++)for(int m=0;m<2;m++){
   u64 A=(u64)OP[a][1]<<32|OP[a][0],B=(u64)OP[b][1]<<32|OP[b][0],C=c?A:0x5a5a1234c0ffee11ull;
   volatile u64*Q=(volatile u64*)V;Q[1]=B;Q[2]=C;Q[3]=Q[4]=0;Q[9]=A;
   if(go(f[m])<0)fails++;at_run++;
   u64 r0=C,rs=B,mem=A,msk=sz==0xdb?~0ull:sz==0xc3?0xffffffffull:sz==0xcb?0xffff:0xff;if(!s)r0=B;
   u64 old=A&msk,nw=old;int o=imm&0xf0;
   if(imm==0x100)rs=old;else if(imm==0x110)nw=B&msk;
   else if(imm==0xf1){nw=(r0&msk)==old?B&msk:old;r0=old;}
   else{if(imm==0xe1)nw=B&msk;else nw=(o==0?old+B:o==0x40?old|B:o==0x50?old&B:old^B)&msk;if(imm&1)rs=old;}
   mem=(A&~msk)|nw;if(!s)r0=rs;
   if(Q[3]!=r0||Q[4]!=rs||Q[9]!=mem){at_bad++;if(shown++<3){kv("  ATOM-DIFF mode=",m);kv(" s=r",s);kv(" A=",A>>32);hex(A);kv(" B=",B>>32);hex(B);
     kv(" r0=",Q[3]>>32);hex(Q[3]);kv(" exp ",r0>>32);hex(r0);kv(" rs=",Q[4]>>32);hex(Q[4]);kv(" exp ",rs>>32);hex(rs);kv(" mem=",Q[9]>>32);hex(Q[9]);kv(" exp ",mem>>32);hex(mem);out("\n");}}
  }
  sc(6,f[0],0,0,0,0,0);sc(6,f[1],0,0,0,0,0);}
 kv("ATOM code=",sz);kv(" imm=",imm);kv(" loaded=",ld);kv(" rej=",rej);kv(" jited=",jd);kv(" bad=",at_bad-bad0);out("\n");}
/* ---------- tail calls ---------- */
static int pa;static int fds[8],nf;static int mode;static u32 tc_ld;
static int mkpa(void){memset(attr,0,160);attr[0]=3;attr[1]=4;attr[2]=4;attr[3]=4;return sc(386,0,(long)attr,72,0,0,0);}
static int setpa(int k,int fd){u32 key=k,val=fd;memset(attr,0,160);attr[0]=pa;attr[2]=(u32)&key;attr[4]=(u32)&val;return sc(386,2,(long)attr,32,0,0,0);}
static int ld_(void){int f=load(p,n);if(f<0){fails++;kv("TC LOAD FAIL ",f);out("\n");return f;}
 u32 l=jlen(f);if((l!=0)!=mode||l==0xffffffff){fails++;kv("TC JITSTATE l=",l);out("\n");}tc_ld++;fds[nf++]=f;return f;}
static void hdr(void){n=0;e(I(0xbf,6,1,0,0));ldmap(9,2,mfd);}
static void inc(int off){e(I(0x61,2,9,off,0));e(I(0x07,2,0,0,1));e(I(0x63,9,2,off,0));}
static void tc(void){e(I(0xbf,1,6,0,0));ldmap(2,1,pa);e(I(0x85,0,0,0,12));}/* r3=index set before */
static void ret(int v){e(I(0xb7,0,0,0,v));e(I(0x95,0,0,0,0));}
static int target(void){hdr();e(I(0x61,2,6,0,0));e(I(0x63,9,2,32,0));inc(28);ret(0x77);return ld_();}
static void begin(int m){mode=m;nf=0;jit(m);pa=mkpa();if(pa<0)fails++;}
static void end(void){for(int i=0;i<nf;i++)sc(6,fds[i],0,0,0,0,0);sc(6,pa,0,0,0,0,0);}
static void clr(void){for(int i=6;i<26;i++)V[i]=0;}
static u32 S[2][24];
static void snap(int m,int rc){for(int i=6;i<26;i++)S[m][i-6]=V[i];S[m][20]=rc;S[m][21]=rr;}
/* words: 24=progs entered 28=target hit 48=fell through */
static void judge(const char*nm,u32 arg,u32 cnt,u32 hit,u32 fall,u32 rv){
 int d=0,x=0;for(int i=0;i<22;i++)if(S[0][i]!=S[1][i])d=1;
 for(int m=0;m<2;m++)if(S[m][20]||S[m][0]!=cnt||S[m][1]!=hit||S[m][6]!=fall||S[m][21]!=rv)x|=1<<m;
 if(d||x)bugs++;
 out(nm);kv(" arg=",arg);for(int m=0;m<2;m++){out(m?" | jit":" interp");kv(" cnt=",S[m][0]);kv(" hit=",S[m][1]);kv(" fall=",S[m][6]);kv(" ret=",S[m][21]);}
 out(d?"  DIFF":"  same");if(x&1)out(" INTERP!=EXPECTED");if(x&2)out(" JIT!=EXPECTED");out("\n");}
static void loop_self(int two){
 for(int m=0;m<2;m++){begin(m);int f=0;for(int k=0;k<=two;k++){hdr();inc(24);
   e(I(0x79,7,9,0,0));e(I(0x7b,10,7,-512,0));e(I(0x7b,10,7,-8,0));
   e(I(0xb7,3,0,0,two?!k:0));tc();inc(48);e(I(0x79,2,10,-512,0));e(I(0x7b,9,2,56,0));e(I(0x79,2,10,-8,0));e(I(0x7b,9,2,64,0));e(I(0x7b,9,7,80,0));ret(0x55);
   int g=ld_();if(!k)f=g;if(setpa(k,g))fails++;}
  clr();V[0]=0xdeadbeef;V[1]=0x01234567;int rc=go(f);snap(m,rc);end();}
 judge(two?"PINGPONG":"SELFLOOP",0,34,0,1,0x55);
 for(int m=0;m<2;m++)if(S[m][8]!=0xdeadbeef||S[m][9]!=0x01234567||S[m][10]!=0xdeadbeef||S[m][14]!=0xdeadbeef||S[m][15]!=0x01234567){fails++;kv("STACK/REG CORRUPT mode=",m);out("\n");}}
static void index_(void){static const u32 X[][3]={{0,0,0},{1,0,1},{3,0,0},{4,0,0},{5,0,0},{0x7fffffff,0,0},{0x80000000,0,0},{0xffffffff,0,0},{1,1,1},{4,1,0},{1,0xffffffff,1},{0xffffffff,0xffffffff,0}};
 for(u32 i=0;i<sizeof(X)/12;i++){for(int m=0;m<2;m++){begin(m);if(setpa(1,target()))fails++;
   hdr();inc(24);e(I(0x79,7,9,8,0));e(I(0x79,8,9,16,0));e(I(0x79,3,9,0,0));tc();inc(48);e(I(0x7b,9,7,56,0));e(I(0x7b,9,8,64,0));ret(0x55);int f=ld_();
   clr();V[0]=X[i][0];V[1]=X[i][1];V[2]=0x11111111;V[3]=0x22222222;V[4]=0x33333333;V[5]=0x44444444;int rc=go(f);snap(m,rc);end();
   if(!X[i][2]&&(S[m][8]!=0x11111111||S[m][9]!=0x22222222||S[m][10]!=0x33333333||S[m][11]!=0x44444444)){fails++;out("CALLEE-SAVED CORRUPT\n");}}
  if(X[i][1])kv("hi=",X[i][1]);judge(" INDEX",X[i][0],1,X[i][2],!X[i][2],X[i][2]?0x77:0x55);}}
/* N failing tail calls (idx: empty slot 0 or out of range 9), then a valid one */
static void nfail(const char*nm,int idx){static const int NN[]={0,1,32,33,34,40};
 for(int i=0;i<6;i++){for(int m=0;m<2;m++){begin(m);if(setpa(1,target()))fails++;hdr();inc(24);
   if(NN[i]){e(I(0xb7,7,0,0,0));int L=n;e(I(0xb7,3,0,0,idx));tc();e(I(0x07,7,0,0,1));e(I(0xa5,7,0,L-n-1,NN[i]));}
   e(I(0xb7,3,0,0,1));tc();inc(48);ret(0x55);int f=ld_();clr();int rc=go(f);snap(m,rc);end();}
  judge(nm,NN[i],1,1,0,0x77);}}
static void mixed(void){begin(1);int j=target();if(setpa(0,j))fails++;
 n=0;ldmap(9,2,mfd);e(I(0xb7,1,0,0,1));e(I(0xdb,9,1,72,0));ret(0);int f=load(p,n);u32 l=jlen(f);int r=setpa(1,f);
 kv("MIXED atomic-prog fd=",f);kv(" jited_len=",l);kv(" insert into jited array rc=",r);out(l==0&&r==-22?"  ok\n":"  UNEXPECTED\n");if(!(l==0&&r==-22))bugs++;sc(6,f,0,0,0,0,0);end();}
void _start(void){
 sc(21,(long)"proc",(long)"/proc",(long)"proc",0,0,0);
 jfd=sc(5,(long)"/proc/sys/net/core/bpf_jit_enable",1,0,0,0,0);
 memset(attr,0,160);attr[0]=2;attr[1]=4;attr[2]=104;attr[3]=1;attr[4]=1024;mfd=sc(386,0,(long)attr,72,0,0,0);
 V=(void*)sc(192,0,4096,3,1,mfd,0);
 kv("AT-START jfd=",jfd);kv(" mfd=",mfd);out("\n");if(jfd<0||mfd<0||(u32)V>0xfffff000)goto end;
 static const int IM[]={0,1,0x40,0x41,0x50,0x51,0xa0,0xa1,0xe1,0xf1,0x100,0x110};
 for(int i=0;i<12;i++){atom(0xc3,IM[i]);atom(0xdb,IM[i]);if(i>9){atom(0xd3,IM[i]);atom(0xcb,IM[i]);}}
 kv("ATOM-TOTAL loaded=",at_ld);kv(" rej=",at_rej);kv(" jited=",at_jit);kv(" runs=",at_run);kv(" BAD=",at_bad);out("\n");
 loop_self(0);loop_self(1);index_();nfail("OOB-THEN-VALID",9);nfail("EMPTY-THEN-VALID",0);mixed();
 kv("AT-TOTAL tc_loaded=",tc_ld);kv(" harness_fails=",fails);kv(" tc_bad_cases=",bugs);out("\n");
end: out("AT-DONE\n");sc(88,0xfee1dead,672274793,0x4321fedc,0,0,0);for(;;);
}
