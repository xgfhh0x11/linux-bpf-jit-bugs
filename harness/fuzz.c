/* In-guest random multi-instruction differential test: interpreter vs JIT.
 * Units: ALU32/64, sdiv/smod, MOVSX, END, stack/map mem, atomics, cond jumps,
 * LD_IMM64, helper call (bpf_csum_diff, 5 args), bpf-to-bpf call.
 * A mismatch is minimised in the guest by turning units into nops. */
typedef unsigned int u32; typedef unsigned long long u64; typedef unsigned char u8;
void *memset(void*s,int c,__SIZE_TYPE__ n){u8*p=s;while(n--)*(volatile u8*)p++=(u8)c;return s;}
void *memcpy(void*d,const void*s,__SIZE_TYPE__ n){u8*a=d;const u8*b=s;while(n--)*(volatile u8*)a++=*b++;return d;}
#include "arch.h"
static void out(const char*s){u32 n=0;while(s[n])n++;sc(4,1,(long)s,n,0,0,0);}
static void hex(u32 v){char b[9];for(int i=0;i<8;i++){u32 x=(v>>(28-4*i))&15;b[i]=x<10?'0'+x:'a'+x-10;}b[8]=0;out(b);}
static void kv(const char*k,u32 v){out(k);hex(v);}
struct insn{u8 code,regs;short off;int imm;};
#define I(c,d,s,o,i) (struct insn){(u8)(c),REGS(d,s),(short)(o),(int)(i)}
static u32 attr[40]; static char lic[]="GPL"; static int jfd,mfd; static volatile u64*Q;
static void jit(int on){sc(19,jfd,0,0,0,0,0);sc(4,jfd,(long)(on?"1":"0"),1,0,0,0);}
static char vlog[4096];
static int load(struct insn*p,int n,int lg){memset(attr,0,160);attr[0]=3;attr[1]=n;PTR(2,p);PTR(4,lic);if(lg){attr[6]=1;attr[7]=4096;PTR(8,vlog);}return sc(386,5,(long)attr,128,0,0,0);}
static u32 info[64];
static u32 jlen(int fd){memset(attr,0,160);memset(info,0,256);attr[0]=fd;attr[1]=232;PTR(2,info);return sc(386,15,(long)attr,16,0,0,0)<0?0xffffffff:info[4];}
static u8 pkt[64];
static int run(int fd){memset(attr,0,160);attr[0]=fd;attr[2]=64;PTR(4,pkt);attr[8]=1;return sc(386,10,(long)attr,80,0,0,0);}
static void cl(int f){sc(6,f,0,0,0,0,0);}
static u32 sd=0x9e3779b9u*(SEED+1)+1;
static u32 rnd(void){sd^=sd<<13;sd^=sd>>17;sd^=sd<<5;return sd;}
static u32 rn(u32 n){return (rnd()>>3)%n;}
static const u32 SP[]={0,1,2,7,8,15,16,31,32,33,63,64,127,128,255,0x7fff,0x8000,0xffff,0x10000,0x7fffffff,0x80000000,0x80000001,0xfffffff8,0xffffff80,0xffff8000,0xfffffffe,0xffffffff};
static u32 val(void){return rn(4)?SP[rn(sizeof(SP)/4)]:rnd();}
#define MAXU 48
struct unit{struct insn i[14];int n,skip;}; /* skip: >0 = cond jump over that many following units */
static struct unit U[MAXU];static int nu; static u8 dead[MAXU];
static void g1(struct unit*u){
 int k=rn(100),d=rn(9),s=rn(9);u->n=0;u->skip=0;
#define E(...) u->i[u->n++]=I(__VA_ARGS__)
 if(k<46){static const u8 A[]={0,0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x90,0xa0,0xb0,0xc0,0xb0,0xb0};
  int op=A[rn(14)],c=rn(2)?7:4,x=rn(2),off=0;u32 im=val();
  if((op==0x30||op==0x90)){off=rn(3)==0;if(!x&&!im)im=3;}
  if(op==0x60||op==0x70||op==0xc0)im=rn(c==7?64:32);
  if(op==0xb0&&x&&rn(3)==0)off=c==7?8<<rn(3):8<<rn(2);
  E(op|c|(x?8:0),d,x?s:0,off,x?0:im);
 }else if(k<50){E(rn(2)?0x87:0x84,d,0,0,0);
 }else if(k<55){static const u8 C[]={0xd4,0xdc,0xd7};E(C[rn(3)],d,0,0,16<<rn(3));
 }else if(k<59){E(0x18,d,0,0,val());u->i[u->n++]=(struct insn){0,0,0,(int)val()};
 }else if(k<75){ /* memory: stack fp-128..-1 or map 256..383 */
  static const u8 Z[]={0x10,0x08,0,0x18};int z=rn(4),b=1<<z,o=rn(128/b)*b,st=rn(2),t=rn(5);int base=st?10:9;o=st?o-128:o+256;
  if(t<2)E(0x61|Z[z],d,base,o,0);else if(t==2&&z<3)E(0x81|Z[z],d,base,o,0);else if(t==3)E(0x62|Z[z],base,0,o,val());else E(0x63|Z[z],base,s,o,0);
 }else if(k<80&&ATOM){static const u8 T[]={0,1,0x40,0x41,0x50,0x51,0xa0,0xa1,0xe1,0xf1};int w=rn(2),b=w?8:4,o=rn(128/b)*b,st=rn(2);
  E(w?0xdb:0xc3,st?10:9,s,st?o-128:o+256,T[rn(10)]);
 }else if(k<93){static const u8 J[]={0x10,0x20,0x30,0x40,0x50,0x60,0x70,0xa0,0xb0,0xc0,0xd0};int x=rn(2);
  E(J[rn(11)]|(rn(2)?5:6)|(x?8:0),d,x?s:0,0,x?0:val());u->skip=1+rn(4);
 }else if(k<97||!CALLS){ /* csum_diff(fp-128, 4a, fp-64, 4b, seed) */
  E(0xbf,5,s,0,0);E(0xbf,1,10,0,0);E(0x07,1,0,0,-128);E(0xb7,2,0,0,4*rn(17));E(0xbf,3,10,0,0);E(0x07,3,0,0,-64);E(0xb7,4,0,0,4*rn(17));E(0x85,0,0,0,28);
  for(int r=1;r<=5;r++)E(0x79,r,9,8*r,0);
 }else{E(0x85,0,1,0,0);for(int r=1;r<=5;r++)E(0x79,r,9,8*r,0);}
}
static struct insn P[1024];static int np;
static void build(void){static int at[MAXU+1];static int cs[MAXU];int n=0,nc=0;
#define X(...) P[n++]=I(__VA_ARGS__)
 X(0x18,9,2,0,mfd);P[n++]=(struct insn){0,0,0,0};
 for(int i=1;i<=16;i++){X(0x79,0,9,256+8*(i-1),0);X(0x7b,10,0,-8*i,0);}
 for(int r=0;r<9;r++)X(0x79,r,9,8*r,0);
 for(int u=0;u<nu;u++){at[u]=n;if(dead[u])continue;for(int j=0;j<U[u].n;j++){P[n]=U[u].i[j];if(P[n].code==0x85&&SRCOF(P[n].regs)==1)cs[nc++]=n;n++;}}
 at[nu]=n;
 for(int u=0;u<nu;u++)if(!dead[u]&&U[u].skip){int t=u+1+U[u].skip;if(t>nu)t=nu;P[at[u]].off=at[t]-at[u]-1;}
 for(int r=0;r<9;r++)X(0x7b,9,r,512+8*r,0);
 for(int i=1;i<=16;i++){X(0x79,0,10,-8*i,0);X(0x7b,9,0,512+72+8*(i-1),0);}
 X(0xb7,0,0,0,0);X(0x95,0,0,0,0);
 if(nc){for(int c=0;c<nc;c++)P[cs[c]].imm=n-cs[c]-1;
  /* callee: uses r6-r8 and stack, mixes the five args */
  X(0xbf,6,1,0,0);X(0xbf,7,2,0,0);X(0xbf,8,3,0,0);X(0x7b,10,4,-8,0);X(0x7b,10,5,-128,0);X(0x0f,6,7,0,0);X(0xaf,6,8,0,0);X(0x79,0,10,-8,0);X(0x1f,6,0,0,0);
  X(0x79,0,10,-128,0);X(0x0f,0,6,0,0);X(0x95,0,0,0,0);}
 np=n;}
#define NIN 8
static u64 IN[NIN][64];static u64 snap[NIN][64];
static u32 rej,asym,nojit,nld,nrun,rerr,nd;
/* 0 same, 1 differs, -1 not loaded */
static int which;
static int test(int stat){build();jit(0);int f0=load(P,np,0);jit(1);int f1=load(P,np,0);int r=0;
 if(f0<0||f1<0){if(stat){rej++;if((f0<0)!=(f1<0)){asym++;if(asym<4){kv("ASYM i=",f0);kv(" j=",f1);out("\n");}}else if(rej<3){load(P,np,1);vlog[4095]=0;int l=0;while(vlog[l])l++;kv("REJECT ",f0);out(" ");out(vlog+(l>300?l-300:0));}}
  if(f0>=0)cl(f0);if(f1>=0)cl(f1);return -1;}
 if(stat){nld++;if(jlen(f0)!=0){rerr++;}if(jlen(f1)==0){nojit++;cl(f0);cl(f1);return 0;}}
 for(int m=0;m<2;m++)for(int v=0;v<NIN;v++){for(int i=0;i<64;i++)Q[i]=IN[v][i];for(int i=64;i<96;i++)Q[i]=0;
  if(run(m?f1:f0)<0||attr[1])rerr++;nrun++;
  if(!m){for(int i=0;i<16;i++)snap[v][i]=Q[32+i];for(int i=0;i<25;i++)snap[v][16+i]=Q[64+i];}
  else if(!r){for(int i=0;i<41;i++)if(snap[v][i]!=(i<16?Q[32+i]:Q[48+i])){r=1;which=v;break;}}}
 cl(f0);cl(f1);return r;}
static void h64(u64 v){hex(v>>32);hex(v);}
static void report(u32 it){nd++;if(nd>MAXREP)return;
 for(int pass=0;pass<2;pass++)for(int u=nu-1;u>=0;u--)if(!dead[u]){dead[u]=1;if(test(0)!=1)dead[u]=0;}
 if(test(0)!=1){out("DIFF UNSTABLE\n");return;}
 kv("DIFF it=",it);kv(" seed=",SEED);kv(" input=",which);out("\n");
 for(int u=0;u<nu;u++)if(!dead[u]){kv("  u=",u);kv(" skip=",U[u].skip);for(int j=0;j<U[u].n;j++){struct insn*x=&U[u].i[j];kv(" [",x->code);kv(" d",BE?x->regs>>4:x->regs&15);kv(" s",SRCOF(x->regs));kv(" o",(u32)(int)x->off);kv(" i",x->imm);out("]");}out("\n");}
 int v=which; /* Q currently holds the last input's JIT result: rerun the failing input */
 build();for(int m=0;m<2;m++){jit(m);int f=load(P,np,0);for(int i=0;i<64;i++)Q[i]=IN[v][i];for(int i=64;i<96;i++)Q[i]=0;run(f);cl(f);
  if(!m){for(int i=0;i<16;i++)snap[v][i]=Q[32+i];for(int i=0;i<25;i++)snap[v][16+i]=Q[64+i];}}
 for(int r=0;r<9;r++){kv("  in r",r);out("=");h64(IN[v][r]);u64 j=Q[64+r];out(" interp=");h64(snap[v][16+r]);out(" jit=");h64(j);out(j!=snap[v][16+r]?" <==\n":"\n");}
 for(int i=0;i<16;i++)if(Q[32+i]!=snap[v][i]){kv("  map+",256+8*i);out(" interp=");h64(snap[v][i]);out(" jit=");h64(Q[32+i]);out("\n");}
 for(int i=0;i<16;i++)if(Q[73+i]!=snap[v][25+i]){kv("  fp-",8*(i+1));out(" interp=");h64(snap[v][25+i]);out(" jit=");h64(Q[73+i]);out("\n");}
}
void _start(void){
 sc(21,(long)"proc",(long)"/proc",(long)"proc",0,0,0);
 int h=sc(5,(long)"/proc/sys/net/core/bpf_jit_harden",1,0,0,0,0);if(HARDEN)sc(4,h,(long)"2",1,0,0,0);
 jfd=sc(5,(long)"/proc/sys/net/core/bpf_jit_enable",1,0,0,0,0);
 memset(attr,0,160);attr[0]=2;attr[1]=4;attr[2]=1024;attr[3]=1;attr[4]=1024;mfd=sc(386,0,(long)attr,72,0,0,0);
 Q=(void*)sc(192,0,4096,3,1,mfd,0);
 kv("FZ-START jfd=",jfd);kv(" mfd=",mfd);kv(" harden=",HARDEN);kv(" map=",(u32)(unsigned long)Q);out("\n");
 if(jfd<0||mfd<0||(unsigned long)Q>(unsigned long)-4096L)goto end;
 for(u32 it=0;it<ITERS;it++){
  nu=8+rn(MAXU-8);memset(dead,0,sizeof(dead));for(int u=0;u<nu;u++)g1(&U[u]);
  for(int v=0;v<NIN;v++)for(int i=0;i<64;i++){u32 a=val(),b=val();if(rn(3)==0)b=(int)a>>31;IN[v][i]=(u64)b<<32|a;}
  if(test(1)==1)report(it);
  if((it&511)==511||it==ITERS-1){kv("FZ it=",it+1);kv(" loaded=",nld);kv(" rej=",rej);kv(" asym=",asym);kv(" nojit=",nojit);kv(" runs=",nrun);kv(" err=",rerr);kv(" DIFFS=",nd);out("\n");}
 }
 out("FZ-DONE\n");
end: sc(88,0xfee1dead,672274793,0x4321fedc,0,0,0);for(;;);
}
