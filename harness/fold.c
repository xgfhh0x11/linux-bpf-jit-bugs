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


/* r1 = stale; r1 = r2; r1 >>= r3 (MOV may be merged into the shift) */
void _start(void){
 sc(21,(long)"proc",(long)"/proc",(long)"proc",0,0,0);
 jfd=sc(5,(long)"/proc/sys/net/core/bpf_jit_enable",1,0,0,0,0);
 memset(attr,0,160);attr[0]=2;attr[1]=4;attr[2]=1024;attr[3]=1;attr[4]=1024;mfd=sc(386,0,(long)attr,72,0,0,0);
 Q=(void*)sc(192,0,4096,3,1,mfd,0);
 static const u64 A[]={0x123456789abcdef0ULL,0x8000000180000001ULL,0x00000000ffffffffULL},ST[]={0,0xdeadbeefcafef00dULL,0x7fffffff00000000ULL};
 static const int OP[]={0x6f,0x7f,0xcf};int bad=0,n=0;
 for(int o=0;o<3;o++){static struct insn p[16];
  p[0]=I(0x18,9,1,0,mfd);p[0].regs=REGS(9,2);p[1]=(struct insn){0,0,0,0};p[2]=I(0x79,7,9,0,0);p[3]=I(0x79,8,9,8,0);p[4]=I(0x79,6,9,16,0);
  p[5]=I(0xbf,6,7,0,0);p[6]=I(OP[o],6,8,0,0);p[7]=I(0x7b,9,6,24,0);p[8]=I(0xb7,0,0,0,0);p[9]=I(0x95,0,0,0,0);
  int f[2];for(int m=0;m<2;m++){jit(m);f[m]=load(p,10,0);}
  kv("FOLD op=",OP[o]);kv(" fd=",f[1]);kv(" jited=",jlen(f[1]));out("\n");int lo=0,hi=0,sh=0;
  for(int a=0;a<3;a++)for(int t=0;t<3;t++)for(int c=0;c<64;c++){u64 r[2];for(int m=0;m<2;m++){Q[0]=A[a];Q[1]=c;Q[2]=ST[t];Q[3]=0;run(f[m]);r[m]=Q[3];}
   n++;if(r[0]!=r[1]){bad++;if(c<32)lo++;else hi++;if(sh++<2){kv(" DIFF n=",c);kv(" src=",A[a]>>32);hex(A[a]);kv(" stale=",ST[t]>>32);hex(ST[t]);kv(" interp=",r[0]>>32);hex(r[0]);kv(" jit=",r[1]>>32);hex(r[1]);out("\n");}}}
  kv(" bad count<32: ",lo);kv(" count>=32: ",hi);out("\n");}
 kv("FOLD-TOTAL n=",n);kv(" BAD=",bad);out("\n");sc(88,0xfee1dead,672274793,0x4321fedc,0,0,0);for(;;);
}
