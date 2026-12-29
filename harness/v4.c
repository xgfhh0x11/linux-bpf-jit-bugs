/* arm32 eBPF JIT vs interpreter, runtime operands (mmapable array map).
 * Per program: d=A, s=B, other tracked regs=C; op; store all regs + flag + mem.
 * Every program is loaded twice (jit=0, jit=1); load failures and jited length
 * are counted, so "0 mismatches" cannot hide programs that never ran. */
typedef unsigned int u32; typedef unsigned long long u64; typedef unsigned char u8;
void *memset(void*s,int c,unsigned n){u8*p=s;while(n--)*(volatile u8*)p++=(u8)c;return s;}
void *memcpy(void*d,const void*s,unsigned n){u8*a=d;const u8*b=s;while(n--)*(volatile u8*)a++=*b++;return d;}
#include "arch.h"
static void out(const char*s){u32 n=0;while(s[n])n++;sc(4,1,(long)s,n,0,0,0);}
static void hex(u32 v){char b[9];for(int i=0;i<8;i++){u32 x=(v>>(28-4*i))&15;b[i]=x<10?'0'+x:'a'+x-10;}b[8]=0;out(b);}
static void kv(const char*k,u32 v){out(k);hex(v);}
struct insn{u8 code,regs;short off;int imm;};
#define I(c,d,s,o,i) (struct insn){(u8)(c),REGS(d,s),(short)(o),(int)(i)}
static u32 attr[40]; static char lic[]="GPL"; static int jfd,mfd; static volatile u32*V;
static void jit(int on){sc(19,jfd,0,0,0,0,0);sc(4,jfd,(long)(on?"1":"0"),1,0,0,0);}
static int load(struct insn*p,int n){memset(attr,0,160);attr[0]=1;attr[1]=n;PTR(2,p);PTR(4,lic);return sc(386,5,(long)attr,128,0,0,0);}
static u32 info[64];
static u32 jlen(int fd){memset(attr,0,160);memset(info,0,256);attr[0]=fd;attr[1]=232;PTR(2,info);return sc(386,15,(long)attr,16,0,0,0)<0?0xffffffff:info[4];}
static u8 pkt[64];
static int run(int fd){memset(attr,0,160);attr[0]=fd;attr[2]=64;PTR(4,pkt);attr[8]=1;return sc(386,10,(long)attr,80,0,0,0);}
static const u8 R[5]={0,1,2,6,7}; /* r0,r1,r6: hw regs; r2,r7: stack */
static const u32 OPN[][2]={{0,0},{1,0},{2,0},{7,0},{31,0},{32,0},{63,0},{64,0},{0x7fffffff,0},{0x80000000,0},{0xffffffff,0},
 {0xffffffff,0xffffffff},{0xfffffff9,0xffffffff},{0,0x80000000},{0xffffffff,0x7fffffff},{0,1},{0x9abcdef0,0x12345678},{0x80000000,0xffffffff}
#if PART>=3
 ,{5,0xdeadbeef},{0xffffff81,0x9abcdef0},{0x1f,0x80000001},{0x21,0xdeadbeef},{0x20,0x80000001},{0x3f,0x87654321},{0x40,0xdeadbeef},{0x5f,0xdeadbeef}
#endif
 };
#define NV (sizeof(OPN)/8)
static const int IMM[]={0,1,-1,2,-7,31,32,63,0x7fffffff,(int)0x80000000
#if PART==4
 ,3,-2,4,128,-128,0x10000,-0x10000,0x40000000,-0x40000000,-3
#endif
 };
static u32 T_ld,T_rej,T_bad,T_run,T_err,T_mm;
enum{K_ALU,K_JMP,K_LD,K_ST};
static u32 snap[14];
/* one program shape; returns via counters */
static u32 g_ld,g_rej,g_run,g_mm,shown;
static void shape(int kind,struct insn op,int di,int si){
 static struct insn p[40];int n=0;int d=R[di],s=R[si];
 p[n++]=I(0x18,9,2,0,mfd);p[n++]=I(0,0,0,0,0);
 for(int i=0;i<5;i++)p[n++]=I(0x79,R[i],9,i==di?0:i==si?8:16,0);
 op.regs=REGS(d,SRCOF(op.regs)?s:0);
 if(kind==K_LD){op.regs=REGS(d,9);}
 if(kind==K_ST){op.regs=REGS(9,(op.code&7)==3?s:0);op.off=72;}
 if(kind==K_JMP)op.off=2;
 p[n++]=op;
 if(kind==K_JMP){p[n++]=I(0x7a,9,0,64,1);p[n++]=I(0x05,0,0,1,0);p[n++]=I(0x7a,9,0,64,2);}
 for(int i=0;i<5;i++)p[n++]=I(0x7b,9,R[i],24+8*i,0);
 p[n++]=I(0xb7,0,0,0,0);p[n++]=I(0x95,0,0,0,0);
 jit(0);int f0=load(p,n);jit(1);int f1=load(p,n);
 if(f0<0||f1<0){ if(f0>=0||f1>=0){T_bad++;kv("LOAD-ASYM code=",op.code);kv(" off=",op.off);kv(" imm=",op.imm);kv(" i=",f0);kv(" j=",f1);out("\n");}
  g_rej++;if(f0>=0)sc(6,f0,0,0,0,0,0);if(f1>=0)sc(6,f1,0,0,0,0,0);return;}
 u32 l0=jlen(f0),l1=jlen(f1);
 if(l0!=0||l1==0||l1==0xffffffff){T_bad++;kv("JITSTATE code=",op.code);kv(" l0=",l0);kv(" l1=",l1);out("\n");}
 g_ld++;
 for(u32 a=0;a<NV;a++)for(u32 b=0;b<NV;b++){
  if((di==si||!SRCOF(op.regs)||kind==K_LD)&&b!=3)continue;
  for(int m=0;m<2;m++){
   V[W(0)]=OPN[a][0];V[W(1)]=OPN[a][1];V[W(2)]=OPN[b][0];V[W(3)]=OPN[b][1];V[W(4)]=0xc0ffee11;V[W(5)]=0x5a5a1234;
   for(int i=6;i<20;i++)V[i]=0;
   if(run(m?f1:f0)<0){T_err++;}
   g_run++;
   if(!m)for(int i=0;i<14;i++)snap[i]=V[6+i];
  }
  int bad=0;for(int i=0;i<14;i++)if(snap[i]!=V[6+i])bad=1;
  if(bad){g_mm++;if(shown++<3){kv("DIFF code=",op.code);kv(" off=",(u32)(int)op.off);kv(" imm=",op.imm);kv(" d=r",d);kv(" s=r",s);
   kv(" A=",OPN[a][1]);hex(OPN[a][0]);kv(" B=",OPN[b][1]);hex(OPN[b][0]);
   out(" [word interp jit]");for(int i=0;i<14;i++)if(snap[i]!=V[6+i]){kv(" ",i);kv(":",snap[i]);kv("/",V[6+i]);}out("\n");}}
 }
 sc(6,f0,0,0,0,0,0);sc(6,f1,0,0,0,0,0);
}
static void fin(const char*k,struct insn o){kv(k,o.code);kv(" off=",(u32)(int)o.off);kv(" loaded=",g_ld);kv(" rej=",g_rej);kv(" runs=",g_run);kv(" mm=",g_mm);out("\n");
 T_ld+=g_ld;T_rej+=g_rej;T_run+=g_run;T_mm+=g_mm;g_ld=g_rej=g_run=g_mm=shown=0;}
static void opX(int k,int c,int off){struct insn o=I(c,0,1,off,0);for(int d=0;d<5;d++)for(int s=0;s<5;s++)shape(k,o,d,s);fin("X code=",o);}
static void opK(int k,int c,int off){struct insn o=I(c,0,0,off,0);for(u32 i=0;i<sizeof(IMM)/4;i++){o.imm=IMM[i];for(int d=0;d<5;d++)shape(k,o,d,(d+1)%5);}fin("K code=",o);}
static void opU(int k,int c,int off,int imm){struct insn o=I(c,0,0,off,imm);for(int d=0;d<5;d++)for(int s=0;s<5;s++)if(s!=d)shape(k,o,d,s);kv("imm=",imm);fin(" U code=",o);}
void _start(void){
 sc(21,(long)"proc",(long)"/proc",(long)"proc",0,0,0);
 jfd=sc(5,(long)"/proc/sys/net/core/bpf_jit_enable",1,0,0,0,0);
 memset(attr,0,160);attr[0]=2;attr[1]=4;attr[2]=104;attr[3]=1;attr[4]=1024;mfd=sc(386,0,(long)attr,72,0,0,0);
 V=(void*)sc(192,0,4096,3,1,mfd,0);
 kv("V3-START jfd=",jfd);kv(" mfd=",mfd);kv(" map=",(u32)(unsigned long)V);out("\n");
 if(jfd<0||mfd<0||(unsigned long)V>(unsigned long)-4096L)goto end;
 static const u8 A[]={0,0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x90,0xa0,0xb0,0xc0};
 if(PART==0||PART==1)for(int c=PART?7:4;c<=(PART?7:4);c+=3){for(u32 i=0;i<sizeof(A);i++){opX(K_ALU,A[i]|c|8,0);opK(K_ALU,A[i]|c,0);}
  opX(K_ALU,0x38|c,1);opK(K_ALU,0x30|c,1);opX(K_ALU,0x98|c,1);opK(K_ALU,0x90|c,1);
  opX(K_ALU,0xb8|c,8);opX(K_ALU,0xb8|c,16);opU(K_ALU,0x80|c,0,0);}
 if(PART==4){for(int c=4;c<=7;c+=3)for(int o=0;o<2;o++){opK(K_ALU,0x30|c,o);opK(K_ALU,0x90|c,o);}goto tot;}
 if(PART==3){for(int c=4;c<=7;c+=3){opX(K_ALU,0x68|c,0);opX(K_ALU,0x78|c,0);opX(K_ALU,0xc8|c,0);}goto tot;}
 if(PART!=2)goto tot;
 opX(K_ALU,0xbf,32);
 for(int w=16;w<=64;w*=2){opU(K_ALU,0xd4,0,w);opU(K_ALU,0xdc,0,w);opU(K_ALU,0xd7,0,w);}
 static const u8 J[]={0x10,0x20,0x30,0x40,0x50,0x60,0x70,0xa0,0xb0,0xc0,0xd0};
 for(int c=5;c<=6;c++)for(u32 i=0;i<sizeof(J);i++){opX(K_JMP,J[i]|c|8,0);opK(K_JMP,J[i]|c,0);}
 static const u8 S[]={0x10,0x08,0,0x18};
 for(int i=0;i<4;i++){opU(K_LD,0x61|S[i],0,0);if(S[i]!=0x18)opU(K_LD,0x81|S[i],0,0);opX(K_ST,0x63|S[i],0);opK(K_ST,0x62|S[i],0);}
tot:
 kv("V3-TOTAL loaded=",T_ld);kv(" rejected=",T_rej);kv(" loadasym_or_jitstate=",T_bad);kv(" runs=",T_run);kv(" runerr=",T_err);kv(" MISMATCH=",T_mm);out("\n");
end: out("V3-DONE\n");sc(88,0xfee1dead,672274793,0x4321fedc,0,0,0);for(;;);
}
