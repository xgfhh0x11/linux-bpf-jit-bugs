/* per-arch syscall glue + endian helpers for the v3 batteries */
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__==__ORDER_BIG_ENDIAN__
#define BE 1
#else
#define BE 0
#endif
#define W(i) ((i)^BE)                       /* u32 index of the low half (even i) of a 64-bit slot */
#define REGS(d,s) (u8)(BE?((d)<<4|(s)):((s)<<4|(d)))
#define SRCOF(r) (BE?((r)&15):((r)>>4))
#define PTR(i,p) (attr[(i)+BE]=(u32)(unsigned long)(p))
#if defined(__mc68000__)
#define NR_BPF 354
#define NR_MMAP 192
static long sc(long n,long a,long b,long c,long d,long e,long f){
 if(n==386)n=NR_BPF;
 register long d0 asm("d0")=n,d1 asm("d1")=a,d2 asm("d2")=b,d3 asm("d3")=c,d4 asm("d4")=d,d5 asm("d5")=e,a0 asm("a0")=f;
 asm volatile("trap #0":"+d"(d0):"d"(d1),"d"(d2),"d"(d3),"d"(d4),"d"(d5),"a"(a0):"memory");return d0;}
#elif defined(__s390x__)
static long sc(long n,long a,long b,long c,long d,long e,long f){
 static unsigned long mm[6];
 if(n==386)n=351;
 if(n==192){mm[0]=a;mm[1]=b;mm[2]=c;mm[3]=d;mm[4]=e;mm[5]=f;n=90;a=(long)mm;}
 register long r1 asm("1")=n,r2 asm("2")=a,r3 asm("3")=b,r4 asm("4")=c,r5 asm("5")=d,r6 asm("6")=e,r7 asm("7")=f;
 asm volatile("svc 0":"+d"(r2):"d"(r1),"d"(r3),"d"(r4),"d"(r5),"d"(r6),"d"(r7):"memory","cc");return r2;}
#elif defined(__powerpc64__)
static long sc(long n,long a,long b,long c,long d,long e,long f){
 if(n==386)n=361;if(n==192)n=90;
 register long r0 asm("r0")=n,r3 asm("r3")=a,r4 asm("r4")=b,r5 asm("r5")=c,r6 asm("r6")=d,r7 asm("r7")=e,r8 asm("r8")=f;
 asm volatile("sc\n\tbns+ 1f\n\tneg 3,3\n1:":"+r"(r0),"+r"(r3),"+r"(r4),"+r"(r5),"+r"(r6),"+r"(r7),"+r"(r8)::"memory","cr0","ctr","r9","r10","r11","r12");return r3;}
#endif
#if defined(__arm__)
static long sc(long n,long a,long b,long c,long d,long e,long f){
 register long r7 asm("r7")=n,r0 asm("r0")=a,r1 asm("r1")=b,r2 asm("r2")=c,r3 asm("r3")=d,r4 asm("r4")=e,r5 asm("r5")=f;
 asm volatile("svc #0":"+r"(r0):"r"(r7),"r"(r1),"r"(r2),"r"(r3),"r"(r4),"r"(r5):"memory");return r0;}
#elif defined(__riscv)
static long sc(long n,long a,long b,long c,long d,long e,long f){
 if(n==5){n=56;d=c;c=b;b=a;a=-100;d=0;}
 else n=n==4?64:n==6?57:n==19?62:n==21?40:n==88?142:n==192?222:n==386?280:n;
#if __riscv_xlen==32
 static long long lsres; if(n==62){d=(long)&lsres;e=c;c=b;b=0;}
#endif
 register long a7 asm("a7")=n,a0 asm("a0")=a,a1 asm("a1")=b,a2 asm("a2")=c,a3 asm("a3")=d,a4 asm("a4")=e,a5 asm("a5")=f;
 asm volatile("ecall":"+r"(a0):"r"(a7),"r"(a1),"r"(a2),"r"(a3),"r"(a4),"r"(a5):"memory");return a0;}
#elif defined(__mips__) && defined(__mips64)
static long sc(long n,long a,long b,long c,long d,long e,long f){
 n=n==4?5001:n==5?5002:n==6?5003:n==19?5008:n==21?5160:n==88?5164:n==192?5009:n==386?5315:n;
 register long v0 asm("$2")=n,a0 asm("$4")=a,a1 asm("$5")=b,a2 asm("$6")=c,a3 asm("$7")=d,a4 asm("$8")=e,a5 asm("$9")=f;
 asm volatile("syscall":"+r"(v0),"+r"(a3):"r"(a0),"r"(a1),"r"(a2),"r"(a4),"r"(a5):"memory","$1","$3","$10","$11","$12","$13","$14","$15","$24","$25","hi","lo");return a3?-v0:v0;}
#elif defined(__mips__)
static long sc(long n,long a,long b,long c,long d,long e,long f){
 n=n==192?4210:n==386?4355:4000+n;
 register long v0 asm("$2")=n,a0 asm("$4")=a,a1 asm("$5")=b,a2 asm("$6")=c,a3 asm("$7")=d,t0 asm("$8")=e,t1 asm("$9")=f;
 asm volatile("addiu $29,$29,-32\n\tsw $8,16($29)\n\tsw $9,20($29)\n\tsyscall\n\taddiu $29,$29,32":"+r"(v0),"+r"(a3),"+r"(t0),"+r"(t1):"r"(a0),"r"(a1),"r"(a2):"memory","$1","$3","$10","$11","$12","$13","$14","$15","$24","$25","hi","lo");return a3?-v0:v0;}
#elif defined(__sparc__)
static long sc(long n,long a,long b,long c,long d,long e,long f){
 if(n==386)n=349;if(n==192)n=71;if(n==21)n=167;
 register long g1 asm("g1")=n,o0 asm("o0")=a,o1 asm("o1")=b,o2 asm("o2")=c,o3 asm("o3")=d,o4 asm("o4")=e,o5 asm("o5")=f;
 asm volatile("t 0x6d\n\tbcc,pt %%xcc,1f\n\t nop\n\tsub %%g0,%%o0,%%o0\n1:":"+r"(o0),"+r"(o1),"+r"(g1):"r"(o2),"r"(o3),"r"(o4),"r"(o5):"memory","cc");return o0;}
#elif defined(__i386__)
static long sc(long n,long a,long b,long c,long d,long e,long f){ /* 6th arg is always 0 here */
 if(n==386)n=357; long r;
 asm volatile("push %%ebp\n\txor %%ebp,%%ebp\n\tint $0x80\n\tpop %%ebp":"=a"(r):"0"(n),"b"(a),"c"(b),"d"(c),"S"(d),"D"(e):"memory");return r;}
#elif defined(__powerpc__) && !defined(__powerpc64__)
static long sc(long n,long a,long b,long c,long d,long e,long f){
 if(n==386)n=361;
 register long r0 asm("r0")=n,r3 asm("r3")=a,r4 asm("r4")=b,r5 asm("r5")=c,r6 asm("r6")=d,r7 asm("r7")=e,r8 asm("r8")=f;
 asm volatile("sc\n\tbns+ 1f\n\tneg 3,3\n1:":"+r"(r0),"+r"(r3),"+r"(r4),"+r"(r5),"+r"(r6),"+r"(r7),"+r"(r8)::"memory","cr0","ctr","r9","r10","r11","r12");return r3;}
#endif
