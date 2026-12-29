
/* arm32 self-diffing ALU32 battery: runs each prog with bpf_jit_enable=0 (interp)
   then =1 (JIT), in one boot, and counts per-boot mismatches. Needs BPF_JIT=y,
   BPF_JIT_ALWAYS_ON=n (writable sysctl). */
typedef unsigned int u32; typedef unsigned long long u64; typedef unsigned char u8;
void *memset(void*s,int c,unsigned long n){u8*p=s;while(n--)*p++=(u8)c;return s;}
void *memcpy(void*d,const void*s,unsigned long n){u8*a=d;const u8*b=s;while(n--)*a++=*b++;return d;}
#define SYS_exit 1
#define SYS_write 4
#define SYS_open 5
#define SYS_close 6
#define SYS_mount 21
#define SYS_reboot 88
#define SYS_bpf 386
static inline long _sc(long n,long a,long b,long c,long d,long e){
  register long r7 asm("r7")=n,r0 asm("r0")=a,r1 asm("r1")=b,r2 asm("r2")=c,r3 asm("r3")=d,r4 asm("r4")=e;
  asm volatile("svc #0":"+r"(r0):"r"(r7),"r"(r1),"r"(r2),"r"(r3),"r"(r4):"memory"); return r0; }
#define SC1(n,a) _sc(n,(long)(a),0,0,0,0)
#define SC3(n,a,b,c) _sc(n,(long)(a),(long)(b),(long)(c),0,0)
#define SC5(n,a,b,c,d,e) _sc(n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e))
static u32 slen(const char*s){u32 n=0;while(s[n])n++;return n;}
static void out(const char*s){ SC3(SYS_write,1,s,slen(s)); }
static void hex(u32 v){ char b[11]; b[0]='0';b[1]='x'; for(int i=0;i<8;i++){ u32 nib=(v>>((7-i)*4))&0xf; b[2+i]=nib<10?'0'+nib:'a'+nib-10; } b[10]=0; out(b); }
static void set_jit(const char*v){ int fd=(int)SC3(SYS_open,"/proc/sys/net/core/bpf_jit_enable",1,0); if(fd<0){out("JITENOPEN\n");return;} SC3(SYS_write,fd,v,1); SC1(SYS_close,fd); }
struct bpf_insn{ u8 code; u8 regs; short off; int imm; };
#define INSN(c,d,s,o,i) (struct bpf_insn){(u8)(c),(u8)((s)<<4|(d)),(short)(o),(int)(i)}
#define MOV32K 0xb4
#define EXIT 0x95
struct load_attr{ u32 prog_type,insn_cnt; u64 insns,license; u32 log_level,log_size; u64 log_buf; u32 prog_flags; char name[16]; } __attribute__((packed,aligned(8)));
struct test_attr{ u32 prog_fd,retval,data_size_in,data_size_out; u64 data_in,data_out; u32 repeat,duration,csum,ctx_size_in,ctx_size_out; u64 ctx_in,ctx_out; u32 flags,cpu,batch_size; } __attribute__((packed,aligned(8)));
static char logbuf[2048]; static const char lic[]="GPL"; static u8 pkt[64];
static int load_prog(struct bpf_insn*p,int cnt){
  struct load_attr a; memset(&a,0,sizeof(a)); a.prog_type=1; a.insn_cnt=cnt;
  a.insns=(u64)(unsigned long)p; a.license=(u64)(unsigned long)lic; a.log_level=1; a.log_size=sizeof(logbuf); a.log_buf=(u64)(unsigned long)logbuf;
  return (int)SC3(SYS_bpf,5,&a,sizeof(a)); }
static int run_prog(int fd,u32*rv){
  struct test_attr a; memset(&a,0,sizeof(a)); a.prog_fd=fd; a.data_in=(u64)(unsigned long)pkt; a.data_size_in=64; a.repeat=1;
  long r=SC3(SYS_bpf,10,&a,sizeof(a)); *rv=a.retval; return (int)r; }
static const u8 OPS[]={0x00,0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x90,0xa0,0xb0,0xc0};
static const u32 AV[]={0u,1u,0x7fffffffu,0x80000000u,0xffffffffu,0x00010001u};
static const u32 BV[]={0u,1u,2u,31u,32u,33u,0xffffffffu,0x00010001u};
#define N (12*2*6*8)
static u32 res[2][N]; static u8 st[2][N]; static u8 code_[N]; static u32 A_[N],B_[N];
static void run_pass(int pass){
  int idx=0;
  for(unsigned o=0;o<sizeof(OPS);o++)
   for(int x=0;x<2;x++)
    for(unsigned ai=0;ai<sizeof(AV)/4;ai++)
     for(unsigned bi=0;bi<sizeof(BV)/4;bi++){
      u32 A=AV[ai],B=BV[bi]; u8 code=OPS[o]|0x04|(x?0x08:0x00);
      code_[idx]=code; A_[idx]=A; B_[idx]=B;
      struct bpf_insn prog[5]; int n=0;
      prog[n++]=INSN(MOV32K,0,0,0,(int)A);
      if(x){ prog[n++]=INSN(MOV32K,1,0,0,(int)B); prog[n++]=INSN(code,0,1,0,0); }
      else { prog[n++]=INSN(code,0,0,0,(int)B); }
      prog[n++]=INSN(EXIT,0,0,0,0);
      int fd=load_prog(prog,n);
      if(fd<0){ st[pass][idx]=0; res[pass][idx]=(u32)(-fd); idx++; continue; }
      u32 rv=0; int r=run_prog(fd,&rv); SC1(SYS_close,fd);
      if(r<0){ st[pass][idx]=2; res[pass][idx]=0; } else { st[pass][idx]=1; res[pass][idx]=rv; }
      idx++;
    }
}
void _start(void){
  SC5(SYS_mount,"proc","/proc","proc",0,0);
  out("BATT2-START\n");
  set_jit("0"); run_pass(0);
  set_jit("1"); run_pass(1);
  int mm=0;
  for(int i=0;i<N;i++){
    int diff = (st[0][i]!=st[1][i]) || (st[0][i]==1 && res[0][i]!=res[1][i]);
    if(diff){ mm++; out("DIFF i="); hex((u32)i); out(" c="); hex(code_[i]); out(" A="); hex(A_[i]); out(" B="); hex(B_[i]);
      out(" interp(st="); hex(st[0][i]); out(",r="); hex(res[0][i]); out(") jit(st="); hex(st[1][i]); out(",r="); hex(res[1][i]); out(")\n"); }
  }
  out("MISMATCH="); hex((u32)mm); out("\n");
  SC5(SYS_reboot,0xfee1dead,672274793,0x4321fedc,0,0);
  SC1(SYS_exit,0);
}
