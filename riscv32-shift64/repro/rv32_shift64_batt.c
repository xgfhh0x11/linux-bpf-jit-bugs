
/* riscv32 shift-by-register battery, 64-bit and 32-bit: same program with
   bpf_jit_enable=0 then 1 in one boot. Checks dst low, dst high and src
   preservation over register/stack operands and dst==src. */
typedef unsigned int u32; typedef unsigned long long u64; typedef unsigned char u8;
void *memset(void*s,int c,unsigned long n){u8*p=s;while(n--)*p++=(u8)c;return s;}
void *memcpy(void*d,const void*s,unsigned long n){u8*a=d;const u8*b=s;while(n--)*a++=*b++;return d;}
#define SYS_exit 93
#define SYS_write 64
#define SYS_openat 56
#define SYS_close 57
#define SYS_mount 40
#define SYS_reboot 142
#define SYS_bpf 280
static inline long _sc(long n,long a,long b,long c,long d,long e){
  register long a7 asm("a7")=n,a0 asm("a0")=a,a1 asm("a1")=b,a2 asm("a2")=c,a3 asm("a3")=d,a4 asm("a4")=e;
  asm volatile("ecall":"+r"(a0):"r"(a7),"r"(a1),"r"(a2),"r"(a3),"r"(a4):"memory"); return a0; }
#define SC1(n,a) _sc(n,(long)(a),0,0,0,0)
#define SC3(n,a,b,c) _sc(n,(long)(a),(long)(b),(long)(c),0,0)
#define SC5(n,a,b,c,d,e) _sc(n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e))
static u32 slen(const char*s){u32 n=0;while(s[n])n++;return n;}
static void out(const char*s){ SC3(SYS_write,1,s,slen(s)); }
static void hex(u32 v){ char b[11]; b[0]='0';b[1]='x'; for(int i=0;i<8;i++){ u32 nib=(v>>((7-i)*4))&0xf; b[2+i]=nib<10?'0'+nib:'a'+nib-10; } b[10]=0; out(b); }
static void set_jit(const char*v){ int fd=(int)SC3(SYS_openat,-100,"/proc/sys/net/core/bpf_jit_enable",1); if(fd<0){out("JITENOPEN\n");return;} SC3(SYS_write,fd,v,1); SC1(SYS_close,fd); }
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

static const u8 OPS[]={0x6f,0x7f,0xcf,0x6c,0x7c,0xcc};
static const u8 PR[][2]={{0,1},{0,2},{2,1},{2,3},{6,7},{1,6},{0,0},{2,2},{6,6}};
static const u32 AV[][2]={{1,0},{0,0x80000000u},{0x89abcdefu,0x01234567u},{0xffffffffu,0xffffffffu},{0x80000000u,0x7fffffffu}};
static const u32 BV[][2]={{0,0},{1,0},{31,0},{32,0},{33,0},{63,0},{64,0},{65,0},{96,0},{127,0},{128,0},{255,0},{256,0},{0xffffffffu,0xffffffffu},{1,1}};
#define CNT(a) (sizeof(a)/sizeof((a)[0]))
#define N (6*9*5*15*3)
static u32 res[2][N]; static u8 st[2][N]; static u32 jited[2], bad[2], mmop[6];
static u32 info[64];
struct info_attr{ u32 fd,len; u64 info; };
static int ld64(struct bpf_insn*p,int n,int r,const u32*v){ p[n++]=INSN(0x18,r,0,0,v[0]); p[n++]=INSN(0,0,0,0,v[1]); return n; }
static void pass(int ps,int report){
  int i=0;
  for(unsigned o=0;o<CNT(OPS);o++) for(unsigned q=0;q<CNT(PR);q++) for(unsigned a=0;a<CNT(AV);a++)
  for(unsigned b=0;b<CNT(BV);b++) for(int w=0;w<3;w++,i++){
    int d=PR[q][0],s=PR[q][1];
    if(report){
      if(st[0][i]==st[1][i] && res[0][i]==res[1][i]) continue;
      mmop[o]++;
      out("DIFF c=");hex(OPS[o]);out(" dst=");hex(d);out(" src=");hex(s);out(" A=");hex(AV[a][1]);hex(AV[a][0]);
      out(" B=");hex(BV[b][1]);hex(BV[b][0]);out(w==0?" lo":w==1?" hi":" src");
      out(" interp=");hex(res[0][i]);out(" jit=");hex(res[1][i]);out("\n"); continue;
    }
    struct bpf_insn p[10]; int n=0;
    n=ld64(p,n,d,AV[a]); n=ld64(p,n,s,BV[b]);
    p[n++]=INSN(OPS[o],d,s,0,0);
    p[n++]=INSN(0xbf,0,w==2?s:d,0,0);
    if(w==1) p[n++]=INSN(0x77,0,0,0,32);
    p[n++]=INSN(EXIT,0,0,0,0);
    int fd=load_prog(p,n);
    if(fd<0){ st[ps][i]=0; res[ps][i]=(u32)-fd; bad[ps]++; continue; }
    memset(info,0,sizeof(info));
    struct info_attr ia; memset(&ia,0,sizeof(ia)); ia.fd=fd; ia.len=sizeof(info); ia.info=(u64)(unsigned long)info;
    if(SC3(SYS_bpf,15,&ia,sizeof(ia))==0 && info[4]) jited[ps]++;
    u32 rv=0; int r=run_prog(fd,&rv); SC1(SYS_close,fd);
    st[ps][i]=r<0?2:1; res[ps][i]=r<0?0:rv; if(r<0) bad[ps]++;
  }
}
void _start(void){
  SC5(SYS_mount,"proc","/proc","proc",0,0);
  out("BATT64-START N="); hex(N); out("\n");
  set_jit("0"); pass(0,0); set_jit("1"); pass(1,0); pass(0,1);
  out("LOADRUN_ERR interp=");hex(bad[0]);out(" jit=");hex(bad[1]);out("\n");
  out("JITED interp=");hex(jited[0]);out(" jit=");hex(jited[1]);out("\n");
  for(unsigned o=0;o<CNT(OPS);o++){ out("OP ");hex(OPS[o]);out(" mismatch=");hex(mmop[o]);out("\n"); }
  out("BATT64-DONE\n");
  SC5(SYS_reboot,0xfee1dead,672274793,0x4321fedc,0,0); SC1(SYS_exit,0);
}
