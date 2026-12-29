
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


/* ===== tail-call harness ===== */
static u32 kidx, ktfd, info[64];
struct map_create_attr{ u32 map_type,key_size,value_size,max_entries,map_flags; } __attribute__((packed));
struct map_elem_attr{ u32 map_fd; u32 _p; u64 key; u64 value; u64 flags; } __attribute__((packed,aligned(8)));
struct info_attr2{ u32 fd,len; u64 info; };
static int map_create(void){ struct map_create_attr a; memset(&a,0,sizeof(a)); a.map_type=3; a.key_size=4; a.value_size=4; a.max_entries=4; return (int)SC3(SYS_bpf,0,&a,sizeof(a)); }
static int map_update(int mfd,u32 idx,u32 val){ kidx=idx; ktfd=val; struct map_elem_attr a; memset(&a,0,sizeof(a)); a.map_fd=mfd; a.key=(u64)(unsigned long)&kidx; a.value=(u64)(unsigned long)&ktfd; return (int)SC3(SYS_bpf,2,&a,sizeof(a)); }
static int jited(int fd){ memset(info,0,sizeof(info)); struct info_attr2 ia; memset(&ia,0,sizeof(ia)); ia.fd=fd; ia.len=sizeof(info); ia.info=(u64)(unsigned long)info; if(SC3(SYS_bpf,15,&ia,sizeof(ia))!=0) return -1; return info[4]?1:0; }
static int load_target(int ret){ struct bpf_insn p[2]; p[0]=INSN(0xb7,0,0,0,ret); p[1]=INSN(EXIT,0,0,0,0); return load_prog(p,2); }
static int PE(struct bpf_insn*p,int n,u8 c,int d,int s,short o,int i){ p[n]=INSN(c,d,s,o,i); return n+1; }
static int build_main(struct bpf_insn*p,int mapfd,int n_null,int valid,int pre,int post){
  int n=0;
  n=PE(p,n,0xbf,6,1,0,0);
  n=PE(p,n,0xb7,0,0,0,pre);
  for(int k=0;k<n_null;k++){
    n=PE(p,n,0xbf,1,6,0,0);
    n=PE(p,n,0x18,2,1,0,mapfd);
    n=PE(p,n,0,0,0,0,0);
    n=PE(p,n,0xb7,3,0,0,0);
    n=PE(p,n,0x85,0,0,0,12);
  }
  if(valid){
    n=PE(p,n,0xbf,1,6,0,0);
    n=PE(p,n,0x18,2,1,0,mapfd);
    n=PE(p,n,0,0,0,0,0);
    n=PE(p,n,0xb7,3,0,0,1);
    n=PE(p,n,0x85,0,0,0,12);
  }
  n=PE(p,n,0xb7,0,0,0,post);
  n=PE(p,n,EXIT,0,0,0,0);
  return n;
}
static void one(const char*tag,const char*name,struct bpf_insn*p,int n){
  int fd=load_prog(p,n); u32 rv=0;
  out(tag);out(" ");out(name);
  if(fd<0){ out(" LOAD_ERR=");hex((u32)-fd);out("\n"); return; }
  int jt=jited(fd); int rr=run_prog(fd,&rv); SC1(SYS_close,fd);
  out(" jited=");hex((u32)jt);out(" run=");hex((u32)rr);out(" retval=");hex(rv);out("\n");
}
void _start(void){
  struct bpf_insn p[256]; int n;
  SC5(SYS_mount,"proc","/proc","proc",0,0);
  out("TAILCALL-START\n");
  for(int j=0;j<2;j++){
    set_jit(j?"1":"0");
    const char*tag=j?"JIT":"INT";
    int mfd=map_create();
    int tfd=load_target(0xCC);
    int ue = tfd<0 ? -1 : map_update(mfd,1,(u32)tfd);
    out(tag);out(" setup mfd=");hex((u32)mfd);out(" tfd=");hex((u32)tfd);out(" tjit=");hex((u32)(tfd<0?0:jited(tfd)));out(" upd=");hex((u32)ue);out("\n");
    n=build_main(p,mfd,1,0,0xA0,0xB1);   one(tag,"M1    ",p,n);
    n=build_main(p,mfd,33,1,0xA2,0xB2);  one(tag,"M2    ",p,n);
    n=build_main(p,mfd,32,1,0xA3,0xB3);  one(tag,"M2ctl ",p,n);
    SC1(SYS_close,tfd); SC1(SYS_close,mfd);
  }
  out("TAILCALL-DONE\n");
  SC5(SYS_reboot,0xfee1dead,672274793,0x4321fedc,0,0); SC1(SYS_exit,0);
}
