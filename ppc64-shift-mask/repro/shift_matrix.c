/* powerpc 32/64-bit: BPF shifts by register, JIT vs interpreter vs RFC 9669 */
#include <linux/bpf.h>
typedef unsigned int u32; typedef unsigned long long u64;
#define DST_SRC(d,s) .dst_reg=(d), .src_reg=(s)
static long sys_bpf(int cmd, union bpf_attr *a){ return syscall(__NR_bpf, cmd, a, sizeof(*a)); }
struct v { u32 hi, lo; };
/* reference model on 32-bit halves, one bit at a time */
static struct v ref(int op,int is64,struct v x,u32 c){
  c &= is64?63:31;
  if(!is64) x.hi = (op==BPF_ARSH && (x.lo>>31)) ? 0xffffffffu : 0;
  while(c--){
    if(op==BPF_LSH){ x.hi=(x.hi<<1)|(x.lo>>31); x.lo<<=1; }
    else if(op==BPF_RSH){ x.lo=(x.lo>>1)|(x.hi<<31); x.hi>>=1; }
    else { x.lo=(x.lo>>1)|(x.hi<<31); x.hi=(u32)((int)x.hi>>1); }
  }
  if(!is64) x.hi=0;
  return x;
}
static int set_jit(int v){
  char b[2]={(char)('0'+v),'\n'}; int r, fd=open("/proc/sys/net/core/bpf_jit_enable",O_WRONLY);
  if(fd<0){printf("open jit errno=%d\n",errno);return -1;}
  r=write(fd,b,2); close(fd);
  if(r!=2){printf("write jit errno=%d\n",errno);return -1;}
  return 0;
}
static char logbuf[8192]; static unsigned char din[64];
static int jited_len;
static int run(int op,int is64,struct v x,u32 c,int want_hi,u32 *out){
  struct bpf_insn p[]={
    {.code=BPF_LD|BPF_IMM|BPF_DW,DST_SRC(0,0),.imm=(int)x.lo},{.imm=(int)x.hi},
    {.code=BPF_ALU64|BPF_MOV|BPF_K,DST_SRC(1,0),.imm=(int)c},
    {.code=(is64?BPF_ALU64:BPF_ALU)|op|BPF_X,DST_SRC(0,1)},
    {.code=BPF_ALU64|(want_hi?BPF_RSH:BPF_ADD)|BPF_K,DST_SRC(0,0),.imm=want_hi?32:0},
    {.code=BPF_JMP|BPF_EXIT},
  };
  union bpf_attr a; struct bpf_prog_info info; int fd; long r;
  memset(&a,0,sizeof(a));
  a.prog_type=BPF_PROG_TYPE_SOCKET_FILTER; a.insn_cnt=sizeof(p)/sizeof(p[0]);
  a.insns=(unsigned long)p; a.license=(unsigned long)"GPL";
  a.log_level=1; a.log_size=sizeof(logbuf); a.log_buf=(unsigned long)logbuf;
  fd=sys_bpf(BPF_PROG_LOAD,&a);
  if(fd<0){printf("load errno=%d log=%s\n",errno,logbuf);return -1;}
  memset(&a,0,sizeof(a)); memset(&info,0,sizeof(info));
  a.info.bpf_fd=fd; a.info.info_len=sizeof(info); a.info.info=(unsigned long)&info;
  if(sys_bpf(BPF_OBJ_GET_INFO_BY_FD,&a)<0){printf("info errno=%d\n",errno);close(fd);return -1;}
  jited_len=info.jited_prog_len;
  memset(&a,0,sizeof(a));
  a.test.prog_fd=fd; a.test.data_in=(unsigned long)din; a.test.data_size_in=sizeof(din); a.test.repeat=1;
  r=sys_bpf(BPF_PROG_TEST_RUN,&a); close(fd);
  if(r<0){printf("test_run errno=%d\n",errno);return -1;}
  *out=a.test.retval; return 0;
}
int main(void){
  static const int ops[]={BPF_LSH,BPF_RSH,BPF_ARSH}; static const char *nm[]={"LSH","RSH","ARSH"};
  static const u32 cnt[]={0,1,5,31,32,33,40,63,64,65,96,100,127};
  static const struct v val[]={{0,1},{0x89abcdefu,0x81234567u}};
  int i,w,c,k,h,bad[2]={0,0},ibad=0,tot[2]={0,0},err=0,jl[2]={0,0};
  mount("proc","/proc","proc",0,0);
  for(w=0;w<2;w++) for(i=0;i<3;i++) for(k=0;k<2;k++) for(c=0;c<(int)(sizeof(cnt)/sizeof(cnt[0]));c++){
    struct v e=ref(ops[i],w,val[k],cnt[c]), g[2]; int j;
    for(j=0;j<2;j++){
      if(set_jit(j)){err++;goto out;}
      for(h=0;h<2;h++) if(run(ops[i],w,val[k],cnt[c],h,h?&g[j].hi:&g[j].lo)){err++;goto out;}
      jl[j]=jited_len;
      if((j==1)!=(jited_len>0)){printf("unexpected jited_len=%d with jit=%d\n",jited_len,j);err++;goto out;}
    }
    tot[w]++;
    if(g[0].hi!=e.hi||g[0].lo!=e.lo){ibad++;printf("INTERP-MISMATCH ");}
    if(g[1].hi!=e.hi||g[1].lo!=e.lo){bad[w]++;
      printf("DIFF ALU%s %s val=%08x%08x count=%d JIT=%08x%08x INTERP=%08x%08x\n",w?"64":"32",nm[i],
        val[k].hi,val[k].lo,(int)cnt[c],g[1].hi,g[1].lo,g[0].hi,g[0].lo);}
  }
out:
  printf("jited_len jit=1:%d jit=0:%d\n",jl[1],jl[0]);
  printf("SUMMARY ALU32 diff=%d/%d ALU64 diff=%d/%d interp_vs_rfc=%d errors=%d\n",bad[0],tot[0],bad[1],tot[1],ibad,err);
  printf("RESULT=%s\n",err?"ERROR":(bad[0]||bad[1])?"BUG":"CLEAN");
  reboot(RB_POWER_OFF);
  for(;;) sleep(1);
}
