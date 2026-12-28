#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/syscall.h>
#include <sys/mount.h>
#ifndef __NR_bpf
#define __NR_bpf 361
#endif
struct bpf_insn { uint8_t code; uint8_t dst_src; int16_t off; int32_t imm; };
static long bpf(int cmd, void *attr, unsigned size){ return syscall(__NR_bpf, cmd, attr, size); }
#define DS(d,s) ((uint8_t)(((s)<<4)|((d)&0xf)))

static int map_fd = -1;

static struct bpf_insn prog[] = {
  {0xb4,DS(1,0),0,32},          /* r1 = 32 */
  {0xb4,DS(7,0),0,1},           /* r7 = 1 */
  {0x6c,DS(7,1),0,0},           /* (u32) r7 <<= r1 : interp 1, ppc64 JIT 0 */
  {0x62,DS(10,0),-4,0},         /* *(u32*)(fp-4) = 0 (key) */
  {0x18,DS(1,1),0,0},           /* r1 = &map */
  {0x00,0,0,0},
  {0xbf,DS(2,10),0,0},          /* r2 = r10 */
  {0x07,DS(2,0),0,-4},          /* r2 += -4 */
  {0x85,0,0,1},                 /* call map_lookup_elem */
  {0x55,DS(0,0),1,0},           /* if r0 != 0 skip */
  {0x95,0,0,0},                 /* exit */
  {0x7b,DS(0,7),0,0},           /* *(u64 *)r0 = r7 */
  {0xb7,DS(0,0),0,0},
  {0x95,0,0,0},
};

static int set_jit(int v){
  int fd=open("/proc/sys/net/core/bpf_jit_enable",O_WRONLY);
  if(fd<0){fprintf(stderr,"open jit errno=%d\n",errno);return -1;}
  char b[2]={(char)('0'+v),'\n'}; int r=write(fd,b,2); close(fd);
  if(r<0){fprintf(stderr,"write jit errno=%d\n",errno);return -1;}
  return 0;
}

static int create_map(void){
  uint8_t a[64]; memset(a,0,sizeof(a));
  *(uint32_t*)(a+0)=2; *(uint32_t*)(a+4)=4; *(uint32_t*)(a+8)=8; *(uint32_t*)(a+12)=1;
  return (int)bpf(0,a,16);
}

static void map_write(uint64_t v){
  uint8_t a[64]; uint32_t k=0; uint64_t val=v; memset(a,0,sizeof(a));
  *(uint32_t*)(a+0)=map_fd;
  *(uint64_t*)(a+8)=(uint64_t)(uintptr_t)&k;
  *(uint64_t*)(a+16)=(uint64_t)(uintptr_t)&val;
  if(bpf(2,a,32)<0) printf("map_write errno=%d\n",errno);
}

static void map_read(const char *tag){
  uint8_t a[64]; uint32_t k=0; uint64_t val=0; memset(a,0,sizeof(a));
  *(uint32_t*)(a+0)=map_fd;
  *(uint64_t*)(a+8)=(uint64_t)(uintptr_t)&k;
  *(uint64_t*)(a+16)=(uint64_t)(uintptr_t)&val;
  if(bpf(1,a,24)<0){printf("%s read errno=%d\n",tag,errno);return;}
  printf("%s value=%llu\n",tag,(unsigned long long)val);
}

static int load_prog(void){
  static char logbuf[8192]; uint8_t a[128]; memset(a,0,sizeof(a));
  *(uint32_t*)(a+0)=1;
  *(uint32_t*)(a+4)=sizeof(prog)/8;
  *(uint64_t*)(a+8)=(uint64_t)(uintptr_t)prog;
  *(uint64_t*)(a+16)=(uint64_t)(uintptr_t)"GPL";
  *(uint32_t*)(a+24)=1; *(uint32_t*)(a+28)=sizeof(logbuf);
  *(uint64_t*)(a+32)=(uint64_t)(uintptr_t)logbuf;
  long fd=bpf(5,a,48);
  if(fd<0) fprintf(stderr,"load errno=%d log=%s\n",errno,logbuf);
  return (int)fd;
}

static int run_prog(int fd){
  static uint8_t din[64]; uint8_t dout[64]; uint8_t a[64]; memset(a,0,sizeof(a));
  *(uint32_t*)(a+0)=fd; *(uint32_t*)(a+8)=sizeof(din); *(uint32_t*)(a+12)=sizeof(dout);
  *(uint64_t*)(a+16)=(uint64_t)(uintptr_t)din; *(uint64_t*)(a+24)=(uint64_t)(uintptr_t)dout;
  *(uint32_t*)(a+32)=1;
  if(bpf(10,a,40+8)<0){fprintf(stderr,"test_run errno=%d\n",errno);return -1;}
  return 0;
}

int main(void){
  if(mount("proc","/proc","proc",0,0)<0 && errno!=EBUSY) fprintf(stderr,"mount errno=%d\n",errno);
  map_fd=create_map();
  if(map_fd<0){fprintf(stderr,"map errno=%d\n",errno);return 1;}
  prog[4].imm=map_fd;

  map_write(0xdead);
  map_read("before");

  if(set_jit(1)) return 2;
  int f1=load_prog(); if(f1<0) return 3;
  run_prog(f1);
  map_read("after_jit1");

  map_write(0xdead);
  if(set_jit(0)) return 4;
  int f2=load_prog(); if(f2<0) return 5;
  run_prog(f2);
  map_read("after_jit0");

  printf("RESULT=done\n");
  return 0;
}
