// SPDX-License-Identifier: GPL-2.0
/*
 * tailcall_conformance - two tail-call rules.
 *
 * 1. empty-slot budget: a tail call into an empty slot must NOT count against
 *    the limit of 33. The test does 33 empty-slot tail calls then one into a
 *    real target (retval 0x42); a JIT that charges the empty calls exhausts the
 *    budget and falls through (0xdead). (arm32, riscv32, x86-32, mips32/64, sparc64)
 *
 * 2. index width: the tail-call index is a u32; only its low 32 bits count.
 *    The test calls with an index whose upper 32 bits are set but whose low 32
 *    bits are a valid slot (1). A conforming engine runs the target (0x42); a
 *    JIT that compares the full 64-bit register against the array size refuses
 *    the valid index and falls through (0xdead). (mips64, sparc64)
 *
 * Self-contained raw bpf(), no libbpf. Run as root. TAP13.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <linux/bpf.h>
#include <sys/syscall.h>

typedef uint8_t u8; typedef uint32_t u32; typedef uint64_t u64;
static long bpf(int cmd, union bpf_attr *a){ return syscall(__NR_bpf, cmd, a, sizeof(*a)); }
#define INSN(c,d,s,o,i) ((struct bpf_insn){.code=(c),.dst_reg=(d),.src_reg=(s),.off=(o),.imm=(i)})
enum { LDX_W=0x61, LDX_DW=0x79, MOV64_REG=0xbf, MOV64_IMM=0xb7, ADD64_K=0x07,
       JGT_X=0x2d, LD_IMM64=0x18, CALL=0x85, EXIT=0x95 };
#define PSEUDO_MAP_FD 1
#define FN_tail_call 12
#define MAX_TAIL_CALL_CNT 33
static char lic[]="GPL";

static int load_xdp(struct bpf_insn *p, int n){
	union bpf_attr a; memset(&a,0,sizeof(a));
	a.prog_type=BPF_PROG_TYPE_XDP; a.insns=(u64)(unsigned long)p; a.insn_cnt=n;
	a.license=(u64)(unsigned long)lic;
	return bpf(BPF_PROG_LOAD,&a);
}
static long test_run(int fd, void *pkt, u32 len){
	char out[32];
	union bpf_attr r; memset(&r,0,sizeof(r));
	r.test.prog_fd=fd; r.test.data_in=(u64)(unsigned long)pkt; r.test.data_size_in=len;
	r.test.data_out=(u64)(unsigned long)out; r.test.data_size_out=sizeof(out); r.test.repeat=1;
	long rc=bpf(BPF_PROG_TEST_RUN,&r); return rc<0?-1:(long)r.test.retval;
}

/* 33 empty-slot tail calls, then one into index 1. */
static int build_empty(struct bpf_insn *p, int mfd){
	int n=0;
	p[n++]=INSN(MOV64_REG,6,1,0,0);
	for(int k=0;k<=MAX_TAIL_CALL_CNT;k++){
		int idx=(k<MAX_TAIL_CALL_CNT)?0:1;
		p[n++]=INSN(MOV64_REG,1,6,0,0);
		p[n++]=INSN(LD_IMM64,2,PSEUDO_MAP_FD,0,mfd); p[n++]=INSN(0,0,0,0,0);
		p[n++]=INSN(MOV64_IMM,3,0,0,idx);
		p[n++]=INSN(CALL,0,0,0,FN_tail_call);
	}
	p[n++]=INSN(MOV64_IMM,0,0,0,0xdead); p[n++]=INSN(EXIT,0,0,0,0);
	return n;
}
/* one tail call whose index comes from the packet (upper bits set, low 32 = 1). */
static int build_index(struct bpf_insn *p, int mfd){
	int n=0;
	p[n++]=INSN(MOV64_REG,6,1,0,0);      /* r6=ctx */
	p[n++]=INSN(LDX_W,2,6,0,0);          /* r2=data */
	p[n++]=INSN(LDX_W,3,6,4,0);          /* r3=data_end */
	p[n++]=INSN(MOV64_REG,4,2,0,0);
	p[n++]=INSN(ADD64_K,4,0,0,8);
	p[n++]=INSN(JGT_X,4,3,8,0);          /* if r4>r3 goto exit0 (8 ahead) */
	p[n++]=INSN(LDX_DW,7,2,0,0);         /* r7=index (callee-saved) */
	p[n++]=INSN(MOV64_REG,1,6,0,0);      /* r1=ctx */
	p[n++]=INSN(LD_IMM64,2,PSEUDO_MAP_FD,0,mfd); p[n++]=INSN(0,0,0,0,0);
	p[n++]=INSN(MOV64_REG,3,7,0,0);      /* r3=index */
	p[n++]=INSN(CALL,0,0,0,FN_tail_call);
	p[n++]=INSN(MOV64_IMM,0,0,0,0xdead); p[n++]=INSN(EXIT,0,0,0,0);
	p[n++]=INSN(MOV64_IMM,0,0,0,0xbad);  p[n++]=INSN(EXIT,0,0,0,0); /* exit0 */
	return n;
}

int main(void){
	printf("TAP version 13\n1..2\n");
	struct bpf_insn tgt[]={ INSN(MOV64_IMM,0,0,0,0x42), INSN(EXIT,0,0,0,0) };
	int tfd=load_xdp(tgt,2);
	if(tfd<0){ printf("not ok 1 - setup # target load: %s\nnot ok 2 - setup\n",strerror(errno)); return 1; }
	union bpf_attr ma; memset(&ma,0,sizeof(ma));
	ma.map_type=BPF_MAP_TYPE_PROG_ARRAY; ma.key_size=4; ma.value_size=4; ma.max_entries=2;
	int mfd=bpf(BPF_MAP_CREATE,&ma);
	if(mfd<0){ printf("not ok 1 - setup # map: %s\nnot ok 2 - setup\n",strerror(errno)); return 1; }
	union bpf_attr ua; memset(&ua,0,sizeof(ua)); u32 key=1,val=(u32)tfd;
	ua.map_fd=mfd; ua.key=(u64)(unsigned long)&key; ua.value=(u64)(unsigned long)&val;
	if(bpf(BPF_MAP_UPDATE_ELEM,&ua)<0){ printf("not ok 1 - setup # update: %s\nnot ok 2 - setup\n",strerror(errno)); return 1; }

	int pass=0;
	struct bpf_insn p[256]; int n; long ret; int fd;
	u8 zero[16]={0};

	n=build_empty(p,mfd); fd=load_xdp(p,n);
	ret = fd<0? -1 : test_run(fd,zero,16);
	{ int ok=(ret==0x42); if(ok)pass++;
	  printf("%s 1 - empty-slot tail call does not spend the budget  # retval=0x%lx exp=0x42%s\n",
	         ok?"ok":"not ok",(unsigned long)ret, fd<0?" LOAD-FAIL":""); }
	if(fd>=0) close(fd);

	u8 pkt[16]={0}; u64 idx=0xFFFFFFFF00000001ull; memcpy(pkt,&idx,8);
	n=build_index(p,mfd); fd=load_xdp(p,n);
	ret = fd<0? -1 : test_run(fd,pkt,16);
	{ int ok=(ret==0x42); if(ok)pass++;
	  printf("%s 2 - tail-call index uses only its low 32 bits  # retval=0x%lx exp=0x42%s\n",
	         ok?"ok":"not ok",(unsigned long)ret, fd<0?" LOAD-FAIL":""); }
	if(fd>=0) close(fd);

	printf("# passed %d/2\n", pass);
	return pass==2?0:1;
}
