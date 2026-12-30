// SPDX-License-Identifier: GPL-2.0
/*
 * extend_conformance - sign-extension, division and store-immediate rules.
 *
 *   memsx     : a sign-extended 32-bit load must fill the upper 32 bits
 *               (powerpc32 left a stale high word).
 *   div/mod   : 64-bit division/modulo by a constant must round like the spec
 *               (powerpc32 used the wrong shift for some constants).
 *   store-imm : the immediate of a 64-bit store must be sign-extended
 *               (sparc64 did not).
 *
 * Each case puts the normally-invisible high word into the low 32 bits (via an
 * arithmetic/logical shift) so BPF_PROG_TEST_RUN's u32 retval can see it, and
 * compares the JIT result against an independently computed expected value.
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
typedef int32_t s32; typedef int64_t s64;
static long bpf(int cmd, union bpf_attr *a){ return syscall(__NR_bpf, cmd, a, sizeof(*a)); }
#define INSN(c,d,s,o,i) ((struct bpf_insn){.code=(c),.dst_reg=(d),.src_reg=(s),.off=(o),.imm=(i)})
enum { LDX_W=0x61, LDX_DW=0x79, LDXSW=0x81, MOV64_REG=0xbf, MOV64_IMM=0xb7,
       ADD64_K=0x07, JGT_X=0x2d, ARSH64_K=0xc7, RSH64_K=0x77, DIV64_K=0x37,
       MOD64_K=0x97, ST_DW_IMM=0x7a, EXIT=0x95 };
enum { C_MEMSX, C_DIV, C_MOD, C_STOREIMM };
static char lic[]="GPL";
#define DIVK 1000000007

static long run_prog(struct bpf_insn *p, int n, void *pkt, u32 len, int *loaded){
	union bpf_attr a; memset(&a,0,sizeof(a));
	a.prog_type=BPF_PROG_TYPE_XDP; a.insns=(u64)(unsigned long)p; a.insn_cnt=n;
	a.license=(u64)(unsigned long)lic;
	int fd=bpf(BPF_PROG_LOAD,&a); *loaded=(fd>=0); if(fd<0) return -1;
	char out[64]; union bpf_attr r; memset(&r,0,sizeof(r));
	r.test.prog_fd=fd; r.test.data_in=(u64)(unsigned long)pkt; r.test.data_size_in=len;
	r.test.data_out=(u64)(unsigned long)out; r.test.data_size_out=sizeof(out); r.test.repeat=1;
	long rc=bpf(BPF_PROG_TEST_RUN,&r); u32 ret=r.test.retval; close(fd);
	return rc<0?-2:(long)ret;
}
/* prologue reading v=*(u64*)(data) with a bounds check; returns next index */
static int prologue(struct bpf_insn *p){
	int n=0;
	p[n++]=INSN(LDX_W,2,1,0,0);      /* r2=data */
	p[n++]=INSN(LDX_W,3,1,4,0);      /* r3=data_end */
	p[n++]=INSN(MOV64_REG,4,2,0,0);
	p[n++]=INSN(ADD64_K,4,0,0,8);
	return n;                        /* caller adds the JGT to its own exit0 */
}
static int build(struct bpf_insn *p, int kind){
	int n;
	switch(kind){
	case C_MEMSX:
		n=prologue(p);
		p[n++]=INSN(JGT_X,4,3,3,0);   /* if r4>r3 goto exit0 (3 ahead) */
		p[n++]=INSN(LDXSW,0,2,0,0);   /* r0 = (s32)*(data) sign-extended */
		p[n++]=INSN(ARSH64_K,0,0,0,32);/* r0 >>=(s) 32 -> high word */
		p[n++]=INSN(EXIT,0,0,0,0);
		p[n++]=INSN(MOV64_IMM,0,0,0,0xbad); p[n++]=INSN(EXIT,0,0,0,0);
		return n;
	case C_DIV: case C_MOD:
		n=prologue(p);
		p[n++]=INSN(JGT_X,4,3,3,0);
		p[n++]=INSN(LDX_DW,0,2,0,0);  /* r0 = v */
		p[n++]=INSN(kind==C_DIV?DIV64_K:MOD64_K,0,0,0,DIVK);
		p[n++]=INSN(EXIT,0,0,0,0);
		p[n++]=INSN(MOV64_IMM,0,0,0,0xbad); p[n++]=INSN(EXIT,0,0,0,0);
		return n;
	case C_STOREIMM:
		n=0;
		p[n++]=INSN(ST_DW_IMM,10,0,-8,-1); /* *(u64*)(r10-8) = (s64)-1 */
		p[n++]=INSN(LDX_DW,0,10,-8,0);     /* r0 = that */
		p[n++]=INSN(RSH64_K,0,0,0,32);     /* r0 >>= 32 -> high word */
		p[n++]=INSN(EXIT,0,0,0,0);
		return n;
	}
	return 0;
}
static u32 expected(int kind, u64 v){
	switch(kind){
	case C_MEMSX:    return (u32)(((s64)(s32)(u32)v) >> 32);
	case C_DIV:      return (u32)(v / (u64)DIVK);
	case C_MOD:      return (u32)(v % (u64)DIVK);
	case C_STOREIMM: return (u32)(((u64)(s64)(s32)-1) >> 32);
	}
	return 0;
}
int main(void){
	struct { const char*name; int kind; u64 v; } cases[]={
	  {"memsx: sign-extended 32-bit load fills high word", C_MEMSX,    0x0000000080000000ull},
	  {"div64 by constant rounds like spec",              C_DIV,      0x123456789ABCDEF0ull},
	  {"mod64 by constant matches spec",                  C_MOD,      0x123456789ABCDEF0ull},
	  {"64-bit store immediate is sign-extended",         C_STOREIMM, 0},
	};
	int nc=sizeof(cases)/sizeof(cases[0]);
	printf("TAP version 13\n1..%d\n", nc);
	int passed=0;
	for(int i=0;i<nc;i++){
		struct bpf_insn p[16]; int n=build(p,cases[i].kind);
		u8 pkt[16]; memset(pkt,0,16); memcpy(pkt,&cases[i].v,8);
		int l; long got=run_prog(p,n,pkt,16,&l);
		u32 exp=expected(cases[i].kind,cases[i].v);
		int ok=(l && got==(long)exp);
		if(ok) passed++;
		printf("%s %d - %s  # got=0x%lx exp=0x%x%s\n", ok?"ok":"not ok", i+1,
		       cases[i].name, (unsigned long)got, exp, !l?" LOAD-FAIL":"");
	}
	printf("# passed %d/%d\n", passed, nc);
	return passed==nc?0:1;
}
