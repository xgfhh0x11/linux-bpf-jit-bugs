// SPDX-License-Identifier: GPL-2.0
/*
 * jit_conformance - differential conformance test for the eBPF JITs.
 *
 * For each specification rule, one verifier-accepted program is run against an
 * independently computed expected value, and -- when the kernel allows the JIT
 * to be toggled (CONFIG_BPF_JIT_ALWAYS_ON=n) -- also with the JIT off and on,
 * so a divergence between the interpreter and the JIT is caught directly.
 * Checking against the expected value too means a reference that is itself wrong
 * (an interpreter bug) cannot hide a miscompilation. TAP13 output.
 *
 * Operands arrive at runtime in the XDP packet, so the verifier cannot fold the
 * shift counts to constants. Self-contained: raw bpf() syscalls, no libbpf.
 * Run as root. On a conforming JIT every case passes; a back end that (for
 * example) emits an unmasked shift makes the matching case report "not ok".
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <sys/syscall.h>

typedef uint8_t u8; typedef uint32_t u32; typedef uint64_t u64; typedef int64_t s64;

static long bpf(int cmd, union bpf_attr *a){ return syscall(__NR_bpf, cmd, a, sizeof(*a)); }

#define INSN(c,d,s,o,i) ((struct bpf_insn){.code=(c),.dst_reg=(d),.src_reg=(s),.off=(o),.imm=(i)})
enum { LDX_W=0x61, LDX_DW=0x79, MOV64_REG=0xbf, MOV64_IMM=0xb7,
       ADD64_K=0x07, JGT_X=0x2d, EXIT=0x95 };
#define ALU32(op) (0x04|(op)|0x08)
#define ALU64(op) (0x07|(op)|0x08)
enum { LSH=0x60, RSH=0x70, ARSH=0xc0 };
enum { K_LSH32, K_LSH64, K_RSH64, K_ARSH64, K_RSH_DSTSRC };

static char lic[] = "GPL";

/* reads v=*(u64*)(data+0), c=*(u64*)(data+8) with a bounds check, applies one
 * op writing r0, returns program length. srcreg is the shift-count register
 * (6 for a separate count, 0 to make the count the value itself: dst==src). */
static int build(struct bpf_insn *p, int opcode, int srcreg)
{
	int n = 0;
	p[n++] = INSN(LDX_W,2,1,0,0);       /* r2 = data      */
	p[n++] = INSN(LDX_W,3,1,4,0);       /* r3 = data_end  */
	p[n++] = INSN(MOV64_REG,4,2,0,0);   /* r4 = r2        */
	p[n++] = INSN(ADD64_K,4,0,0,16);    /* r4 += 16       */
	p[n++] = INSN(JGT_X,4,3,4,0);       /* if r4>r3 goto exit0 (insn 9) */
	p[n++] = INSN(LDX_DW,0,2,0,0);      /* r0 = v         */
	p[n++] = INSN(LDX_DW,6,2,8,0);      /* r6 = c         */
	p[n++] = INSN(opcode,0,srcreg,0,0); /* r0 = r0 OP src */
	p[n++] = INSN(EXIT,0,0,0,0);
	p[n++] = INSN(MOV64_IMM,0,0,0,0);   /* exit0: r0 = 0  */
	p[n++] = INSN(EXIT,0,0,0,0);
	return n;
}

static long run_prog(struct bpf_insn *p, int n, void *pkt, u32 len, int *loaded)
{
	union bpf_attr a; memset(&a,0,sizeof(a));
	a.prog_type = BPF_PROG_TYPE_XDP;
	a.insns = (u64)(unsigned long)p; a.insn_cnt = n;
	a.license = (u64)(unsigned long)lic;
	int fd = bpf(BPF_PROG_LOAD,&a);
	*loaded = (fd >= 0);
	if (fd < 0) return -1;
	char out[64];
	union bpf_attr r; memset(&r,0,sizeof(r));
	r.test.prog_fd = fd; r.test.data_in = (u64)(unsigned long)pkt;
	r.test.data_size_in = len; r.test.data_out = (u64)(unsigned long)out;
	r.test.data_size_out = sizeof(out); r.test.repeat = 1;
	long rc = bpf(BPF_PROG_TEST_RUN,&r);
	u32 ret = r.test.retval; close(fd);
	return rc < 0 ? -2 : (long)ret;
}

static int read_jit(void){
	int fd=open("/proc/sys/net/core/bpf_jit_enable",O_RDONLY); if(fd<0) return -1;
	char b[8]={0}; int k=read(fd,b,7); close(fd); return k>0?atoi(b):-1;
}
static int set_jit(int on){
	int fd=open("/proc/sys/net/core/bpf_jit_enable",O_WRONLY); if(fd<0) return -1;
	int rc=write(fd,on?"1":"0",1); close(fd); return rc==1?0:-1;
}

static u32 expected(int kind, u64 v, u64 c){
	switch(kind){
	case K_LSH32:      return (u32)v << ((u32)c & 31);
	case K_LSH64:      return (u32)(v << (c & 63));
	case K_RSH64:      return (u32)(v >> (c & 63));
	case K_ARSH64:     return (u32)((s64)v >> (c & 63));
	case K_RSH_DSTSRC: return (u32)(v >> (v & 63));
	}
	return 0;
}

struct tcase { const char *name; int kind; int opcode; int srcreg; u64 v, c; };

int main(void)
{
	struct tcase cases[] = {
	  {"lsh32 reg count 32 (spec: << 0)",   K_LSH32,      ALU32(LSH), 6, 0xABCD1234ull, 32},
	  {"lsh64 reg count 64 (spec: << 0)",   K_LSH64,      ALU64(LSH), 6, 0xDEADBEEFull, 64},
	  {"rsh64 reg count 64 (spec: >> 0)",   K_RSH64,      ALU64(RSH), 6, 0xCAFEF00DD15EA5E5ull, 64},
	  {"arsh64 reg count 64 (spec: >> 0)",  K_ARSH64,     ALU64(ARSH),6, 0x80000000FFFFFFFFull, 64},
	  {"rsh64 dst==src (count is value)",   K_RSH_DSTSRC, ALU64(RSH), 0, 0x0000002000000041ull, 0},
	  {"lsh64 reg count 65 (spec: << 1)",   K_LSH64,      ALU64(LSH), 6, 0x1ull, 65},
	};
	int nc = sizeof(cases)/sizeof(cases[0]);

	int orig = read_jit();
	int toggle = (set_jit(0)==0);     /* probe: can we disable the JIT? */
	if (toggle) set_jit(1);
	if (!toggle)
		printf("# note: JIT cannot be toggled (BPF_JIT_ALWAYS_ON=y or no perm);"
		       " testing the active JIT (jit_enable=%d) against the spec only.\n"
		       "# for the full interpreter-vs-JIT differential, use a kernel built"
		       " with CONFIG_BPF_JIT_ALWAYS_ON=n.\n", orig);

	printf("TAP version 13\n1..%d\n", nc);
	int passed=0, diverged=0;
	for (int i=0;i<nc;i++){
		struct tcase *t=&cases[i];
		struct bpf_insn p[16];
		int n=build(p,t->opcode,t->srcreg);
		u8 pkt[16]; memcpy(pkt,&t->v,8); memcpy(pkt+8,&t->c,8);
		int l0=0,l1=0; long interp=-9, jited;
		if (toggle){ set_jit(0); interp = run_prog(p,n,pkt,16,&l0); set_jit(1); }
		jited = run_prog(p,n,pkt,16,&l1);
		u32 exp = expected(t->kind,t->v,t->c);
		int jit_ok = (l1 && jited==(long)exp);
		int int_ok = (!toggle) || (l0 && interp==(long)exp);
		int ok = jit_ok && int_ok;
		int div = (toggle && l0 && l1 && interp!=jited);
		if (ok) passed++;
		if (div) diverged++;
		if (toggle)
			printf("%s %d - %s  # interp=0x%lx jit=0x%lx exp=0x%x%s%s\n",
			       ok?"ok":"not ok", i+1, t->name,
			       (unsigned long)interp,(unsigned long)jited,exp,
			       div?" DIVERGENCE":"", (!l0||!l1)?" LOAD-FAIL":"");
		else
			printf("%s %d - %s  # jit=0x%lx exp=0x%x%s\n",
			       ok?"ok":"not ok", i+1, t->name,
			       (unsigned long)jited,exp, !l1?" LOAD-FAIL":"");
	}
	if (orig>=0) set_jit(orig);
	printf("# passed %d/%d, divergences %d%s\n", passed, nc, diverged,
	       toggle?"":" (single-mode: JIT vs spec)");
	return passed==nc ? 0 : 1;
}
