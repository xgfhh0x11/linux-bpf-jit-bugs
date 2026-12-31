# powerpc32 BPF JIT: MOV merged into the next ALU instruction

## Summary
When an ALU instruction follows a register MOV to the same destination, the
powerpc32 JIT (`arch/powerpc/net/bpf_jit_comp32.c`) drops the MOV and lets the
ALU read the MOV's source directly. The check only looks at opcodes and
destination registers, so it also merges when that changes the result — when
the ALU is a jump target, when the ALU's source register is its destination
(the verifier's zero-extension `w0 = w0` after a 32-bit move hits this), or when
the MOV is sign-extending.

The register then holds a value the verifier does not track, so a bound the
verifier established may not hold at run time. This was demonstrated on a kernel
built with KASAN: with the same program and kernel and only `bpf_jit_enable`
toggled, the interpreter returns a bounded value and does not fault, while the
JITed program reads about 2^29 bytes out of bounds and the kernel faults in the
KASAN shadow, its program counter inside the JITed code. This result was
reported to the upstream thread. The paired console log is included below; only
the program that triggers it is held (see Reproducer).

## Impact
On real powerpc32 hardware (P2020/e500v2, reported by Josef Schlehofer) the
OpenWrt `unetd` program that lowers the TCP MSS becomes a no-op and
`tcp_in_udp_tc` writes wrong checksums. The fold also miscompiles classic BPF:
`bpf_convert_filter()` turns `BPF_MISC | BPF_TXA` into `BPF_MOV64_REG`, reachable
unprivileged through `SO_ATTACH_FILTER` and seccomp.

## Evidence
`evidence/oob_page_fault_paired.log` is a single boot of a KASAN kernel that runs
the same program twice, with only `bpf_jit_enable` toggled between the runs:

    === jit off ===
    test_run ret=0 errno=File exists retval=0 (0x0)

    === jit on ===
    BUG: Unable to handle kernel data access on read at 0xe39a64e0
        pc: bf087ff0: bpf_prog_056811dc4b56d27e+0x9c/0xfc
        dar: e39a64e0
    Call Trace: bpf_test_run -> bpf_prog_test_run_skb -> __sys_bpf -> sys_bpf

With the JIT off the interpreter returns a bounded value and does not fault. With
the JIT on the kernel faults, its program counter inside the JITed program. The
faulting address is in the KASAN shadow; the shadowed target is about 2^29 bytes
past the intended one. The eBPF program itself (the demonstrator) is not in this
log and is held; see Reproducer.

## Reproducer
Held until the fix is merged, matching the upstream posting ("a reproducer is
available to maintainers on request"). It will be added here once the patch
lands.

## Status
Submitted upstream (v3 1/2), tested by Josef Schlehofer on real hardware, under
review:
https://lore.kernel.org/bpf/20261229001500.742424-1-utkuerol71@gmail.com/
Fixes: `19daf0aef84f`
