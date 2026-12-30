"""dst == src 64-bit shift clobber on 32-bit hosts (Tier B).
mips32  Fixes eb63cfcd2ee8 ("mips, bpf: Add eBPF JIT for 32-bit MIPS")
ppc32   Fixes 51c66ad849a7 ("powerpc/bpf: Implement extended BPF on PPC32")

These JITs synthesise a 64-bit shift from 32-bit ops and write the low word of
the destination before the last use of the shift count. When src and dst are
the same register the count is clobbered, so the result is wrong even for a
valid count of 1..31. We check the hardware-observed values quoted verbatim in
each patch/README against the eBPF reference: the 'before' value must violate
the spec and the 'after' value must equal it.
"""
from common import ref_shift

# (label, value, count-source==value, kind, observed_before, correct_after)
CASES = [
    # mips32: r1 >>= r1, r1 = 0xffffffff80000001  (count = r1 & 63 = 1)
    ('mips32 r1>>=r1', 0xffffffff80000001, 'rsh',
     0xffffffffc0000000, 0x7fffffffc0000000),
    # ppc32: r1 >>= r1, r1 = 0x5892c1e70000ffff  (count = r1 & 63 = 63)
    ('ppc32 r1>>=r1', 0x5892c1e70000ffff, 'rsh',
     0x5892c1e700000000, 0),
]

def check():
    rows = []
    ok = True
    for label, x, kind, before, after in CASES:
        c = x & 63                      # dst==src: the count is the value itself
        ref = ref_shift(x, c, 64, kind)
        bug_real = (before != ref)      # observed JIT value violates the spec
        after_ok = (after == ref)       # the documented correct value == spec
        ok = ok and bug_real and after_ok
        rows.append("%s (count=%d): interp %#x == documented-after %s ; pre-fix %#x != interp %s"
                    % (label, c, ref, after_ok, before, bug_real))
    return dict(name='mips32/ppc32-shift64-same-reg', tier='B', bug_real=ok,
                fix_correct=None, ndiv=len(CASES), witness=" | ".join(rows))

if __name__ == '__main__':
    import json; print(json.dumps(check(), indent=2))
